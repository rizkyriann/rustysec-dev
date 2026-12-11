//! Phase 10 Wave B adapters (expansion plan §6, DX-7..DX-10,
//! DX-16..DX-18): `ffuf_discover`, `whatweb_fingerprint`, and the
//! local `trivy_scan`. Same invariants as Phase 5 / Wave A: typed
//! args only, argv allowlists built in Rust, scope-generated /
//! scope-checked targets, results post-filtered (exclusions win),
//! compact envelopes, raw output only in the evidence store after
//! secret scrubbing.
//!
//! Auth (DX-12/13): ffuf has no header-file channel, so the
//! operator profile is injected via `-b`/`-H` argv — unavoidable
//! and therefore disclosed in the approval prompt and envelope,
//! redacted from audit/evidence/model context, and scrubbed from
//! tool output before parsing/persistence. The material is visible
//! in the local process list while ffuf runs; that residual is
//! stated, not hidden. WhatWeb's header channel spelling is
//! unverified against a real binary (Appendix C), so auth is
//! disclosed as unused there rather than guessed. Trivy is local
//! and never receives auth material.

use crate::envelope::{Counts, ErrorCode};
use crate::external::{
    Adapter, Availability, ExternalDescriptor, ExternalSettings, TempDir, add_auth_disclosure,
    cap_data, clean_field, descriptor, finding, parse_failed, parse_jsonl, run_argv,
    severity_counts, timeout_or_failed, tool_failed, validate_target, with_auth_label,
};
use crate::observations as obs;
use crate::{
    PreparedCall, RateLimitClass, ScopeCheck, Tool, ToolContext, ToolError, ToolOutcome, ToolSpec,
};
use rustysec_core::{Mode, RiskClass};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::Duration;

// ------------------------------------------------------------------ ffuf

/// Hard ceilings (DX-7/DX-8): config may only lower the entry cap.
pub const FFUF_MAX_ENTRIES_CEILING: u64 = 100_000;
pub const FFUF_MAX_REQUESTS: u64 = 100_000;
const FFUF_MAX_WORDLIST_BYTES: u64 = 32 * 1024 * 1024;
const FFUF_MAXTIME_CAP_SECONDS: u64 = 600;
const FFUF_MATCH_STATUS: &str = "200,204,301,302,307,401,403,405,500";
const FFUF_MODES: &[&str] = &["discover", "param", "body", "header", "vhost"];

/// Bounded pre-flight over the operator wordlist (DX-7): entry
/// count, byte size, and content hash, computed before approval so
/// the volume estimate is part of what the operator approves.
/// Re-checked at execution: a changed wordlist refuses rather than
/// running a different volume than approved.
#[derive(Debug, Clone)]
pub struct WordlistPreflight {
    pub entries: u64,
    pub bytes: u64,
    pub sha256: String,
    /// Basename only — full operator paths stay out of the
    /// envelope/audit/model surface.
    pub name: String,
    pub canonical_path: PathBuf,
}

impl WordlistPreflight {
    pub fn disclosure(&self) -> Value {
        json!({
            "name": self.name,
            "entries": self.entries,
            "bytes": self.bytes,
            "sha256_prefix": &self.sha256[..12],
            "source": "operator-supplied local file (never downloaded)",
        })
    }
}

/// Validate + count an operator wordlist. Path safety: local
/// regular file only (symlinks resolved to their canonical
/// target), byte/entry/line caps, entries that could escape the
/// target path prefix (`..` segments, absolute URLs, backslashes,
/// whitespace/control) refused. No download path exists.
pub fn preflight_wordlist(path: &Path, max_entries: u64) -> Result<WordlistPreflight, String> {
    if path.to_string_lossy().contains("://") {
        return Err(
            "ffuf wordlist must be a local operator-supplied file, never a URL (DX-7)".into(),
        );
    }
    let canonical = std::fs::canonicalize(path).map_err(|e| {
        format!(
            "ffuf wordlist {} cannot be resolved: {e}; set tools.ffuf_wordlist to an operator-supplied local wordlist",
            path.display()
        )
    })?;
    let meta = std::fs::metadata(&canonical)
        .map_err(|e| format!("ffuf wordlist {} cannot be stat'ed: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "ffuf wordlist {} is not a regular file",
            path.display()
        ));
    }
    if meta.len() > FFUF_MAX_WORDLIST_BYTES {
        return Err(format!(
            "ffuf wordlist is {} bytes, over the {FFUF_MAX_WORDLIST_BYTES}-byte cap (DX-7)",
            meta.len()
        ));
    }
    let max_entries = max_entries.clamp(1, FFUF_MAX_ENTRIES_CEILING);
    let file = std::fs::File::open(&canonical)
        .map_err(|e| format!("ffuf wordlist cannot be opened: {e}"))?;
    let mut reader = BufReader::new(file);
    let mut hasher_input: Vec<u8> = Vec::new();
    let mut entries: u64 = 0;
    let mut line: Vec<u8> = Vec::new();
    loop {
        line.clear();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("ffuf wordlist cannot be read: {e}"))?;
        if read == 0 {
            break;
        }
        hasher_input.extend_from_slice(&line);
        let text = String::from_utf8_lossy(&line);
        let entry = text.trim();
        if entry.is_empty() {
            continue;
        }
        entries += 1;
        if entries > max_entries {
            return Err(format!(
                "ffuf wordlist exceeds the {max_entries}-entry cap (tools.ffuf_max_wordlist_entries, ceiling {FFUF_MAX_ENTRIES_CEILING}, DX-7); use a smaller operator wordlist"
            ));
        }
        validate_wordlist_entry(entry)?;
    }
    if entries == 0 {
        return Err("ffuf wordlist has no entries".into());
    }
    Ok(WordlistPreflight {
        entries,
        bytes: meta.len(),
        sha256: crate::sha256_hex(&hasher_input),
        name: canonical
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "wordlist".into()),
        canonical_path: canonical,
    })
}

fn validate_wordlist_entry(entry: &str) -> Result<(), String> {
    let bad = entry.len() > 1024
        || entry.chars().any(|c| c.is_whitespace() || c.is_control())
        || entry.contains('\\')
        || entry.contains("://")
        || entry.starts_with("//")
        || entry.contains("FUZZ")
        || entry.split('/').any(|segment| segment == "..");
    if bad {
        return Err(format!(
            "ffuf wordlist entry '{}' is refused (whitespace/control/backslash/absolute-URL/`..` escape/FUZZ entries are not allowed; discovery stays under the approved target prefix)",
            crate::compact_summary(entry)
        ));
    }
    Ok(())
}

/// Request-volume estimate shown in the approval prompt (DX-7):
/// entries × extension multiplier; auto-calibration is off (extra
/// probes = 0, soft-404 clustering is deterministic in Rust), so
/// the estimate is exact for the injected argv.
pub fn ffuf_volume_estimate(entries: u64, extensions: usize, rate_cap: u64) -> Value {
    let multiplier = extensions as u64 + 1;
    let requests = entries.saturating_mul(multiplier);
    let rate = rate_cap.clamp(1, 10);
    let seconds = requests.div_ceil(rate);
    json!({
        "wordlist_entries": entries,
        "extension_multiplier": multiplier,
        "auto_calibration_probes": 0,
        "estimated_requests": requests,
        "rate_cap_per_second": rate,
        "estimated_seconds_at_cap": seconds,
        "maxtime_cap_seconds": FFUF_MAXTIME_CAP_SECONDS,
        "may_truncate_at_maxtime": seconds > FFUF_MAXTIME_CAP_SECONDS,
        "note": "scope rate may lower the cap further (slower, never faster); recursion and multi-wordlist modes are denied v1",
    })
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FfufArgs {
    /// Single URL template with exactly one FUZZ keyword
    /// (discover/param) or a plain URL (body/header).
    target: String,
    #[serde(default = "discover_mode")]
    mode: String,
    #[serde(default)]
    method: Option<String>,
    /// Body template with exactly one FUZZ (body mode only).
    #[serde(default)]
    data: Option<String>,
    /// Header name to fuzz (header mode only).
    #[serde(default)]
    header_name: Option<String>,
    /// Apex domain for vhost mode: candidates are
    /// `<wordlist-entry>.<vhost_domain>` in the Host header.
    #[serde(default)]
    vhost_domain: Option<String>,
    /// Extensions appended per entry, e.g. [".php"] (discover only).
    #[serde(default)]
    extensions: Vec<String>,
    #[serde(default)]
    revalidate: bool,
}
fn discover_mode() -> String {
    "discover".into()
}

/// Credential-fuzzing is a non-goal (plan §6.1/§10): parameter or
/// body keys that name credentials are refused outright.
fn credential_key(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "credential",
        "secret",
        "otp",
        "pwd=",
        "pwd&",
        "\"pwd\"",
    ]
    .into_iter()
    .find(|key| lower.contains(key))
}

struct ValidatedFfuf {
    args: FfufArgs,
    method: String,
    /// Normalized URL with FUZZ restored (execution template).
    url_template: String,
    /// Normalized URL with FUZZ replaced by a probe segment
    /// (scope/auth checks).
    base_url: String,
    extensions: Vec<String>,
}

fn validate_ffuf(args: FfufArgs) -> Result<ValidatedFfuf, ToolError> {
    if !FFUF_MODES.contains(&args.mode.as_str()) {
        return Err(ToolError::validation(
            "mode must be discover|param|body|header|vhost",
        ));
    }
    let target = args.target.trim().to_string();
    if target.len() > 2048
        || target.chars().any(|c| c.is_whitespace() || c.is_control())
        || target.contains('\\')
        || target.contains("rustysec-probe")
    {
        return Err(ToolError::validation(
            "target must be a single http(s) URL template without whitespace, backslashes, or userinfo",
        ));
    }
    if !(target.starts_with("http://") || target.starts_with("https://")) {
        return Err(ToolError::validation(
            "ffuf target must be an explicit http(s) URL (scheme determines the in-scope service)",
        ));
    }
    let fuzz_count = target.matches("FUZZ").count();
    let method = args
        .method
        .clone()
        .unwrap_or_else(|| {
            if args.mode == "body" {
                "POST".into()
            } else {
                "GET".into()
            }
        })
        .to_ascii_uppercase();
    let mut extensions: Vec<String> = Vec::new();
    for ext in &args.extensions {
        let ext = ext.trim().to_ascii_lowercase();
        let ok = ext.len() >= 2
            && ext.len() <= 11
            && ext.starts_with('.')
            && ext[1..].chars().all(|c| c.is_ascii_alphanumeric());
        if !ok {
            return Err(ToolError::validation(format!(
                "extension '{ext}' must look like .php (dot + 1-10 alphanumerics)"
            )));
        }
        if !extensions.contains(&ext) {
            extensions.push(ext);
        }
    }
    if extensions.len() > 8 {
        return Err(ToolError::validation("extensions capped at 8"));
    }
    match args.mode.as_str() {
        "discover" => {
            if fuzz_count != 1 {
                return Err(ToolError::validation(
                    "discover mode requires exactly one FUZZ keyword in the target path",
                ));
            }
            let (before_query, _) = target.split_once('?').unwrap_or((&target, ""));
            let authority_start = before_query.find("://").map(|i| i + 3).unwrap_or(0);
            let path_start = before_query[authority_start..]
                .find('/')
                .map(|i| authority_start + i)
                .unwrap_or(before_query.len());
            if before_query
                .find("FUZZ")
                .is_none_or(|pos| pos <= path_start)
            {
                return Err(ToolError::validation(
                    "discover FUZZ must be in the URL path, never the authority/host",
                ));
            }
            if method != "GET" {
                return Err(ToolError::validation(
                    "discover mode is GET only (DX-8); body fuzzing is the intrusive profile",
                ));
            }
            if args.data.is_some() || args.header_name.is_some() {
                return Err(ToolError::validation(
                    "data/header_name are only accepted in body/header mode",
                ));
            }
        }
        "param" => {
            if fuzz_count != 1 {
                return Err(ToolError::validation(
                    "param mode requires exactly one FUZZ keyword as a query parameter value",
                ));
            }
            let Some((_, query)) = target.split_once('?') else {
                return Err(ToolError::validation(
                    "param mode FUZZ must be a query parameter value (?name=FUZZ)",
                ));
            };
            let param = query
                .split('&')
                .find(|pair| pair.contains("FUZZ"))
                .unwrap_or("");
            let Some((name, value)) = param.split_once('=') else {
                return Err(ToolError::validation(
                    "param mode FUZZ must be a query parameter value (?name=FUZZ)",
                ));
            };
            if value != "FUZZ" || name.is_empty() {
                return Err(ToolError::validation(
                    "param mode FUZZ must be the whole query parameter value (?name=FUZZ)",
                ));
            }
            if let Some(key) = credential_key(name) {
                return Err(ToolError::validation(format!(
                    "credential parameter fuzzing is refused (parameter names a credential: {key}); credential attacks are a non-goal"
                )));
            }
            if method != "GET" {
                return Err(ToolError::validation("param mode is GET only"));
            }
            if args.data.is_some() || args.header_name.is_some() || !extensions.is_empty() {
                return Err(ToolError::validation(
                    "data/header_name/extensions are not accepted in param mode",
                ));
            }
        }
        "body" => {
            if fuzz_count != 0 {
                return Err(ToolError::validation(
                    "body mode target must not contain FUZZ (the keyword lives in data)",
                ));
            }
            let Some(data) = &args.data else {
                return Err(ToolError::validation(
                    "body mode requires data with exactly one FUZZ keyword",
                ));
            };
            if data.matches("FUZZ").count() != 1 || data.len() > 4096 {
                return Err(ToolError::validation(
                    "body data must contain exactly one FUZZ keyword and be <= 4096 bytes",
                ));
            }
            if data
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
            {
                return Err(ToolError::validation(
                    "body data must not contain control characters",
                ));
            }
            if let Some(key) = credential_key(data) {
                return Err(ToolError::validation(format!(
                    "credential body fuzzing is refused (data names a credential field: {key}); credential attacks are a non-goal"
                )));
            }
            if !matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
                return Err(ToolError::validation(
                    "body mode method must be POST|PUT|PATCH",
                ));
            }
            if args.header_name.is_some() || !extensions.is_empty() {
                return Err(ToolError::validation(
                    "header_name/extensions are not accepted in body mode",
                ));
            }
        }
        "header" => {
            if fuzz_count != 0 {
                return Err(ToolError::validation(
                    "header mode target must not contain FUZZ (the keyword is the header value)",
                ));
            }
            let Some(name) = &args.header_name else {
                return Err(ToolError::validation(
                    "header mode requires header_name (the header whose value is fuzzed)",
                ));
            };
            let valid = !name.is_empty()
                && name.len() <= 64
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            let denied = matches!(
                name.to_ascii_lowercase().as_str(),
                "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "proxy-authorization"
                    | "authorization"
                    | "cookie"
            );
            if !valid || denied {
                return Err(ToolError::validation(format!(
                    "header_name '{name}' is refused (routing/framing/auth headers cannot be fuzzed)"
                )));
            }
            if !matches!(method.as_str(), "GET" | "POST") {
                return Err(ToolError::validation("header mode method must be GET|POST"));
            }
            if args.data.is_some() || !extensions.is_empty() {
                return Err(ToolError::validation(
                    "data/extensions are not accepted in header mode",
                ));
            }
        }
        "vhost" => {
            // Wave D vhost profile (plan §7.6): FUZZ lives in the
            // Host header as <entry>.<vhost_domain>; the URL is a
            // plain in-scope service. Intrusive, approve-each.
            if fuzz_count != 0 {
                return Err(ToolError::validation(
                    "vhost mode target must not contain FUZZ (the keyword lives in the Host header)",
                ));
            }
            let Some(domain) = &args.vhost_domain else {
                return Err(ToolError::validation(
                    "vhost mode requires vhost_domain (apex for <entry>.<domain> candidates)",
                ));
            };
            let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let valid_domain = domain.contains('.')
                && domain.len() <= 253
                && domain
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
                && !domain.starts_with(['-', '.'])
                && !domain.contains("..");
            if !valid_domain {
                return Err(ToolError::validation(
                    "vhost_domain must be a bare domain (not a URL, host:port, or IP)",
                ));
            }
            if method != "GET" {
                return Err(ToolError::validation("vhost mode is GET only"));
            }
            if args.data.is_some() || args.header_name.is_some() || !extensions.is_empty() {
                return Err(ToolError::validation(
                    "data/header_name/extensions are not accepted in vhost mode",
                ));
            }
        }
        _ => unreachable!("mode validated"),
    }
    let probe_url = target.replacen("FUZZ", "rustysec-probe", 1);
    let base_url = validate_target(&probe_url)?;
    let url_template = base_url.replacen("rustysec-probe", "FUZZ", 1);
    Ok(ValidatedFfuf {
        args,
        method,
        url_template,
        base_url,
        extensions,
    })
}

pub struct FfufDiscover(pub(crate) Adapter);
impl Tool for FfufDiscover {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "ffuf_discover",
            description: "Content discovery with ffuf over an operator wordlist (GET default; param/body/header/vhost fuzzing intrusive).",
            parameters: json!({"type":"object","properties":{
                "target":{"type":"string"},
                "mode":{"type":"string","enum":["discover","param","body","header","vhost"],"default":"discover"},
                "method":{"type":"string","enum":["GET","POST","PUT","PATCH"]},
                "data":{"type":"string"},
                "header_name":{"type":"string"},
                "vhost_domain":{"type":"string"},
                "extensions":{"type":"array","items":{"type":"string"},"maxItems":8},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            risk_class: RiskClass::NetworkActive,
            allowed_modes: &[Mode::Lab, Mode::BugBounty],
            timeout_default: Duration::from_secs(600),
            timeout_max: Duration::from_secs(900),
            rate_limit_class: RateLimitClass::PerTarget,
        }
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: FfufArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let validated = validate_ffuf(a)?;
        let adapter = self.0.clone();
        // DX-7: operator wordlist only. Reading it here (bounded,
        // operator-configured path only) puts the volume estimate
        // in the approval prompt; execution re-checks the hash.
        let Some(wordlist_path) = &adapter.settings.ffuf_wordlist else {
            return Err(ToolError::validation(
                "ffuf wordlist not configured: the operator must set tools.ffuf_wordlist to a local wordlist file (model/skill text can never supply one; RustySec never downloads wordlists)",
            ));
        };
        let preflight =
            preflight_wordlist(wordlist_path, adapter.settings.ffuf_max_wordlist_entries)
                .map_err(ToolError::validation)?;
        let rate_cap = adapter.settings.rate_per_second.clamp(1, 10);
        let volume = ffuf_volume_estimate(preflight.entries, validated.extensions.len(), rate_cap);
        let estimated = volume["estimated_requests"].as_u64().unwrap_or(0);
        if estimated > FFUF_MAX_REQUESTS {
            return Err(ToolError::validation(format!(
                "ffuf volume estimate {estimated} requests exceeds the {FFUF_MAX_REQUESTS}-request cap (entries x extensions, DX-7); use a smaller wordlist or fewer extensions"
            )));
        }
        let intrusive = validated.args.mode != "discover";
        let risk = if intrusive {
            RiskClass::Intrusive
        } else {
            RiskClass::NetworkActive
        };
        let mut normalized = json!({
            "target": validated.url_template,
            "mode": validated.args.mode,
            "method": validated.method,
            "extensions": validated.extensions,
            "wordlist": preflight.disclosure(),
            "volume_estimate": volume,
            "revalidate": validated.args.revalidate,
        });
        if validated.args.mode == "body" {
            // Body template is operator/model-proposed test data,
            // shown for approval; credential fields already refused.
            normalized["data"] = json!(validated.args.data);
        }
        if validated.args.mode == "header" {
            normalized["header_name"] = json!(validated.args.header_name);
        }
        if validated.args.mode == "vhost" {
            normalized["vhost_domain"] = json!(validated.args.vhost_domain);
            normalized["vhost_disclosure"] = json!(
                "Host-header vhost discovery: candidates <entry>.<vhost_domain> against the target service, redirects off, wildcard-baseline clustering, candidates scope post-filtered (exclusions win)"
            );
            // Wordlist entries become DNS labels; refuse path-like
            // entries before approval so the approved volume is
            // the executed volume.
            validate_vhost_wordlist(wordlist_path).map_err(ToolError::validation)?;
        }
        if adapter.settings.auth.is_some() {
            // DX-13 disclosure in the approval prompt itself.
            normalized["auth_injection"] = json!(
                "argv (-b/-H): ffuf has no header-file channel; values are redacted from audit/evidence/envelope/model but visible in the local process list during execution"
            );
        }
        let normalized = with_auth_label(&adapter, normalized);
        let label = format!(
            "{} mode={} est_requests={}",
            validated.base_url, validated.args.mode, estimated
        );
        let mut cache_extra = vec![
            format!("ffuf@{}", adapter.version()),
            format!("wordlist@{}", preflight.sha256),
        ];
        cache_extra.extend(adapter.auth_cache_extra());
        let auth = adapter.auth_binding(std::slice::from_ref(&validated.base_url));
        let revalidate = validated.args.revalidate;
        Ok(PreparedCall {
            tool: "ffuf_discover".into(),
            risk_class: risk,
            target: Some(label),
            canonical_args: normalized.to_string(),
            normalized_args: normalized.clone(),
            args_redacted: normalized,
            scope_check: ScopeCheck::Network(validated.base_url.clone()),
            cache_extra,
            revalidate,
            auth,
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| {
                run_ffuf(&adapter, &validated, &preflight, ctx)
            }),
        })
    }
}

fn run_ffuf(
    adapter: &Adapter,
    validated: &ValidatedFfuf,
    approved: &WordlistPreflight,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let Some(scope) = &ctx.scope else {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "network tools require a scope file (--scope); none is loaded",
        );
    };
    if !scope.verdict(&validated.base_url).allowed() {
        return ToolOutcome::error(ErrorCode::Scope, "ffuf target is out of scope or excluded");
    }
    if validated.args.mode == "vhost" {
        let domain = validated.args.vhost_domain.as_deref().unwrap_or("");
        if !scope.domain_query_verdict(domain).allowed() {
            return ToolOutcome::error(
                ErrorCode::Scope,
                "ffuf vhost_domain is out of scope or excluded (apex or wildcard must be allowlisted)",
            );
        }
    }
    // The approved volume must be the executed volume.
    let current = match preflight_wordlist(
        &approved.canonical_path,
        adapter.settings.ffuf_max_wordlist_entries,
    ) {
        Ok(c) => c,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    if current.sha256 != approved.sha256 || current.entries != approved.entries {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            "ffuf wordlist changed since approval; re-run so the volume estimate is re-approved",
        );
    }
    let temp = match TempDir::new("ffuf") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    // Ambient-config suppression (plan §6.1): an explicit controlled
    // config so a stray ffufrc cannot inject headers/options.
    // Verified live against ffuf 2.3.0 (2026-12-11): the config
    // format is TOML; an empty file is a valid controlled config
    // (a JSON `{}` is a parse error).
    let config_path = temp.0.join("ffuf.toml");
    if let Err(e) = std::fs::write(&config_path, "") {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("cannot write controlled ffuf config: {e}"),
        );
    }
    let rate = adapter.rate_capped_10(ctx);
    let maxtime = ctx.timeout.as_secs().clamp(1, FFUF_MAXTIME_CAP_SECONDS);
    let wordlist_s = approved.canonical_path.to_string_lossy().to_string();
    let config_s = config_path.to_string_lossy().to_string();
    // Argv allowlist (DX-7/DX-8). Banned and unreachable:
    // -input-cmd, -replay-proxy, -od, -o (file JSON embeds
    // commandline), -recursion, clusterbomb/pitchfork multi-list
    // modes, -ac (calibration probes), -r (redirect following),
    // -x (proxy), -request (raw request file).
    let mut argv: Vec<String> = vec![
        "-u".into(),
        validated.url_template.clone(),
        "-w".into(),
        wordlist_s,
        "-json".into(),
        "-s".into(),
        "-rate".into(),
        rate.to_string(),
        "-t".into(),
        "5".into(),
        "-timeout".into(),
        "10".into(),
        "-maxtime".into(),
        maxtime.to_string(),
        "-maxtime-job".into(),
        maxtime.to_string(),
        "-mc".into(),
        FFUF_MATCH_STATUS.into(),
        "-config".into(),
        config_s,
        "-X".into(),
        validated.method.clone(),
    ];
    if !validated.extensions.is_empty() {
        argv.push("-e".into());
        argv.push(validated.extensions.join(","));
    }
    if validated.args.mode == "body"
        && let Some(data) = &validated.args.data
    {
        argv.push("-d".into());
        argv.push(data.clone());
    }
    if validated.args.mode == "header"
        && let Some(name) = &validated.args.header_name
    {
        argv.push("-H".into());
        argv.push(format!("{name}: FUZZ"));
    }
    if validated.args.mode == "vhost"
        && let Some(domain) = &validated.args.vhost_domain
    {
        // Redirects stay off (-r banned); baseline calibration is
        // deterministic clustering in Rust, never -ac probes.
        argv.push("-H".into());
        argv.push(format!("Host: FUZZ.{domain}"));
    }
    // DX-13 argv injection (disclosed in approval + envelope).
    if let Some(material) = &adapter.settings.auth {
        for (name, value) in material.header_pairs() {
            if validated
                .args
                .header_name
                .as_deref()
                .is_some_and(|fuzzed| fuzzed.eq_ignore_ascii_case(name))
            {
                return ToolOutcome::error(
                    ErrorCode::ToolFailed,
                    "ffuf header fuzzing conflicts with an auth profile header; refusing to overwrite session material",
                );
            }
            if name.eq_ignore_ascii_case("cookie") {
                argv.push("-b".into());
                argv.push(value.to_string());
            } else {
                argv.push("-H".into());
                argv.push(format!("{name}: {value}"));
            }
        }
    }
    let argv_refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let out = match run_argv(
        &binary,
        &argv_refs,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("ffuf", e),
    };
    if out.exit_status != Some(0) {
        let mut outcome = tool_failed("ffuf", &out);
        if let Some(material) = &adapter.settings.auth {
            outcome.raw = material.scrub_bytes(&outcome.raw);
            outcome.summary = material.scrub(&outcome.summary);
        }
        return outcome;
    }
    // Scrub auth material before parse/persist (DX-13).
    let stdout = match &adapter.settings.auth {
        Some(material) => material.scrub_bytes(&out.stdout),
        None => out.stdout.clone(),
    };
    let parsed = if validated.args.mode == "vhost" {
        parse_ffuf_vhost(
            &stdout,
            scope,
            validated.args.vhost_domain.as_deref().unwrap_or(""),
        )
    } else {
        parse_ffuf(&stdout, scope)
    };
    match parsed {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            let volume = ffuf_volume_estimate(
                approved.entries,
                validated.extensions.len(),
                adapter.settings.rate_per_second.clamp(1, 10),
            );
            if let Some(obj) = outcome.data.as_object_mut() {
                obj.insert("mode".into(), json!(validated.args.mode));
                obj.insert("method".into(), json!(validated.method));
                obj.insert("wordlist".into(), approved.disclosure());
                obj.insert("volume_estimate".into(), volume);
                obj.insert("rate_per_second".into(), json!(rate));
            }
            let estimated_seconds = ffuf_volume_estimate(
                approved.entries,
                validated.extensions.len(),
                rate,
            )["estimated_seconds_at_cap"]
                .as_u64()
                .unwrap_or(0);
            if estimated_seconds > maxtime {
                outcome.warnings.push(format!(
                    "ffuf volume estimate ({estimated_seconds}s at {rate} req/s) exceeds maxtime {maxtime}s; results may be partial"
                ));
            }
            if adapter.settings.auth.is_some() {
                let session_lost = Some(ffuf_session_lost(&outcome));
                add_auth_disclosure(&mut outcome, adapter, session_lost);
                if let Some(auth) = outcome.data.get_mut("auth").and_then(|v| v.as_object_mut()) {
                    auth.insert("injection".into(), json!("argv"));
                    auth.insert(
                        "argv_visible_disclosure".into(),
                        json!("auth material passed via ffuf argv (-b/-H, no header-file channel); redacted from audit/evidence/envelope/model, visible in the local process list during execution"),
                    );
                }
                outcome.warnings.push(
                    "auth material passed via ffuf argv (no header-file channel); redacted everywhere RustySec persists, visible in the local process list during execution"
                        .into(),
                );
            }
            outcome.data = cap_data(
                outcome.data,
                1000,
                &["results", "findings", "handoff_targets"],
            );
            outcome
        }
        Err(e) => parse_failed("ffuf", e, stdout),
    }
}

fn ffuf_session_lost(outcome: &ToolOutcome) -> bool {
    let Some(results) = outcome.data.get("results").and_then(|v| v.as_array()) else {
        return false;
    };
    !results.is_empty()
        && results.iter().all(|r| {
            crate::auth::session_lost_heuristic(
                r.get("status").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("redirect_target")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
                "",
                r.get("url").and_then(|v| v.as_str()).unwrap_or(""),
            )
        })
}

/// Strip query values from a shown URL (parameter names only —
/// values may carry tokens and are not needed for inventory).
fn strip_query_values(url: &str) -> String {
    match url.split_once('?') {
        Some((base, query)) => {
            let mut names: Vec<String> = query
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| pair.split('=').next().unwrap_or("").to_string())
                .filter(|name| {
                    !name.is_empty()
                        && name.len() <= 64
                        && name.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']')
                        })
                })
                .collect();
            names.sort();
            names.dedup();
            if names.is_empty() {
                base.to_string()
            } else {
                format!("{base}?{}", names.join("&"))
            }
        }
        None => url.to_string(),
    }
}

/// Parse ffuf `-json` stdout (JSONL records; a whole-object
/// `{"results":[...]}` shape is also accepted defensively).
/// `commandline`/config fields are dropped by construction —
/// evidence is the sanitized result inventory, never raw stdout,
/// because file/stdout JSON can embed credentials (plan §6.1).
/// Soft-404 clustering is deterministic: identical
/// status/length/words/lines signatures in bulk are flagged
/// suspect, never silently dropped.
pub fn parse_ffuf(bytes: &[u8], scope: &crate::scope::NetworkScope) -> Result<ToolOutcome, String> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    let (records, malformed, capped) = if trimmed.is_empty() {
        (Vec::new(), 0, false)
    } else if let Ok(whole) = serde_json::from_str::<Value>(trimmed) {
        match whole.get("results").and_then(|v| v.as_array()) {
            Some(results) => (
                results
                    .iter()
                    .filter(|r| r.is_object())
                    .cloned()
                    .collect::<Vec<_>>(),
                0,
                false,
            ),
            None if whole.is_object() && whole.get("url").is_some() => (vec![whole], 0, false),
            None => parse_jsonl(bytes, 50_000),
        }
    } else {
        parse_jsonl(bytes, 50_000)
    };
    if records.is_empty() && malformed > 0 {
        return Err(format!(
            "no parseable ffuf JSON records ({malformed} malformed line(s))"
        ));
    }
    #[derive(Clone)]
    struct Row {
        input: String,
        url: String,
        status: u64,
        length: u64,
        words: u64,
        lines: u64,
        content_type: String,
        redirect: String,
    }
    let mut rows: Vec<Row> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut out_of_scope = 0usize;
    let mut redirect_out_of_scope = 0usize;
    for record in &records {
        let url_raw = clean_field(record.get("url"), 2048);
        if url_raw.is_empty() || !scope.verdict(&url_raw).allowed() {
            out_of_scope += 1;
            continue;
        }
        let input = record
            .get("input")
            .and_then(|i| {
                i.get("FUZZ")
                    .cloned()
                    .or_else(|| i.as_object().and_then(|obj| obj.values().next().cloned()))
            })
            .map(|v| clean_field(Some(&v), 120))
            .unwrap_or_default();
        let status = record.get("status").and_then(|v| v.as_u64()).unwrap_or(0);
        let url = strip_query_values(&url_raw);
        if !seen.insert(format!("{input}|{url}|{status}")) {
            continue;
        }
        let redirect_raw = clean_field(record.get("redirectlocation"), 500);
        let redirect = if redirect_raw.is_empty() {
            String::new()
        } else if scope.verdict(&redirect_raw).allowed() {
            strip_query_values(&redirect_raw)
        } else {
            // Redirect targets are never followed (-r off) and an
            // out-of-scope target is counted, never shown.
            redirect_out_of_scope += 1;
            String::new()
        };
        rows.push(Row {
            input,
            url,
            status,
            length: record.get("length").and_then(|v| v.as_u64()).unwrap_or(0),
            words: record.get("words").and_then(|v| v.as_u64()).unwrap_or(0),
            lines: record.get("lines").and_then(|v| v.as_u64()).unwrap_or(0),
            content_type: clean_field(record.get("content-type"), 80),
            redirect,
        });
    }
    // Soft-404 / wildcard clustering (deterministic, disclosed).
    let mut clusters: BTreeMap<String, u64> = BTreeMap::new();
    for row in &rows {
        *clusters
            .entry(format!(
                "{}|{}|{}|{}",
                row.status, row.length, row.words, row.lines
            ))
            .or_insert(0) += 1;
    }
    let suspect = |row: &Row| -> bool {
        row.status == 200
            && clusters
                .get(&format!(
                    "{}|{}|{}|{}",
                    row.status, row.length, row.words, row.lines
                ))
                .copied()
                .unwrap_or(0)
                >= 5
    };
    let soft404_suspects = rows.iter().filter(|r| suspect(r)).count() as u64;
    let mut observations = obs::Observations::default();
    for row in &rows {
        if let Some(ep) = obs::observe_endpoint(
            &mut observations,
            &row.url,
            json!({
                "status": row.status, "length": row.length,
                "content_type": row.content_type,
                "soft404_suspect": suspect(row),
            }),
        ) && !row.redirect.is_empty()
            && let Some((dst, _)) = obs::endpoint_asset(&row.redirect)
        {
            observations.edge(ep, dst, "links-to");
        }
    }
    let total = rows.len() as u64;
    let by_status = severity_counts(
        rows.iter()
            .map(|r| r.status.to_string())
            .collect::<Vec<_>>()
            .iter()
            .map(|s| s.as_str()),
    );
    // Interesting first: non-suspect, then 200/401/403, then URL.
    let mut shown_rows = rows.clone();
    shown_rows.sort_by(|a, b| {
        suspect(a)
            .cmp(&suspect(b))
            .then_with(|| {
                let rank = |s: u64| match s {
                    200 => 0,
                    401 | 403 => 1,
                    301 | 302 | 307 => 2,
                    _ => 3,
                };
                rank(a.status).cmp(&rank(b.status))
            })
            .then_with(|| a.url.cmp(&b.url))
    });
    let mut findings = Vec::new();
    for row in &rows {
        let haystack = format!("{} {}", row.input, row.url).to_ascii_lowercase();
        let (keyword, severity) = [
            (".git", "medium"),
            (".env", "medium"),
            ("wp-config", "medium"),
            ("credentials", "medium"),
            ("backup", "low"),
            ("phpinfo", "low"),
            ("admin", "low"),
            ("config", "low"),
        ]
        .into_iter()
        .find(|(keyword, _)| haystack.contains(keyword))
        .unwrap_or(("", ""));
        if !keyword.is_empty() && row.status != 404 && findings.len() < 10 {
            let mut f = finding(
                &format!("Discovered sensitive-looking path ({keyword}): {}", row.url),
                severity,
                &row.url,
                "low",
                "ffuf result re-validated in scope; content not fetched or verified",
            );
            // Wave C validation hint: exposed-file re-probe.
            if let Some(obj) = f.as_object_mut() {
                obj.insert(
                    "validation".into(),
                    json!({"class": "exposed-file", "keyword": keyword, "status": row.status}),
                );
            }
            findings.push(f);
        }
    }
    let handoff: Vec<String> = shown_rows
        .iter()
        .filter(|r| !suspect(r) && matches!(r.status, 200 | 401 | 403))
        .map(|r| r.url.clone())
        .take(20)
        .collect();
    let shown: Vec<Value> = shown_rows
        .iter()
        .take(40)
        .map(|row| {
            let mut value = json!({
                "input": row.input,
                "url": row.url,
                "status": row.status,
                "length": row.length,
                "words": row.words,
                "lines": row.lines,
                "content_type": row.content_type,
                "soft404_suspect": suspect(row),
            });
            if !row.redirect.is_empty()
                && let Some(obj) = value.as_object_mut()
            {
                obj.insert("redirect_target".into(), json!(row.redirect));
            }
            value
        })
        .collect();
    let shown_count = shown.len() as u64;
    let data = cap_data(
        json!({
            "results": shown,
            "findings": findings,
            "by_status": by_status,
            "handoff_targets": handoff,
            "counts_detail": {
                "results_in_scope": total,
                "out_of_scope_results": out_of_scope,
                "redirect_out_of_scope": redirect_out_of_scope,
                "soft404_suspects": soft404_suspects,
                "malformed_lines": malformed,
                "records_capped": capped,
            },
            "note": "query values stripped; command-line/config fields dropped; soft-404 suspects flagged by identical status/length/words/lines clusters, not dropped",
        }),
        850,
        &["results", "findings", "handoff_targets"],
    );
    let evidence_rows: Vec<Value> = rows
        .iter()
        .take(5000)
        .map(|row| {
            json!({
                "input": row.input, "url": row.url, "status": row.status,
                "length": row.length, "words": row.words, "lines": row.lines,
                "content_type": row.content_type,
                "soft404_suspect": suspect(row),
            })
        })
        .collect();
    let mut outcome = ToolOutcome::ok(
        format!(
            "ffuf: {total} in-scope result(s), {soft404_suspects} soft-404 suspect(s), {out_of_scope} out-of-scope excluded"
        ),
        data,
        Counts::new(total, shown_count),
        serde_json::to_vec(&json!({"results": evidence_rows})).unwrap_or_default(),
    );
    if malformed > 0 {
        outcome
            .warnings
            .push(format!("{malformed} malformed output line(s) skipped"));
    }
    outcome.observations = observations;
    if redirect_out_of_scope > 0 {
        outcome.warnings.push(format!(
            "{redirect_out_of_scope} redirect target(s) out of scope (not followed, not shown)"
        ));
    }
    Ok(outcome)
}

/// Vhost wordlist entries become DNS labels in the Host header:
/// single-label entries only (no dots/paths), bounded read.
pub fn validate_vhost_wordlist(path: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read ffuf wordlist for vhost validation: {e}"))?;
    if text.len() > 32 * 1024 * 1024 {
        return Err("ffuf wordlist over byte cap".into());
    }
    for line in text.lines() {
        let entry = line.trim();
        if entry.is_empty() {
            continue;
        }
        let valid = entry.len() <= 63
            && !entry.starts_with('-')
            && !entry.ends_with('-')
            && entry.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !valid {
            return Err(format!(
                "vhost wordlist entry '{}' is not a single DNS label; vhost mode needs a subdomain-label wordlist",
                crate::compact_summary(entry)
            ));
        }
    }
    Ok(())
}

/// Parse ffuf vhost-mode JSONL: candidate host is
/// `<input>.<vhost_domain>`, scope post-filtered (exclusions win;
/// out-of-scope candidates counted, never shown). Identical
/// status/length/words/lines clusters are wildcard-baseline
/// suspects (deterministic calibration, disclosed not dropped).
pub fn parse_ffuf_vhost(
    bytes: &[u8],
    scope: &crate::scope::NetworkScope,
    vhost_domain: &str,
) -> Result<ToolOutcome, String> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    let (records, malformed, capped) = if trimmed.is_empty() {
        (Vec::new(), 0, false)
    } else if let Ok(whole) = serde_json::from_str::<Value>(trimmed) {
        match whole.get("results").and_then(|v| v.as_array()) {
            Some(results) => (
                results
                    .iter()
                    .filter(|r| r.is_object())
                    .cloned()
                    .collect::<Vec<_>>(),
                0,
                false,
            ),
            None => parse_jsonl(bytes, 50_000),
        }
    } else {
        parse_jsonl(bytes, 50_000)
    };
    if records.is_empty() && malformed > 0 {
        return Err(format!(
            "no parseable ffuf JSON records ({malformed} malformed line(s))"
        ));
    }
    #[derive(Clone)]
    struct VRow {
        host: String,
        status: u64,
        length: u64,
        words: u64,
        lines: u64,
        redirect: String,
    }
    let mut rows: Vec<VRow> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut out_of_scope = 0usize;
    for record in &records {
        let input = record
            .get("input")
            .and_then(|i| {
                i.get("FUZZ")
                    .cloned()
                    .or_else(|| i.as_object().and_then(|obj| obj.values().next().cloned()))
            })
            .map(|v| clean_field(Some(&v), 63).to_ascii_lowercase())
            .unwrap_or_default();
        if input.is_empty() || !input.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            out_of_scope += 1;
            continue;
        }
        let host = format!("{input}.{vhost_domain}");
        if !scope.verdict(&host).allowed() {
            out_of_scope += 1;
            continue;
        }
        if !seen.insert(host.clone()) {
            continue;
        }
        let redirect_raw = clean_field(record.get("redirectlocation"), 500);
        let redirect = if !redirect_raw.is_empty() && scope.verdict(&redirect_raw).allowed() {
            strip_query_values(&redirect_raw)
        } else {
            String::new()
        };
        rows.push(VRow {
            host,
            status: record.get("status").and_then(|v| v.as_u64()).unwrap_or(0),
            length: record.get("length").and_then(|v| v.as_u64()).unwrap_or(0),
            words: record.get("words").and_then(|v| v.as_u64()).unwrap_or(0),
            lines: record.get("lines").and_then(|v| v.as_u64()).unwrap_or(0),
            redirect,
        });
    }
    // Wildcard-baseline clustering: the default vhost answers
    // identically for unknown labels.
    let mut clusters: BTreeMap<String, u64> = BTreeMap::new();
    for row in &rows {
        *clusters
            .entry(format!(
                "{}|{}|{}|{}",
                row.status, row.length, row.words, row.lines
            ))
            .or_insert(0) += 1;
    }
    let suspect = |row: &VRow| -> bool {
        clusters
            .get(&format!(
                "{}|{}|{}|{}",
                row.status, row.length, row.words, row.lines
            ))
            .copied()
            .unwrap_or(0)
            >= 5
    };
    let baseline_suspects = rows.iter().filter(|r| suspect(r)).count() as u64;
    let mut observations = obs::Observations::default();
    for row in &rows {
        if let Some(asset) = obs::host_asset(&row.host) {
            let parent = obs::parent_domain(&asset);
            observations.asset(
                asset,
                parent,
                json!({
                    "source": "ffuf_vhost", "status": row.status,
                    "wildcard_baseline_suspect": suspect(row),
                }),
            );
        }
    }
    let total = rows.len() as u64;
    let mut shown_rows = rows.clone();
    shown_rows.sort_by(|a, b| {
        suspect(a)
            .cmp(&suspect(b))
            .then_with(|| a.host.cmp(&b.host))
    });
    let shown: Vec<Value> = shown_rows
        .iter()
        .take(40)
        .map(|row| {
            let mut value = json!({
                "host": row.host, "status": row.status,
                "length": row.length, "words": row.words, "lines": row.lines,
                "wildcard_baseline_suspect": suspect(row),
            });
            if !row.redirect.is_empty()
                && let Some(obj) = value.as_object_mut()
            {
                obj.insert("redirect_target".into(), json!(row.redirect));
            }
            value
        })
        .collect();
    let shown_count = shown.len() as u64;
    let handoff: Vec<String> = shown_rows
        .iter()
        .filter(|r| !suspect(r))
        .map(|r| r.host.clone())
        .take(50)
        .collect();
    let data = cap_data(
        json!({
            "results": shown,
            "findings": [],
            "handoff_targets": handoff,
            "counts_detail": {
                "vhosts_in_scope": total,
                "wildcard_baseline_suspects": baseline_suspects,
                "out_of_scope_results": out_of_scope,
                "malformed_lines": malformed,
                "records_capped": capped,
            },
            "note": "vhost candidates are Host-header responses, not DNS-confirmed; wildcard-baseline suspects flagged by identical response clusters; redirects not followed",
        }),
        850,
        &["results", "handoff_targets"],
    );
    let evidence_rows: Vec<Value> = rows
        .iter()
        .take(5000)
        .map(|row| {
            json!({
                "host": row.host, "status": row.status, "length": row.length,
                "wildcard_baseline_suspect": suspect(row),
            })
        })
        .collect();
    let mut outcome = ToolOutcome::ok(
        format!(
            "ffuf vhost: {total} in-scope candidate(s), {baseline_suspects} wildcard-baseline suspect(s), {out_of_scope} out-of-scope excluded"
        ),
        data,
        Counts::new(total, shown_count),
        serde_json::to_vec(&json!({"results": evidence_rows})).unwrap_or_default(),
    );
    outcome.observations = observations;
    if malformed > 0 {
        outcome
            .warnings
            .push(format!("{malformed} malformed output line(s) skipped"));
    }
    Ok(outcome)
}

/// `tools doctor` wordlist check (plan §9.4): configured or not,
/// pre-flight summary, never the full path in JSON surfaces.
pub fn ffuf_wordlist_status(settings: &ExternalSettings) -> Value {
    match &settings.ffuf_wordlist {
        None => json!({
            "configured": false,
            "hint": "set tools.ffuf_wordlist to an operator-supplied local wordlist (never downloaded)",
        }),
        Some(path) => match preflight_wordlist(path, settings.ffuf_max_wordlist_entries) {
            Ok(preflight) => json!({
                "configured": true,
                "ok": true,
                "wordlist": preflight.disclosure(),
            }),
            Err(e) => json!({
                "configured": true,
                "ok": false,
                "error": e,
            }),
        },
    }
}

// --------------------------------------------------------------- whatweb

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct WhatwebArgs {
    /// Single in-scope target (host, host:port, or http(s) URL).
    target: String,
    /// 1 (default, light) or 3 (approval-gated intrusive). 4 is
    /// denied v1 (DX-9).
    #[serde(default = "aggression_one")]
    aggression: u64,
    /// Optional plugin allowlist (names only, never paths).
    #[serde(default)]
    plugins: Vec<String>,
    #[serde(default)]
    revalidate: bool,
}
fn aggression_one() -> u64 {
    1
}

/// Seed URL for a validated target (same convention as katana).
fn seed_url(target: &str) -> String {
    if target.contains("://") {
        return target.to_string();
    }
    let authority = target.split('/').next().unwrap_or(target);
    let port = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once("]:")
            .and_then(|(_, p)| p.parse::<u64>().ok())
    } else {
        authority
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u64>().ok())
    };
    match port {
        Some(443) => format!("https://{target}"),
        Some(_) => format!("http://{target}"),
        None => format!("https://{target}"),
    }
}

pub struct WhatwebFingerprint(pub(crate) Adapter);
impl Tool for WhatwebFingerprint {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "whatweb_fingerprint",
            description: "Fingerprint one in-scope URL with WhatWeb (-a 1 default; -a 3 intrusive, -a 4 denied).",
            parameters: json!({"type":"object","properties":{
                "target":{"type":"string"},
                "aggression":{"type":"integer","enum":[1,3],"default":1},
                "plugins":{"type":"array","items":{"type":"string"},"maxItems":20},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            risk_class: RiskClass::NetworkActive,
            allowed_modes: &[Mode::Lab, Mode::BugBounty],
            timeout_default: Duration::from_secs(300),
            timeout_max: Duration::from_secs(900),
            rate_limit_class: RateLimitClass::PerTarget,
        }
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: WhatwebArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if a.aggression == 4 {
            return Err(ToolError::validation(
                "WhatWeb aggression 4 is denied v1 (DX-9); use 1 (default) or 3 (approval-gated)",
            ));
        }
        if !matches!(a.aggression, 1 | 3) {
            return Err(ToolError::validation(
                "aggression must be 1 (default) or 3 (approval-gated intrusive); 4 is denied v1 (DX-9)",
            ));
        }
        // Single Rust-validated URL: no CIDR, no target files.
        if a.target.contains('/') && !a.target.contains("://") {
            return Err(ToolError::validation(
                "whatweb target must be a single host, host:port, or http(s) URL (no CIDR or target files)",
            ));
        }
        let target = validate_target(&a.target)?;
        let mut plugins: Vec<String> = Vec::new();
        for plugin in &a.plugins {
            let plugin = plugin.trim().to_string();
            let ok = !plugin.is_empty()
                && plugin.len() <= 64
                && plugin
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
            if !ok {
                return Err(ToolError::validation(format!(
                    "plugin '{plugin}' must be a bare plugin name (no paths or flags)"
                )));
            }
            if !plugins.contains(&plugin) {
                plugins.push(plugin);
            }
        }
        if plugins.len() > 20 {
            return Err(ToolError::validation("plugins capped at 20"));
        }
        plugins.sort();
        let adapter = self.0.clone();
        let risk = if a.aggression == 3 {
            RiskClass::Intrusive
        } else {
            RiskClass::NetworkActive
        };
        let normalized = with_auth_label(
            &adapter,
            json!({
                "target": target, "aggression": a.aggression,
                "plugins": plugins, "revalidate": a.revalidate,
            }),
        );
        let label = format!("{target} aggression={}", a.aggression);
        let mut cache_extra = vec![format!("whatweb@{}", adapter.version())];
        cache_extra.extend(adapter.auth_cache_extra());
        let (aggression, revalidate) = (a.aggression, a.revalidate);
        Ok(PreparedCall {
            tool: "whatweb_fingerprint".into(),
            risk_class: risk,
            target: Some(label),
            canonical_args: normalized.to_string(),
            normalized_args: normalized.clone(),
            args_redacted: normalized,
            scope_check: ScopeCheck::Network(target.clone()),
            cache_extra,
            revalidate,
            // Auth is disclosed as unused (unverified header
            // channel, Appendix C) — never guessed into argv.
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| {
                run_whatweb(&adapter, &target, aggression, &plugins, ctx)
            }),
        })
    }
}

fn run_whatweb(
    adapter: &Adapter,
    target: &str,
    aggression: u64,
    plugins: &[String],
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let Some(scope) = &ctx.scope else {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "network tools require a scope file (--scope); none is loaded",
        );
    };
    let url = seed_url(target);
    if !scope.verdict(&url).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "whatweb target URL is out of scope or excluded",
        );
    }
    let temp = match TempDir::new("whatweb") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let log_path = temp.0.join("whatweb.json");
    let rate = adapter.rate_capped_10(ctx);
    // Honest containment (plan §6.2): WhatWeb has no global req/s
    // limiter and no exclusion flag — single-target generation,
    // threads=1, injected wait, pinned redirects, and post-filter
    // are the containment. (Flag spellings unverified against a
    // real binary, Appendix C.)
    let wait = format!("{:.2}", 1.0 / rate as f64);
    let mut argv: Vec<String> = vec![
        url.clone(),
        "-a".into(),
        aggression.to_string(),
        "-t".into(),
        "1".into(),
        format!("--wait={wait}"),
        "--max-redirects=3".into(),
        format!("--log-json={}", log_path.to_string_lossy()),
    ];
    if !plugins.is_empty() {
        argv.push(format!("--plugins={}", plugins.join(",")));
    }
    let argv_refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let out = match run_argv(
        &binary,
        &argv_refs,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("whatweb", e),
    };
    if out.exit_status != Some(0) {
        let mut outcome = tool_failed("whatweb", &out);
        if let Some(material) = &adapter.settings.auth {
            outcome.raw = material.scrub_bytes(&outcome.raw);
            outcome.summary = material.scrub(&outcome.summary);
        }
        return outcome;
    }
    let log_bytes = std::fs::read(&log_path).unwrap_or_default();
    let log_bytes = match &adapter.settings.auth {
        Some(material) => material.scrub_bytes(&log_bytes),
        None => log_bytes,
    };
    match parse_whatweb(&log_bytes, scope, &url) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            if let Some(obj) = outcome.data.as_object_mut() {
                obj.insert("aggression".into(), json!(aggression));
                obj.insert("rate_per_second_cap".into(), json!(rate));
            }
            if adapter.settings.auth.is_some() {
                add_auth_disclosure(&mut outcome, adapter, None);
                outcome.warnings.push(
                    "auth profile not injected: WhatWeb header-channel spelling is unverified (Appendix C), so material is never guessed into argv; fingerprint is unauthenticated"
                        .into(),
                );
            }
            outcome.data = cap_data(outcome.data, 600, &["plugins", "findings", "technologies"]);
            outcome
        }
        Err(e) => parse_failed("whatweb", e, log_bytes),
    }
}

/// Parse WhatWeb `--log-json` output (array of target objects;
/// single-object and JSONL shapes accepted defensively). Plugin
/// evidence is capped/redacted, request config and cookie material
/// dropped by construction, redirect targets post-filtered.
/// Findings are informational/UNVERIFIED by construction.
pub fn parse_whatweb(
    bytes: &[u8],
    scope: &crate::scope::NetworkScope,
    target_url: &str,
) -> Result<ToolOutcome, String> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("empty whatweb JSON log".into());
    }
    let (records, malformed) = match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Array(items)) => (
            items
                .into_iter()
                .filter(|item| item.is_object())
                .collect::<Vec<_>>(),
            0usize,
        ),
        Ok(value) if value.is_object() => (vec![value], 0),
        _ => {
            let (records, malformed, _) = parse_jsonl(bytes, 1000);
            (records, malformed)
        }
    };
    if records.is_empty() {
        return Err(format!(
            "no parseable whatweb JSON records ({malformed} malformed line(s))"
        ));
    }
    let mut plugins: BTreeMap<String, Value> = BTreeMap::new();
    let mut technologies: Vec<String> = Vec::new();
    let mut out_of_scope = 0usize;
    let mut redirect_out_of_scope = 0usize;
    let mut http_status = 0u64;
    for record in &records {
        let record_target = clean_field(record.get("target"), 500);
        let check = if record_target.is_empty() {
            target_url
        } else {
            &record_target
        };
        if !scope.verdict(check).allowed() {
            out_of_scope += 1;
            continue;
        }
        if http_status == 0 {
            http_status = record
                .get("http_status")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
        }
        let Some(plugin_map) = record.get("plugins").and_then(|v| v.as_object()) else {
            continue;
        };
        for (name, detail) in plugin_map {
            let name = clean_field(Some(&Value::String(name.clone())), 80);
            if name.is_empty() {
                continue;
            }
            let strings = |key: &str| -> Vec<String> {
                detail
                    .get(key)
                    .and_then(|v| v.as_array())
                    .map(|items| {
                        items
                            .iter()
                            .take(3)
                            .map(|item| clean_field(Some(item), 120))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            if name.eq_ignore_ascii_case("RedirectLocation") {
                for location in strings("string") {
                    if scope.verdict(&location).allowed() {
                        plugins.entry(name.clone()).or_insert_with(
                            || json!({"name": name, "evidence": [strip_query_values(&location)]}),
                        );
                    } else {
                        redirect_out_of_scope += 1;
                    }
                }
                continue;
            }
            let versions = strings("version");
            let evidence = strings("string");
            let tech = if let Some(version) = versions.first() {
                format!("{name} {version}")
            } else {
                name.clone()
            };
            if !technologies.contains(&tech) {
                technologies.push(tech);
            }
            plugins.entry(name.clone()).or_insert_with(|| {
                let mut row = json!({"name": name});
                if let Some(obj) = row.as_object_mut() {
                    if !versions.is_empty() {
                        obj.insert("version".into(), json!(versions));
                    }
                    if !evidence.is_empty() {
                        obj.insert("evidence".into(), json!(evidence));
                    }
                }
                row
            });
        }
    }
    technologies.sort();
    let total = plugins.len() as u64;
    let mut findings = Vec::new();
    for row in plugins.values() {
        if findings.len() >= 10 {
            break;
        }
        if let Some(version) = row
            .get("version")
            .and_then(|v| v.as_array())
            .and_then(|v| v.first())
            .and_then(|v| v.as_str())
        {
            let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
            findings.push(finding(
                &format!("Technology fingerprint: {name} {version}"),
                "info",
                target_url,
                "low",
                "whatweb banner/plugin evidence, unverified; validate before reporting",
            ));
        }
    }
    let mut observations = obs::Observations::default();
    if let Some(ep) = obs::observe_endpoint(
        &mut observations,
        target_url,
        json!({"http_status": http_status}),
    ) {
        for row in plugins.values() {
            let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(tech) = obs::technology_asset(name) {
                observations.asset(tech.clone(), None, json!({"version": row.get("version")}));
                observations.edge(ep.clone(), tech, "runs-technology");
            }
        }
    }
    let shown_plugins: Vec<Value> = plugins.values().take(30).cloned().collect();
    let shown = shown_plugins.len() as u64;
    let data = cap_data(
        json!({
            "target": strip_query_values(target_url),
            "http_status": http_status,
            "plugins": shown_plugins,
            "technologies": technologies.iter().take(20).collect::<Vec<_>>(),
            "findings": findings,
            "counts_detail": {
                "plugins_in_scope": total,
                "out_of_scope_results": out_of_scope,
                "redirect_out_of_scope": redirect_out_of_scope,
                "malformed_lines": malformed,
            },
            "note": "fingerprint evidence is untrusted target data, informational/UNVERIFIED; technologies deduplicated within this envelope (cross-tool dedup with httpx happens at synthesis)",
        }),
        500,
        &["plugins", "findings", "technologies"],
    );
    let evidence = serde_json::to_vec(&json!({
        "target": strip_query_values(target_url),
        "plugins": plugins.values().collect::<Vec<_>>(),
        "technologies": technologies,
    }))
    .unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!(
            "whatweb: {total} plugin(s) for {} (status {http_status}), {out_of_scope} out-of-scope excluded",
            strip_query_values(target_url)
        ),
        data,
        Counts::new(total, shown),
        evidence,
    );
    outcome.observations = observations;
    if redirect_out_of_scope > 0 {
        outcome.warnings.push(format!(
            "{redirect_out_of_scope} redirect target(s) out of scope (counted, not shown)"
        ));
    }
    Ok(outcome)
}

// ----------------------------------------------------------------- trivy

/// Offline DB status (DX-10): operator-provisioned, age disclosed,
/// never downloaded inside a scan.
#[derive(Debug, Clone)]
pub struct TrivyDbInfo {
    pub present: bool,
    pub java_db_present: bool,
    pub updated_at_epoch: Option<u64>,
    pub age_days: Option<u64>,
    pub stale: bool,
    pub db_version: Option<String>,
    /// Hash of DB metadata + db file size/mtime: the cache-key
    /// component (DX-17 local content + DB version/age).
    pub component: String,
    pub cache_dir: PathBuf,
}

impl TrivyDbInfo {
    pub fn disclosure(&self) -> Value {
        json!({
            "present": self.present,
            "java_db_present": self.java_db_present,
            "updated_at": self.updated_at_epoch.map(crate::cache::format_rfc3339),
            "age_days": self.age_days,
            "stale": self.stale,
            "db_version": self.db_version,
            "offline_profile": true,
            "downloaded_in_scan": false,
        })
    }
}

pub fn trivy_cache_dir(settings: &ExternalSettings) -> PathBuf {
    if let Some(dir) = &settings.trivy_cache_dir {
        return dir.clone();
    }
    match std::env::var_os("HOME") {
        Some(home) if !home.is_empty() => PathBuf::from(home).join(".cache/trivy"),
        _ => PathBuf::from(".cache/trivy"),
    }
}

/// Probe the operator-provisioned DB metadata only (no trivy
/// execution, no network): `<cache>/db/metadata.json` +
/// `trivy.db`, `<cache>/java-db/metadata.json`. Field spellings
/// are Appendix-C unverified; unknown shapes degrade to
/// age-unknown, never to a fabricated age.
pub fn trivy_db_info(settings: &ExternalSettings) -> TrivyDbInfo {
    let cache_dir = trivy_cache_dir(settings);
    let metadata_path = cache_dir.join("db/metadata.json");
    let db_path = cache_dir.join("db/trivy.db");
    let metadata_bytes = std::fs::read(&metadata_path).unwrap_or_default();
    let db_meta = std::fs::metadata(&db_path).ok();
    let present = db_meta.is_some() || !metadata_bytes.is_empty();
    let java_db_present = cache_dir.join("java-db/metadata.json").is_file()
        || cache_dir.join("java-db/trivy-java.db").is_file();
    let metadata: Value = serde_json::from_slice(&metadata_bytes).unwrap_or_else(|_| json!({}));
    let field = |names: &[&str]| -> Option<String> {
        names.iter().find_map(|name| {
            metadata
                .get(*name)
                .and_then(|v| match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .filter(|s| !s.is_empty())
        })
    };
    let updated_at_epoch = field(&["UpdatedAt", "updated_at", "DownloadedAt", "downloaded_at"])
        .and_then(|text| crate::cache::parse_rfc3339(&text));
    let next_update_epoch =
        field(&["NextUpdate", "next_update"]).and_then(|text| crate::cache::parse_rfc3339(&text));
    let now = crate::cache::now_epoch_seconds();
    let age_days = updated_at_epoch.map(|updated| now.saturating_sub(updated) / 86_400);
    let stale = present
        && (age_days.is_some_and(|days| days > 3)
            || next_update_epoch.is_some_and(|next| next < now));
    let db_version = field(&["Version", "version", "DBVersion", "db_version"]);
    let mut component_input = metadata_bytes.clone();
    if let Some(meta) = &db_meta {
        component_input.extend_from_slice(
            format!(
                "|{}|{}",
                meta.len(),
                meta.modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            )
            .as_bytes(),
        );
    }
    let component = if present {
        format!(
            "trivy-db@{}@{}",
            crate::sha256_hex(&component_input),
            updated_at_epoch
                .map(|epoch| epoch.to_string())
                .unwrap_or_else(|| "age-unknown".into())
        )
    } else {
        "trivy-db@missing".to_string()
    };
    TrivyDbInfo {
        present,
        java_db_present,
        updated_at_epoch,
        age_days,
        stale,
        db_version,
        component,
        cache_dir,
    }
}

/// `tools doctor` DB line (plan §9.4).
pub fn trivy_db_status(settings: &ExternalSettings) -> Value {
    let info = trivy_db_info(settings);
    let mut value = info.disclosure();
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "cache_dir".into(),
            json!(info.cache_dir.display().to_string()),
        );
        if !info.present {
            obj.insert(
                "hint".into(),
                json!("provision the trivy DB as a separate explicit operator step (trivy --download-db-only) or set tools.trivy_cache_dir; RustySec never downloads it during a scan"),
            );
        }
    }
    value
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrivyArgs {
    #[serde(default = "dot_path")]
    path: String,
    /// fs (default) or config — local only (DX-10). Remote repo,
    /// k8s, image/registry pulls are denied v1 by construction.
    #[serde(default = "fs_profile")]
    profile: String,
    #[serde(default = "default_scanners")]
    scanners: Vec<String>,
    #[serde(default = "default_severities")]
    severity: Vec<String>,
    #[serde(default)]
    ignore_unfixed: bool,
    #[serde(default)]
    revalidate: bool,
}
fn dot_path() -> String {
    ".".into()
}
fn fs_profile() -> String {
    "fs".into()
}
fn default_scanners() -> Vec<String> {
    vec!["vuln".into(), "misconfig".into()]
}
fn default_severities() -> Vec<String> {
    ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

pub struct TrivyScan(pub(crate) Adapter);
impl Tool for TrivyScan {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "trivy_scan",
            description: "Local trivy fs/config scan (offline DB profile mandatory; DB age disclosed, never downloaded).",
            parameters: json!({"type":"object","properties":{
                "path":{"type":"string","default":"."},
                "profile":{"type":"string","enum":["fs","config"],"default":"fs"},
                "scanners":{"type":"array","items":{"type":"string","enum":["vuln","misconfig","secret","license"]},"default":["vuln","misconfig"]},
                "severity":{"type":"array","items":{"type":"string","enum":["UNKNOWN","LOW","MEDIUM","HIGH","CRITICAL"]}},
                "ignore_unfixed":{"type":"boolean","default":false},
                "revalidate":{"type":"boolean","default":false}},
                "additionalProperties":false}),
            risk_class: RiskClass::ReadOnly,
            allowed_modes: &[Mode::Lab, Mode::BugBounty, Mode::Audit],
            timeout_default: Duration::from_secs(300),
            timeout_max: Duration::from_secs(900),
            rate_limit_class: RateLimitClass::Local,
        }
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: TrivyArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if !matches!(a.profile.as_str(), "fs" | "config") {
            return Err(ToolError::validation(
                "profile must be fs|config (local only; remote repo/k8s/image scanning is denied v1, DX-10)",
            ));
        }
        if a.path.trim().is_empty() || a.path.contains('\0') || a.path.contains("://") {
            return Err(ToolError::validation(
                "path must be a local filesystem path (remote URLs are denied v1, DX-10)",
            ));
        }
        let scanner_order = ["vuln", "misconfig", "secret", "license"];
        let mut scanners: Vec<String> = Vec::new();
        for scanner in &a.scanners {
            let scanner = scanner.trim().to_ascii_lowercase();
            if !scanner_order.contains(&scanner.as_str()) {
                return Err(ToolError::validation(format!(
                    "scanner '{scanner}' must be vuln|misconfig|secret|license"
                )));
            }
            if !scanners.contains(&scanner) {
                scanners.push(scanner);
            }
        }
        if scanners.is_empty() {
            return Err(ToolError::validation("scanners must not be empty"));
        }
        scanners.sort_by_key(|s| scanner_order.iter().position(|o| o == s).unwrap_or(9));
        if a.profile == "config" && scanners != ["misconfig"] {
            return Err(ToolError::validation(
                "config profile is misconfig-only; use profile=fs for vuln/secret/license scanners",
            ));
        }
        let severity_order = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
        let mut severity: Vec<String> = Vec::new();
        for level in &a.severity {
            let level = level.trim().to_ascii_uppercase();
            if !severity_order.contains(&level.as_str()) {
                return Err(ToolError::validation(format!(
                    "severity '{level}' must be UNKNOWN|LOW|MEDIUM|HIGH|CRITICAL"
                )));
            }
            if !severity.contains(&level) {
                severity.push(level);
            }
        }
        if severity.is_empty() {
            return Err(ToolError::validation("severity must not be empty"));
        }
        severity.sort_by_key(|s| severity_order.iter().position(|o| o == s).unwrap_or(9));
        let adapter = self.0.clone();
        // DB age is part of the approved/audited call (DX-10).
        let db = trivy_db_info(&adapter.settings);
        let normalized = with_auth_label(
            &adapter,
            json!({
                "path": a.path, "profile": a.profile, "scanners": scanners,
                "severity": severity, "ignore_unfixed": a.ignore_unfixed,
                "db": db.disclosure(), "revalidate": a.revalidate,
            }),
        );
        let cache_extra = vec![format!("trivy@{}", adapter.version()), db.component.clone()];
        let validated = TrivyArgs {
            scanners,
            severity,
            ..a.clone()
        };
        let revalidate = a.revalidate;
        Ok(PreparedCall {
            tool: "trivy_scan".into(),
            risk_class: RiskClass::ReadOnly,
            target: Some(a.path.clone()),
            canonical_args: normalized.to_string(),
            normalized_args: normalized.clone(),
            args_redacted: normalized,
            scope_check: ScopeCheck::Filesystem(vec![a.path.clone()]),
            cache_extra,
            revalidate,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |ctx, resolved| {
                run_trivy(&adapter, &validated, &db, ctx, &resolved[0])
            }),
        })
    }
}

fn run_trivy(
    adapter: &Adapter,
    args: &TrivyArgs,
    approved_db: &TrivyDbInfo,
    ctx: &ToolContext,
    resolved: &Path,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    if !resolved.exists() {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("path does not exist: {}", resolved.display()),
        );
    }
    let db = trivy_db_info(&adapter.settings);
    if !db.present {
        return ToolOutcome::error(
            ErrorCode::ToolMissing,
            format!(
                "trivy vulnerability DB not provisioned in {} — provision it as a separate explicit operator step (trivy --download-db-only) or set tools.trivy_cache_dir; RustySec never downloads the DB during a scan (DX-10)",
                db.cache_dir.display()
            ),
        );
    }
    if approved_db.present && db.component != approved_db.component {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            "trivy DB changed since approval; re-run so the disclosed DB age matches the scan",
        );
    }
    let temp = match TempDir::new("trivy") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let report = temp.0.join("report.json");
    let report_s = report.to_string_lossy().to_string();
    let cache_s = db.cache_dir.to_string_lossy().to_string();
    let target_s = resolved.to_string_lossy().to_string();
    // Ambient-config suppression: explicit controlled config so a
    // stray trivy.yaml cannot widen/narrow the scan silently.
    // (Spelling/format unverified against a real binary.)
    let config_path = temp.0.join("trivy.yaml");
    if let Err(e) = std::fs::write(&config_path, "{}\n") {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("cannot write controlled trivy config: {e}"),
        );
    }
    let config_s = config_path.to_string_lossy().to_string();
    let timeout_s = format!("{}s", ctx.timeout.as_secs().max(1));
    // Mandatory offline profile (DX-10). Denied and unreachable:
    // repo/k8s/image/rootfs/vm subcommands, --download-db-only /
    // --download-java-db-only, --server/--token, registry pulls.
    let mut argv: Vec<String> = vec![
        args.profile.clone(),
        "--format".into(),
        "json".into(),
        "--output".into(),
        report_s,
        "--cache-dir".into(),
        cache_s,
        "--config".into(),
        config_s,
        "--skip-db-update".into(),
        "--skip-java-db-update".into(),
        "--skip-check-update".into(),
        "--offline-scan".into(),
        "--skip-version-check".into(),
        "--disable-telemetry".into(),
        "--list-all-pkgs=false".into(),
        "--timeout".into(),
        timeout_s,
        "--quiet".into(),
        "--severity".into(),
        args.severity.join(","),
    ];
    if args.profile == "fs" {
        argv.push("--scanners".into());
        argv.push(args.scanners.join(","));
    }
    if args.ignore_unfixed {
        argv.push("--ignore-unfixed".into());
    }
    argv.push(target_s);
    let argv_refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let out = match run_argv(
        &binary,
        &argv_refs,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("trivy", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("trivy", &out);
    }
    let report_bytes = std::fs::read(&report).unwrap_or_else(|_| out.stdout.clone());
    let suppressions = trivy_suppression_disclosure(resolved);
    match parse_trivy(&report_bytes, &resolved.to_string_lossy()) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            if let Some(obj) = outcome.data.as_object_mut() {
                obj.insert("profile".into(), json!(args.profile));
                obj.insert("scanners".into(), json!(args.scanners));
                obj.insert("db".into(), db.disclosure());
                obj.insert("suppression_disclosure".into(), json!(suppressions));
            }
            if db.stale {
                outcome.warnings.push(format!(
                    "trivy DB is stale (age {} day(s)); findings may miss recent vulnerabilities — re-provision the DB as a separate operator step",
                    db.age_days
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| "unknown".into())
                ));
            } else if db.age_days.is_none() {
                outcome.warnings.push(
                    "trivy DB age unknown (metadata timestamp unparseable); treat coverage as unverified"
                        .into(),
                );
            }
            if !suppressions.is_empty() {
                outcome.warnings.push(
                    "target-local trivy config/ignore present (untrusted): findings may be suppressed"
                        .into(),
                );
            }
            if adapter.settings.auth.is_some() {
                add_auth_disclosure(&mut outcome, adapter, None);
                outcome.warnings.push(
                    "auth profile not injected: trivy_scan is a local scan and never receives session material"
                        .into(),
                );
            }
            outcome.data = cap_data(outcome.data, 1500, &["findings"]);
            outcome
        }
        Err(e) => parse_failed("trivy", e, report_bytes),
    }
}

fn trivy_suppression_disclosure(root: &Path) -> Vec<String> {
    let base = if root.is_dir() {
        root.to_path_buf()
    } else {
        root.parent().map(|p| p.to_path_buf()).unwrap_or_default()
    };
    ["trivy.yaml", ".trivyignore", ".trivyignore.yaml"]
        .iter()
        .filter(|name| base.join(name).exists())
        .map(|name| format!("{name} present in target (untrusted, may suppress findings)"))
        .collect()
}

fn severity_rank(severity: &str) -> u64 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn normalize_severity(raw: &str) -> &'static str {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => "critical",
        "HIGH" => "high",
        "MEDIUM" => "medium",
        "LOW" => "low",
        _ => "info",
    }
}

/// Relativize an asset path against the scanned root; absolute
/// paths outside it collapse to their last components so the
/// operator's home layout never reaches the envelope.
fn sanitize_asset(raw: &str, root: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    if let Some(rest) = raw.strip_prefix(root) {
        let rest = rest.trim_start_matches('/');
        if !rest.is_empty() {
            return rest.to_string();
        }
    }
    if raw.starts_with('/') {
        let parts: Vec<&str> = raw.split('/').filter(|p| !p.is_empty()).collect();
        let keep = parts.len().saturating_sub(3);
        return parts[keep..].join("/");
    }
    raw.to_string()
}

/// Parse trivy JSON results into normalized findings (DX-10):
/// CVE/package/installed/fixed/severity for vulnerabilities,
/// misconfig/secret/license rows with code/match fields dropped
/// before persistence, dedup across targets. Evidence is the
/// sanitized findings inventory, never the raw report.
pub fn parse_trivy(bytes: &[u8], root: &str) -> Result<ToolOutcome, String> {
    let text = String::from_utf8_lossy(bytes);
    if text.trim().is_empty() {
        return Err("empty trivy JSON report".into());
    }
    let value: Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid trivy JSON report: {e}"))?;
    if !value.is_object() {
        return Err("trivy JSON report is not an object".into());
    }
    let results = value
        .get("Results")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    // Dedup key -> (finding, target count).
    let mut by_key: BTreeMap<String, (Value, u64)> = BTreeMap::new();
    let mut secret_findings = 0u64;
    let mut targets_seen = std::collections::BTreeSet::new();
    let insert = |key: String, finding: Value, by_key: &mut BTreeMap<String, (Value, u64)>| {
        let entry = by_key.entry(key).or_insert_with(|| (finding, 0));
        entry.1 += 1;
    };
    for result in &results {
        let target = sanitize_asset(&clean_field(result.get("Target"), 300), root);
        if !target.is_empty() {
            targets_seen.insert(target.clone());
        }
        let class = clean_field(result.get("Class"), 60);
        if let Some(vulns) = result.get("Vulnerabilities").and_then(|v| v.as_array()) {
            for vuln in vulns {
                let id = clean_field(vuln.get("VulnerabilityID"), 80);
                let pkg = clean_field(vuln.get("PkgName"), 120);
                let installed = clean_field(vuln.get("InstalledVersion"), 80);
                let fixed = clean_field(vuln.get("FixedVersion"), 80);
                let severity = normalize_severity(&clean_field(vuln.get("Severity"), 20));
                let title = clean_field(vuln.get("Title"), 200);
                let mut row = finding(
                    &format!("{id} in {pkg} {installed}: {title}"),
                    severity,
                    &target,
                    "medium",
                    "local trivy scan inside audit roots; offline DB, unverified",
                );
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("cve_id".into(), json!(id));
                    obj.insert("package".into(), json!(pkg));
                    obj.insert("installed_version".into(), json!(installed));
                    obj.insert("fixed_version".into(), json!(fixed));
                    obj.insert("class".into(), json!(class));
                    let url = clean_field(vuln.get("PrimaryURL"), 300);
                    if url.starts_with("https://") {
                        obj.insert("primary_url".into(), json!(strip_query_values(&url)));
                    }
                    obj.insert(
                        "remediation".into(),
                        json!(if fixed.is_empty() {
                            "no fixed version reported by trivy DB".to_string()
                        } else {
                            format!("upgrade {pkg} to {fixed}")
                        }),
                    );
                }
                insert(
                    format!("vuln|{id}|{pkg}|{installed}|{fixed}"),
                    row,
                    &mut by_key,
                );
            }
        }
        if let Some(misconfigs) = result.get("Misconfigurations").and_then(|v| v.as_array()) {
            for misconfig in misconfigs {
                if clean_field(misconfig.get("Status"), 20).eq_ignore_ascii_case("PASS") {
                    continue;
                }
                let id = clean_field(misconfig.get("ID"), 80);
                let title = clean_field(misconfig.get("Title"), 200);
                let severity = normalize_severity(&clean_field(misconfig.get("Severity"), 20));
                let cause = misconfig
                    .get("CauseMetadata")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let resource = sanitize_asset(&clean_field(cause.get("Resource"), 200), root);
                let line = cause.get("StartLine").and_then(|v| v.as_u64()).unwrap_or(0);
                let asset = if resource.is_empty() {
                    target.clone()
                } else if line > 0 {
                    format!("{resource}:{line}")
                } else {
                    resource.clone()
                };
                let mut row = finding(
                    &format!("{id}: {title}"),
                    severity,
                    &asset,
                    "medium",
                    "local trivy config scan inside audit roots; code snippet dropped",
                );
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("rule_id".into(), json!(id));
                    obj.insert("class".into(), json!("misconfig"));
                    let resolution = clean_field(misconfig.get("Resolution"), 240);
                    if !resolution.is_empty() {
                        obj.insert("remediation".into(), json!(resolution));
                    }
                }
                insert(format!("misconfig|{id}|{asset}"), row, &mut by_key);
            }
        }
        if let Some(secrets) = result.get("Secrets").and_then(|v| v.as_array()) {
            for secret in secrets {
                // Match/Code fields are dropped by construction.
                let rule = clean_field(secret.get("RuleID"), 120);
                let severity = normalize_severity(&clean_field(secret.get("Severity"), 20));
                let line = secret
                    .get("StartLine")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let asset = if line > 0 {
                    format!("{target}:{line}")
                } else {
                    target.clone()
                };
                let mut row = finding(
                    &format!("Secret pattern ({rule}) reported by trivy"),
                    severity,
                    &asset,
                    "medium",
                    "local trivy secret scan; matched value dropped before persistence",
                );
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("rule_id".into(), json!(rule));
                    obj.insert("class".into(), json!("secret"));
                }
                secret_findings += 1;
                insert(format!("secret|{rule}|{asset}"), row, &mut by_key);
            }
        }
        if let Some(licenses) = result.get("Licenses").and_then(|v| v.as_array()) {
            for license in licenses {
                let name = clean_field(license.get("Name"), 120);
                let pkg = clean_field(license.get("PkgName"), 120);
                let severity = normalize_severity(&clean_field(license.get("Severity"), 20));
                let mut row = finding(
                    &format!("License {name} in {pkg}"),
                    severity,
                    &target,
                    "low",
                    "local trivy license scan; review obligation manually",
                );
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("class".into(), json!("license"));
                    obj.insert("package".into(), json!(pkg));
                }
                insert(format!("license|{name}|{pkg}"), row, &mut by_key);
            }
        }
    }
    let mut findings: Vec<Value> = by_key
        .into_values()
        .map(|(mut row, target_count)| {
            if target_count > 1
                && let Some(obj) = row.as_object_mut()
            {
                obj.insert("targets_count".into(), json!(target_count));
            }
            row
        })
        .collect();
    findings.sort_by(|a, b| {
        let rank = |row: &Value| {
            severity_rank(
                row.get("severity")
                    .and_then(|v| v.as_str())
                    .unwrap_or("info"),
            )
        };
        rank(a).cmp(&rank(b)).then_with(|| {
            a.get("title")
                .and_then(|v| v.as_str())
                .cmp(&b.get("title").and_then(|v| v.as_str()))
        })
    });
    let total = findings.len() as u64;
    let mut observations = obs::Observations::default();
    for target in &targets_seen {
        if let Some(asset) = obs::file_asset(target) {
            observations.asset(asset, None, json!({"source": "trivy"}));
        }
    }
    for finding in &findings {
        let class = finding.get("class").and_then(|v| v.as_str()).unwrap_or("");
        let pkg = finding
            .get("package")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let installed = finding
            .get("installed_version")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if let Some(asset) = obs::package_asset(pkg, installed) {
            observations.asset(
                asset.clone(),
                None,
                json!({"cve_id": finding.get("cve_id")}),
            );
            if finding.get("cve_id").is_some() {
                observations.coverage.push(obs::CoverageSignal {
                    asset,
                    vuln_class: "cve".into(),
                    finding: true,
                });
            }
        } else {
            let asset_field = finding.get("asset").and_then(|v| v.as_str()).unwrap_or("");
            let file = asset_field
                .rsplit_once(':')
                .filter(|(_, tail)| tail.chars().all(|c| c.is_ascii_digit()))
                .map(|(f, _)| f)
                .unwrap_or(asset_field);
            if let Some(asset) = obs::file_asset(file) {
                observations.asset(asset.clone(), None, json!({"class": class}));
                let vuln_class = match class {
                    "secret" => Some("secrets"),
                    "misconfig" => Some("misconfig"),
                    _ => None,
                };
                if let Some(vuln_class) = vuln_class {
                    observations.coverage.push(obs::CoverageSignal {
                        asset,
                        vuln_class: vuln_class.into(),
                        finding: true,
                    });
                }
            }
        }
    }
    let by_severity = severity_counts(
        findings
            .iter()
            .filter_map(|f| f.get("severity").and_then(|v| v.as_str())),
    );
    let by_class = severity_counts(
        findings
            .iter()
            .filter_map(|f| f.get("class").and_then(|v| v.as_str())),
    );
    let shown_findings: Vec<Value> = findings.iter().take(25).cloned().collect();
    let shown = shown_findings.len() as u64;
    let data = cap_data(
        json!({
            "findings": shown_findings,
            "by_severity": by_severity,
            "by_class": by_class,
            "counts_detail": {
                "findings": total,
                "targets": targets_seen.len(),
                "secret_findings": secret_findings,
            },
            "note": "secret match/code fields dropped; evidence holds the sanitized findings inventory only",
        }),
        1350,
        &["findings"],
    );
    let mut outcome = ToolOutcome::ok(
        format!(
            "trivy: {total} finding(s) across {} target(s), secret values dropped",
            targets_seen.len()
        ),
        data,
        Counts::new(total, shown),
        serde_json::to_vec(&json!({"findings": findings})).unwrap_or_default(),
    );
    outcome.contains_secret_patterns = secret_findings > 0;
    outcome.observations = observations;
    Ok(outcome)
}

/// Register Wave B adapters (called from `register_adapters`).
pub fn register_wave_b(registry: &mut crate::Registry, settings: &ExternalSettings) {
    registry.register(Box::new(FfufDiscover(Adapter::new(
        "ffuf_discover",
        settings,
    ))));
    registry.register(Box::new(WhatwebFingerprint(Adapter::new(
        "whatweb_fingerprint",
        settings,
    ))));
    registry.register(Box::new(TrivyScan(Adapter::new("trivy_scan", settings))));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthVault;
    use crate::policy::{ApprovalDecision, ApprovalHandler, GateConfig, MemoryAuditSink};
    use crate::scope::NetworkScope;
    use crate::{PolicyGate, Registry};
    use std::collections::BTreeMap;
    use std::path::Path;

    fn scope() -> NetworkScope {
        NetworkScope::parse(
            "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\",\"127.0.0.1:8080\"]\nexclusions=[\"admin.example.com\"]\nrate_limit_per_target_per_minute=300\n",
        )
        .unwrap()
    }

    fn fixture(tool: &str, file: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(tool)
            .join(file);
        std::fs::read(path).unwrap()
    }

    #[test]
    fn ffuf_parser_golden_post_filter_and_secrecy() {
        let out = parse_ffuf(&fixture("ffuf", "results.jsonl"), &scope()).unwrap();
        // admin (deduped), .git/config, old, login = 4; evil out.
        assert_eq!(out.counts.total, 4, "{}", out.data);
        assert_eq!(out.data["counts_detail"]["out_of_scope_results"], 1);
        assert_eq!(out.data["counts_detail"]["redirect_out_of_scope"], 1);
        assert_eq!(out.data["counts_detail"]["malformed_lines"], 1);
        assert_eq!(out.data["by_status"]["200"], 2);
        let data = out.data.to_string();
        let raw = String::from_utf8_lossy(&out.raw).to_string();
        for secret in [
            "synthetic-session-value-0001",
            "synthetic-session-value-0002",
            "commandline",
            "evil.other.com",
            "token=",
        ] {
            assert!(!data.contains(secret), "envelope leaks {secret}: {data}");
            assert!(!raw.contains(secret), "evidence leaks {secret}: {raw}");
        }
        // Sensitive-path findings, query param names only.
        assert!(data.contains(".git"), "{data}");
        assert!(data.contains("login?next&token"), "{data}");
        assert!(data.len() <= 1000 * 4, "{}", data.len());
        // Whole-object results shape also parses, commandline dropped.
        let whole = br#"{"commandline":"ffuf -b synthetic-session-value-0001","config":{},"results":[{"input":{"FUZZ":"admin"},"status":200,"length":10,"words":2,"lines":1,"url":"http://127.0.0.1:8080/admin"}]}"#;
        let out = parse_ffuf(whole, &scope()).unwrap();
        assert_eq!(out.counts.total, 1);
        assert!(!out.data.to_string().contains("synthetic-session"));
        assert!(!String::from_utf8_lossy(&out.raw).contains("synthetic-session"));
        // Empty output = zero results; garbage = parse failure.
        assert_eq!(parse_ffuf(b"", &scope()).unwrap().counts.total, 0);
        assert!(parse_ffuf(b"not json\n", &scope()).is_err());
    }

    #[test]
    fn ffuf_soft404_clustering_and_huge_input() {
        let mut jsonl = String::new();
        for i in 0..6 {
            jsonl.push_str(&format!(
                "{{\"input\":{{\"FUZZ\":\"nope{i}\"}},\"status\":200,\"length\":555,\"words\":50,\"lines\":20,\"url\":\"http://127.0.0.1:8080/nope{i}\"}}\n"
            ));
        }
        jsonl.push_str(
            "{\"input\":{\"FUZZ\":\"real\"},\"status\":200,\"length\":999,\"words\":90,\"lines\":30,\"url\":\"http://127.0.0.1:8080/real\"}\n",
        );
        let out = parse_ffuf(jsonl.as_bytes(), &scope()).unwrap();
        assert_eq!(out.data["counts_detail"]["soft404_suspects"], 6);
        // Non-suspect sorts first and is the only handoff target.
        assert_eq!(out.data["results"][0]["input"], "real");
        assert_eq!(out.data["handoff_targets"].as_array().unwrap().len(), 1);
        // Huge input stays capped.
        let mut huge = String::new();
        for i in 0..20_000 {
            huge.push_str(&format!(
                "{{\"input\":{{\"FUZZ\":\"p{i}\"}},\"status\":200,\"length\":{i},\"words\":1,\"lines\":1,\"url\":\"http://127.0.0.1:8080/p{i}\"}}\n"
            ));
        }
        let out = parse_ffuf(huge.as_bytes(), &scope()).unwrap();
        assert_eq!(out.counts.total, 20_000);
        assert!(out.data.to_string().len() <= 1000 * 4);
    }

    #[test]
    fn whatweb_parser_golden_post_filter_and_secrecy() {
        let out = parse_whatweb(
            &fixture("whatweb", "fingerprint.json"),
            &scope(),
            "http://127.0.0.1:8080/",
        )
        .unwrap();
        // Apache, PHP, HTTPServer, Title, Country = 5 (redirect
        // out-of-scope counted, evil target dropped).
        assert_eq!(out.counts.total, 5, "{}", out.data);
        assert_eq!(out.data["counts_detail"]["out_of_scope_results"], 1);
        assert_eq!(out.data["counts_detail"]["redirect_out_of_scope"], 1);
        assert_eq!(out.data["http_status"], 200);
        let data = out.data.to_string();
        let raw = String::from_utf8_lossy(&out.raw).to_string();
        for secret in ["synthetic-session-value-0001", "evil.other.com", "nginx"] {
            assert!(!data.contains(secret), "envelope leaks {secret}: {data}");
            assert!(!raw.contains(secret), "evidence leaks {secret}: {raw}");
        }
        assert!(data.contains("Apache 2.4.57"), "{data}");
        assert!(
            data.contains("UNVERIFIED") || data.contains("unverified"),
            "{data}"
        );
        assert!(data.len() <= 600 * 4, "{}", data.len());
        assert!(parse_whatweb(b"", &scope(), "http://127.0.0.1:8080/").is_err());
        assert!(parse_whatweb(b"garbage", &scope(), "http://127.0.0.1:8080/").is_err());
    }

    #[test]
    fn trivy_parser_golden_dedup_and_secrecy() {
        let out = parse_trivy(&fixture("trivy", "report.json"), "/home/operator/app").unwrap();
        // CVE (deduped), misconfig, secret, license = 4.
        assert_eq!(out.counts.total, 4, "{}", out.data);
        assert_eq!(out.data["by_severity"]["critical"], 1);
        assert_eq!(out.data["by_class"]["secret"], 1);
        assert_eq!(out.data["counts_detail"]["secret_findings"], 1);
        assert!(out.contains_secret_patterns);
        let data = out.data.to_string();
        let raw = String::from_utf8_lossy(&out.raw).to_string();
        for secret in ["synthetic-secret-value-0000", "api_key =", "FROM debian"] {
            assert!(!data.contains(secret), "envelope leaks {secret}: {data}");
            assert!(!raw.contains(secret), "evidence leaks {secret}: {raw}");
        }
        // Normalized CVE fields + remediation from fixed version.
        let first = &out.data["findings"][0];
        assert_eq!(first["cve_id"], "CVE-2021-44228");
        assert_eq!(first["package"], "log4j-core");
        assert_eq!(first["installed_version"], "2.14.1");
        assert_eq!(first["fixed_version"], "2.17.1");
        assert_eq!(first["status"], "unverified");
        assert!(data.contains("upgrade log4j-core to 2.17.1"), "{data}");
        assert!(data.len() <= 1500 * 4, "{}", data.len());
        // Absolute asset paths relativized / collapsed.
        assert_eq!(
            sanitize_asset("/home/operator/app/src/main.rs", "/home/operator/app"),
            "src/main.rs"
        );
        assert_eq!(
            sanitize_asset("/home/operator/secret/project/file.txt", "/elsewhere"),
            "secret/project/file.txt"
        );
        assert!(parse_trivy(b"", ".").is_err());
        assert!(parse_trivy(b"[]", ".").is_err());
        assert_eq!(
            parse_trivy(br#"{"SchemaVersion":2,"Results":null}"#, ".")
                .unwrap()
                .counts
                .total,
            0
        );
    }

    #[test]
    fn wordlist_preflight_caps_and_safety() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("words.txt");
        std::fs::write(&list, "admin\nlogin\n\nrobots.txt\n").unwrap();
        let preflight = preflight_wordlist(&list, 100_000).unwrap();
        assert_eq!(preflight.entries, 3);
        assert_eq!(preflight.name, "words.txt");
        assert_eq!(preflight.sha256.len(), 64);
        // Entry cap, URL refusal, escape entries, missing file.
        assert!(preflight_wordlist(&list, 2).is_err());
        assert!(preflight_wordlist(Path::new("https://example.com/words.txt"), 10).is_err());
        for bad in [
            "../etc/passwd\n",
            "http://evil.other.com/x\n",
            "a b\n",
            "FUZZ\n",
        ] {
            std::fs::write(&list, bad).unwrap();
            assert!(preflight_wordlist(&list, 10).is_err(), "{bad:?}");
        }
        assert!(preflight_wordlist(&dir.path().join("missing.txt"), 10).is_err());
        // Volume estimate math (DX-7).
        let volume = ffuf_volume_estimate(1000, 2, 10);
        assert_eq!(volume["estimated_requests"], 3000);
        assert_eq!(volume["estimated_seconds_at_cap"], 300);
        assert_eq!(volume["auto_calibration_probes"], 0);
        assert_eq!(volume["may_truncate_at_maxtime"], false);
        assert_eq!(
            ffuf_volume_estimate(100_000, 0, 10)["may_truncate_at_maxtime"],
            true
        );
    }

    #[test]
    fn trivy_db_info_age_stale_and_missing() {
        let dir = tempfile::tempdir().unwrap();
        let settings = ExternalSettings {
            trivy_cache_dir: Some(dir.path().to_path_buf()),
            ..ExternalSettings::default()
        };
        let info = trivy_db_info(&settings);
        assert!(!info.present);
        assert_eq!(info.component, "trivy-db@missing");
        // Provision a fake DB with a 10-day-old metadata stamp.
        std::fs::create_dir_all(dir.path().join("db")).unwrap();
        std::fs::write(dir.path().join("db/trivy.db"), b"fake-db").unwrap();
        let updated = crate::cache::now_epoch_seconds() - 10 * 86_400;
        std::fs::write(
            dir.path().join("db/metadata.json"),
            format!(
                "{{\"Version\":2,\"UpdatedAt\":\"{}\",\"NextUpdate\":\"{}\"}}",
                crate::cache::format_rfc3339(updated),
                crate::cache::format_rfc3339(updated + 3600)
            ),
        )
        .unwrap();
        let info = trivy_db_info(&settings);
        assert!(info.present);
        assert_eq!(info.age_days, Some(10));
        assert!(info.stale);
        assert_eq!(info.db_version.as_deref(), Some("2"));
        assert!(info.component.starts_with("trivy-db@"));
        let disclosure = info.disclosure().to_string();
        assert!(
            disclosure.contains("\"offline_profile\":true"),
            "{disclosure}"
        );
        assert!(
            disclosure.contains("\"downloaded_in_scan\":false"),
            "{disclosure}"
        );
    }

    #[cfg(unix)]
    fn fake_binary(dir: &Path, name: &str, version: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ] || [ \"$1\" = \"-V\" ]; then echo \"{name} version {version}\"; exit 0; fi\necho \"$@\" >> \"{}/argv.log\"\n{body}\n",
            dir.display()
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    struct CaptureApproval {
        seen: Vec<crate::policy::ApprovalRequest>,
        decision: ApprovalDecision,
    }
    impl ApprovalHandler for CaptureApproval {
        fn request(&mut self, request: &crate::policy::ApprovalRequest) -> ApprovalDecision {
            self.seen.push(request.clone());
            self.decision
        }
    }

    fn gate_with(settings: &ExternalSettings, root: &Path) -> PolicyGate {
        let registry: Registry = crate::registry::phase5_registry(settings);
        let mut permissions = BTreeMap::new();
        permissions.insert("read-only".to_string(), "auto".to_string());
        permissions.insert("network-active".to_string(), "approval".to_string());
        permissions.insert("intrusive".to_string(), "approval".to_string());
        PolicyGate::new(
            registry,
            GateConfig {
                mode: Mode::Lab,
                autonomy: rustysec_core::Autonomy::Assisted,
                permissions,
                roots: vec![root.to_path_buf()],
                scope: Some(scope()),
                require_scope_for_network_active: true,
                default_timeout: Duration::from_secs(120),
                max_timeout: Duration::from_secs(900),
                capture_cap_bytes: 16 * 1024 * 1024,
                rate_limit_per_target_per_minute: 600,
                rate_limit_global_per_minute: 6000,
                session_id: "sess_test".into(),
                preapproved_classes: vec![],
            },
            Box::new(MemoryAuditSink::default()),
            Box::new(MemoryAuditSink::default()),
        )
    }

    fn auth_material(dir: &Path) -> std::sync::Arc<crate::auth::AuthMaterial> {
        let vault = AuthVault::new(dir);
        vault
            .add(
                "dvwa-lab",
                "PHPSESSID=synthetic-session-value-0001; security=low",
                &scope().hash,
                &["127.0.0.1".to_string()],
                12,
                false,
                crate::cache::now_epoch_seconds(),
            )
            .unwrap();
        std::sync::Arc::new(vault.load("dvwa-lab").unwrap())
    }

    #[cfg(unix)]
    #[test]
    fn fake_wave_b_argv_policy_auth_and_gate_flow() {
        let dir = tempfile::tempdir().unwrap();
        let wordlist = dir.path().join("words.txt");
        std::fs::write(&wordlist, "admin\nlogin\nold\n").unwrap();
        let mut settings = ExternalSettings {
            ffuf_wordlist: Some(wordlist),
            ..ExternalSettings::default()
        };
        // Trivy DB provisioned (fresh) in a fake cache dir.
        let trivy_cache = dir.path().join("trivy-cache");
        std::fs::create_dir_all(trivy_cache.join("db")).unwrap();
        std::fs::write(trivy_cache.join("db/trivy.db"), b"fake-db").unwrap();
        std::fs::write(
            trivy_cache.join("db/metadata.json"),
            format!(
                "{{\"Version\":2,\"UpdatedAt\":\"{}\"}}",
                crate::cache::format_rfc3339(crate::cache::now_epoch_seconds() - 3600)
            ),
        )
        .unwrap();
        settings.trivy_cache_dir = Some(trivy_cache);

        let ffuf_fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ffuf/results.jsonl");
        let path = fake_binary(
            dir.path(),
            "ffuf",
            "2.1.0",
            &format!("cat \"{}\"", ffuf_fixture.display()),
        );
        settings.binary_paths.insert("ffuf_discover".into(), path);
        let whatweb_fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/whatweb/fingerprint.json");
        let body = format!(
            "for a in \"$@\"; do case \"$a\" in --log-json=*) cp \"{}\" \"${{a#--log-json=}}\";; esac; done",
            whatweb_fixture.display()
        );
        let path = fake_binary(dir.path(), "whatweb", "0.5.5", &body);
        settings
            .binary_paths
            .insert("whatweb_fingerprint".into(), path);
        let trivy_fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/trivy/report.json");
        let body = format!(
            "prev=\"\"; for a in \"$@\"; do if [ \"$prev\" = \"--output\" ]; then cp \"{}\" \"$a\"; fi; prev=\"$a\"; done",
            trivy_fixture.display()
        );
        let path = fake_binary(dir.path(), "trivy", "0.58.1", &body);
        settings.binary_paths.insert("trivy_scan".into(), path);
        settings.auth = Some(auth_material(dir.path()));

        let registry = crate::registry::phase5_registry(&settings);
        for tool in ["ffuf_discover", "whatweb_fingerprint", "trivy_scan"] {
            assert!(registry.available_names().contains(&tool), "{tool}");
        }

        let mut gate = gate_with(&settings, dir.path());
        // Approval prompt carries the volume estimate + argv-auth
        // disclosure, never the secret; denial = zero execution.
        let mut deny = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Deny,
        };
        let out = gate.process(
            "ffuf_discover",
            r#"{"target":"http://127.0.0.1:8080/FUZZ","extensions":[".php"]}"#,
            &mut deny,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::ApprovalDenied));
        assert_eq!(deny.seen.len(), 1);
        let prompt_args = deny.seen[0].args_redacted.to_string();
        assert!(
            prompt_args.contains("\"estimated_requests\":6"),
            "{prompt_args}"
        );
        assert!(prompt_args.contains("argv"), "{prompt_args}");
        assert!(!prompt_args.contains("synthetic-session"), "{prompt_args}");
        assert!(!dir.path().join("argv.log").exists());

        let mut approve = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Once,
        };
        let out = gate.process(
            "ffuf_discover",
            r#"{"target":"http://127.0.0.1:8080/FUZZ","extensions":[".php"]}"#,
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::envelope::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["auth"]["profile"], "dvwa-lab");
        assert_eq!(out.envelope.data["auth"]["injection"], "argv");
        assert_eq!(
            out.envelope.data["volume_estimate"]["estimated_requests"],
            6
        );
        assert!(!out.envelope.data.to_string().contains("synthetic-session"));
        assert!(
            out.envelope
                .warnings
                .iter()
                .any(|w| w.contains("process list")),
            "{:?}",
            out.envelope.warnings
        );

        // Intrusive body fuzz approves each run (never pre-approved
        // class): the handler is consulted again.
        let seen_before = approve.seen.len();
        let out = gate.process(
            "ffuf_discover",
            r#"{"target":"http://127.0.0.1:8080/search","mode":"body","data":"q=FUZZ"}"#,
            &mut approve,
            0,
        );
        assert_eq!(out.envelope.status, crate::envelope::Status::Ok);
        assert_eq!(approve.seen.len(), seen_before + 1);
        assert_eq!(
            approve.seen.last().unwrap().risk_class,
            RiskClass::Intrusive
        );

        // WhatWeb -a 1 default; auth disclosed unused.
        let out = gate.process(
            "whatweb_fingerprint",
            r#"{"target":"127.0.0.1:8080"}"#,
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::envelope::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["aggression"], 1);
        assert!(
            out.envelope
                .warnings
                .iter()
                .any(|w| w.contains("not injected")),
            "{:?}",
            out.envelope.warnings
        );

        // Trivy local scan: read-only auto, DB age disclosed.
        let out = gate.process(
            "trivy_scan",
            &format!(r#"{{"path":"{}"}}"#, dir.path().display()),
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::envelope::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["db"]["present"], true);
        assert_eq!(out.envelope.data["db"]["age_days"], 0);
        assert_eq!(out.envelope.data["db"]["offline_profile"], true);
        assert!(!out.envelope.data.to_string().contains("synthetic-secret"));

        let argv_log = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        // ffuf policy argv (scope rate 300/min lowers cap to 5/s).
        for flag in [
            "-u http://127.0.0.1:8080/FUZZ",
            "-json",
            "-rate 5",
            "-t 5",
            "-timeout 10",
            "-maxtime 600",
            "-maxtime-job 600",
            "-mc 200,204,301,302,307,401,403,405,500",
            "-config",
            "-X GET",
            "-e .php",
            "-b PHPSESSID=synthetic-session-value-0001",
            "-d q=FUZZ",
        ] {
            assert!(argv_log.contains(flag), "missing {flag}: {argv_log}");
        }
        // whatweb policy argv.
        for flag in [
            "http://127.0.0.1:8080",
            "-a 1",
            "-t 1",
            "--wait=0.20",
            "--max-redirects=3",
            "--log-json=",
        ] {
            assert!(argv_log.contains(flag), "missing {flag}: {argv_log}");
        }
        // trivy offline profile argv.
        for flag in [
            "fs --format json",
            "--cache-dir",
            "--skip-db-update",
            "--skip-java-db-update",
            "--skip-check-update",
            "--offline-scan",
            "--skip-version-check",
            "--disable-telemetry",
            "--scanners vuln,misconfig",
        ] {
            assert!(argv_log.contains(flag), "missing {flag}: {argv_log}");
        }
        // Banned flags absent everywhere. (The ffuf -b line above is
        // the disclosed DX-13 argv residual; it must be the only
        // place the secret appears — envelope/prompt already proven
        // clean.)
        for banned in [
            "-input-cmd",
            "-replay-proxy",
            "-od ",
            "-recursion",
            "clusterbomb",
            " -ac ",
            " -r ",
            "-a 4",
            "--download-db-only",
            "--download-java-db-only",
            " repo ",
            " k8s ",
            "--server",
        ] {
            assert!(!argv_log.contains(banned), "banned {banned}: {argv_log}");
        }
        assert_eq!(
            argv_log.matches("synthetic-session").count(),
            2,
            "{argv_log}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn validation_and_missing_prerequisites_block_before_execution() {
        let dir = tempfile::tempdir().unwrap();
        // No wordlist configured, no trivy DB provisioned.
        let mut settings = ExternalSettings {
            trivy_cache_dir: Some(dir.path().join("empty-cache")),
            ..ExternalSettings::default()
        };
        for (tool, name, version) in [
            ("ffuf_discover", "ffuf", "2.1.0"),
            ("whatweb_fingerprint", "whatweb", "0.5.5"),
            ("trivy_scan", "trivy", "0.58.1"),
        ] {
            let path = fake_binary(dir.path(), name, version, "exit 0");
            settings.binary_paths.insert(tool.into(), path);
        }
        let mut gate = gate_with(&settings, dir.path());
        let mut approve = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Once,
        };
        for (tool, args) in [
            // Wordlist missing = operator config error, pre-approval.
            (
                "ffuf_discover",
                r#"{"target":"http://127.0.0.1:8080/FUZZ"}"#,
            ),
            ("ffuf_discover", r#"{"target":"http://127.0.0.1:8080/"}"#),
            ("ffuf_discover", r#"{"target":"http://FUZZ.example.com/"}"#),
            (
                "ffuf_discover",
                r#"{"target":"http://127.0.0.1:8080/login","mode":"body","data":"password=FUZZ"}"#,
            ),
            (
                "ffuf_discover",
                r#"{"target":"http://127.0.0.1:8080/x?password=FUZZ","mode":"param"}"#,
            ),
            (
                "ffuf_discover",
                r#"{"target":"http://127.0.0.1:8080/","mode":"header","header_name":"Authorization"}"#,
            ),
            (
                "whatweb_fingerprint",
                r#"{"target":"127.0.0.1:8080","aggression":4}"#,
            ),
            ("whatweb_fingerprint", r#"{"target":"10.0.0.0/8"}"#),
            ("trivy_scan", r#"{"profile":"repo"}"#),
            ("trivy_scan", r#"{"path":"https://example.com/repo.git"}"#),
            ("trivy_scan", r#"{"profile":"config","scanners":["vuln"]}"#),
        ] {
            let out = gate.process(tool, args, &mut approve, 0);
            assert_eq!(
                out.envelope.error_code,
                Some(ErrorCode::Validation),
                "{tool} {args}: {}",
                out.envelope.summary
            );
        }
        // Missing DB = typed tool-missing with provisioning hint,
        // never a download attempt.
        let out = gate.process(
            "trivy_scan",
            &format!(r#"{{"path":"{}"}}"#, dir.path().display()),
            &mut approve,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::ToolMissing));
        assert!(
            out.envelope.summary.contains("never downloads"),
            "{}",
            out.envelope.summary
        );
        // Out-of-scope ffuf/whatweb targets block at the gate.
        let wordlist = dir.path().join("words.txt");
        std::fs::write(&wordlist, "admin\n").unwrap();
        settings.ffuf_wordlist = Some(wordlist);
        let mut gate = gate_with(&settings, dir.path());
        for (tool, args) in [
            (
                "ffuf_discover",
                r#"{"target":"http://evil.other.com/FUZZ"}"#,
            ),
            (
                "ffuf_discover",
                r#"{"target":"http://admin.example.com/FUZZ"}"#,
            ),
            ("whatweb_fingerprint", r#"{"target":"evil.other.com"}"#),
        ] {
            let out = gate.process(tool, args, &mut approve, 0);
            assert_eq!(
                out.envelope.error_code,
                Some(ErrorCode::Scope),
                "{tool} {args}: {}",
                out.envelope.summary
            );
        }
        // Disabled tools degrade gracefully: not advertised.
        let empty = ExternalSettings {
            disabled: vec![
                "ffuf_discover".into(),
                "whatweb_fingerprint".into(),
                "trivy_scan".into(),
            ],
            ..ExternalSettings::default()
        };
        let registry = crate::registry::phase5_registry(&empty);
        for tool in ["ffuf_discover", "whatweb_fingerprint", "trivy_scan"] {
            assert!(!registry.available_names().contains(&tool), "{tool}");
        }
        let learn: Vec<&str> = registry
            .advertised(Mode::Learn, rustysec_core::Autonomy::Assisted, true)
            .iter()
            .map(|s| s.name)
            .collect();
        for tool in ["ffuf_discover", "whatweb_fingerprint", "trivy_scan"] {
            assert!(!learn.contains(&tool), "{tool} in learn mode");
        }
    }
}
