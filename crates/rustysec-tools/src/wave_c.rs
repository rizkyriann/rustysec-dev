//! Phase 10 Wave C dalfox adapter (expansion plan §7.1, DX-11,
//! DX-13, DX-16..DX-18): `dalfox_xss`, intrusive approve-each.
//!
//! Reflected-only by default: single in-scope parameterized URL,
//! pinned parameters, parameter mining / AST DOM analysis /
//! header-cookie-path reflection disabled, WAF bypass off. Blind
//! (OOB/interactsh), remote payloads/wordlists, WAF evasion, and
//! custom payload files are denied v1 — typed args that request
//! them are validation errors, and the argv builder has no path to
//! those flags. Stored XSS is a separate profile (`profile:
//! "stored"` + in-scope retrieval URL) under the same intrusive
//! approve-each gate, disclosed in the approval prompt because
//! payloads persist on the target.
//!
//! Flag spellings and the JSONL shape follow the official dalfox
//! v3 CLI reference (dalfox.hahwul.com/reference/cli and
//! /guide/output, read 2026-12-11): `dalfox scan <url> -i url
//! -f jsonl`, `-p name:location`, `-r/--rate-limit`, `--workers`,
//! `--timeout`/`--scan-timeout`, `--insecure=false`,
//! `--min-confidence`, `--skip-mining`, `--skip-ast-analysis`,
//! `--waf-bypass off`, `-H/--cookies` auth, `--on-session-loss`,
//! exit 0 clean / 1 findings / 2 error-or-session-lost, meta line
//! first in JSONL with `target_summary[].error_code =
//! "SESSION_LOST"`. No real dalfox binary was installed during
//! Wave C; live verification is `docs/live-smoke-phase-10-wave-c.md`.
//!
//! Auth (DX-13): dalfox has no header-file channel in the v3
//! reference (`-H` takes header values, `--cookies` cookie
//! values), so — exactly like ffuf in Wave B — the operator
//! profile is injected via argv, disclosed in the approval prompt
//! and envelope, redacted from audit/evidence/envelope/model
//! context, and scrubbed from stdout/stderr before parsing or
//! persistence. The residual (visible in the local process list
//! while dalfox runs) is stated, not hidden. Session monitoring
//! is forced to `--on-session-loss abort` when a profile is used;
//! `SESSION_LOST` surfaces as a typed outcome, never a clean scan.
//!
//! No cache (DX-17): active payloads are never served from or
//! written to the tool-output cache. Envelope cap 1,000 est.
//! tokens (DX-18); payloads live in the sanitized evidence
//! inventory, the envelope carries payload hash/length only.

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
use std::time::Duration;

pub const DALFOX_MAX_PARAMS: usize = 20;
pub const DALFOX_DEFAULT_MAX_PAYLOADS_PER_PARAM: u64 = 100;
pub const DALFOX_MAX_PAYLOADS_PER_PARAM: u64 = 300;
const DALFOX_SCAN_TIMEOUT_CAP_SECONDS: u64 = 300;
const DALFOX_WORKERS: u64 = 5;

/// Request-volume estimate shown in the approval prompt (plan
/// §7.1 volume disclosure): payload cap per pinned parameter plus
/// a bounded discovery/preflight allowance. Dalfox's own
/// `--max-payloads-per-param` enforces the payload term; discovery
/// probes are estimated, so the total is an upper-bound estimate,
/// disclosed as such. Rate is clamped to the DX-16 ceiling.
pub fn dalfox_volume_estimate(params: usize, max_payloads_per_param: u64, rate_cap: u64) -> Value {
    let payload_requests = (params as u64).saturating_mul(max_payloads_per_param);
    // Preflight + per-parameter reflection/context probes.
    let discovery_estimate = 1 + (params as u64).saturating_mul(16);
    let requests = payload_requests.saturating_add(discovery_estimate);
    let rate = rate_cap.clamp(1, 10);
    json!({
        "pinned_params": params,
        "max_payloads_per_param": max_payloads_per_param,
        "payload_requests_cap": payload_requests,
        "discovery_probes_estimate": discovery_estimate,
        "estimated_requests_upper_bound": requests,
        "rate_cap_per_second": rate,
        "estimated_seconds_at_cap": requests.div_ceil(rate),
        "scan_timeout_cap_seconds": DALFOX_SCAN_TIMEOUT_CAP_SECONDS,
        "parameter_mining": "disabled (--skip-mining); only pinned parameters are tested",
        "note": "upper-bound estimate: payload term is enforced by --max-payloads-per-param, discovery term is an allowance; scope rate may lower the cap further (slower, never faster)",
    })
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DalfoxArgs {
    /// Single parameterized http(s) URL.
    target: String,
    /// Pinned parameters: `name` or `name:query|body`. Empty =
    /// derive from the target URL query string.
    #[serde(default)]
    params: Vec<String>,
    /// reflected (default) | stored (separate gate, DX-11).
    #[serde(default = "reflected_profile")]
    profile: String,
    #[serde(default)]
    method: Option<String>,
    /// Form body for POST reflected testing (param=value pairs).
    #[serde(default)]
    data: Option<String>,
    /// Stored-XSS retrieval URL (profile=stored only, in scope).
    #[serde(default)]
    sxss_url: Option<String>,
    /// low (default, keeps R findings) | high.
    #[serde(default = "low_confidence")]
    min_confidence: String,
    #[serde(default = "default_max_payloads")]
    max_payloads_per_param: u64,
    // Explicitly denied v1 surfaces (DX-11): present in the schema
    // only so a proposal that asks for them gets a clear refusal
    // instead of a generic unknown-field error.
    #[serde(default)]
    blind: Option<String>,
    #[serde(default)]
    remote_payloads: bool,
    #[serde(default)]
    remote_wordlists: bool,
    #[serde(default)]
    waf_evasion: bool,
    #[serde(default)]
    custom_payload_file: Option<String>,
    #[serde(default)]
    mining: bool,
    #[serde(default)]
    revalidate: bool,
}
fn reflected_profile() -> String {
    "reflected".into()
}
fn low_confidence() -> String {
    "low".into()
}
fn default_max_payloads() -> u64 {
    DALFOX_DEFAULT_MAX_PAYLOADS_PER_PARAM
}

struct ValidatedDalfox {
    args: DalfoxArgs,
    method: String,
    /// Normalized target URL (execution form, query values kept —
    /// they are the operator/model-proposed test input).
    target: String,
    /// Target with query values stripped (approval/envelope form).
    target_display: String,
    /// Pinned `name:location` parameters.
    params: Vec<String>,
    sxss_url: Option<String>,
}

/// Strip query values, keeping parameter names (values may carry
/// tokens; inventory and approval need names only).
pub(crate) fn strip_query_values(url: &str) -> String {
    match url.split_once('?') {
        Some((base, query)) => {
            let mut names: Vec<String> = query
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| pair.split('=').next().unwrap_or("").to_string())
                .filter(|name| valid_param_name(name))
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

fn valid_param_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']'))
}

fn credential_key(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "credential",
        "secret",
        "otp",
        "pwd=",
        "pwd&",
    ]
    .iter()
    .any(|key| lower.contains(key))
}

fn validate_dalfox(args: DalfoxArgs) -> Result<ValidatedDalfox, ToolError> {
    // Denied v1 surfaces first, with the reason (DX-11).
    if args.blind.is_some() {
        return Err(ToolError::validation(
            "blind XSS / OOB callback testing is denied v1 (DX-11): egress to a callback breaks scope containment; no interactsh/OAST path exists",
        ));
    }
    if args.remote_payloads || args.remote_wordlists {
        return Err(ToolError::validation(
            "remote payloads/wordlists are denied v1 (DX-11): RustySec never downloads payloads or wordlists",
        ));
    }
    if args.waf_evasion {
        return Err(ToolError::validation(
            "WAF evasion is denied v1 (DX-11); dalfox runs with --waf-bypass off",
        ));
    }
    if args.custom_payload_file.is_some() {
        return Err(ToolError::validation(
            "custom payload files are denied v1 (DX-11); built-in reflected payload set only",
        ));
    }
    if args.mining {
        return Err(ToolError::validation(
            "parameter mining is denied v1 (DX-11 volume containment); pin parameters explicitly (params) or use a parameterized URL from katana inventory",
        ));
    }
    if !matches!(args.profile.as_str(), "reflected" | "stored") {
        return Err(ToolError::validation("profile must be reflected|stored"));
    }
    if !matches!(args.min_confidence.as_str(), "low" | "high") {
        return Err(ToolError::validation("min_confidence must be low|high"));
    }
    if args.max_payloads_per_param == 0
        || args.max_payloads_per_param > DALFOX_MAX_PAYLOADS_PER_PARAM
    {
        return Err(ToolError::validation(format!(
            "max_payloads_per_param must be in 1..={DALFOX_MAX_PAYLOADS_PER_PARAM} (volume containment, DX-11)"
        )));
    }
    let target_raw = args.target.trim().to_string();
    if !(target_raw.starts_with("http://") || target_raw.starts_with("https://")) {
        return Err(ToolError::validation(
            "dalfox target must be a single explicit http(s) URL with parameters (scheme determines the in-scope service)",
        ));
    }
    if target_raw.contains('#') {
        return Err(ToolError::validation(
            "dalfox target must not contain a fragment (fragment reflection is disabled in the reflected-only profile)",
        ));
    }
    let target = validate_target(&target_raw)?;
    let method = args
        .method
        .clone()
        .unwrap_or_else(|| {
            if args.data.is_some() {
                "POST".into()
            } else {
                "GET".into()
            }
        })
        .to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST") {
        return Err(ToolError::validation(
            "method must be GET|POST (reflected/stored form testing only)",
        ));
    }
    if method == "GET" && args.data.is_some() {
        return Err(ToolError::validation("data requires method POST"));
    }
    if let Some(data) = &args.data {
        if data.len() > 4096
            || data
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
        {
            return Err(ToolError::validation(
                "data must be <= 4096 bytes without control characters",
            ));
        }
        if credential_key(data) {
            return Err(ToolError::validation(
                "credential fields in data are refused; credential attacks are a non-goal",
            ));
        }
    }
    // Stored profile is a separate gate: retrieval URL required,
    // in scope (checked by the gate), payload persistence
    // disclosed in the approval prompt.
    let sxss_url = match (args.profile.as_str(), &args.sxss_url) {
        ("stored", Some(url)) => {
            let url = url.trim().to_string();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err(ToolError::validation(
                    "sxss_url must be an explicit http(s) retrieval URL",
                ));
            }
            Some(validate_target(&url)?)
        }
        ("stored", None) => {
            return Err(ToolError::validation(
                "profile=stored requires sxss_url (the in-scope page where stored output is retrieved); stored payloads persist on the target and are approve-each",
            ));
        }
        (_, Some(_)) => {
            return Err(ToolError::validation(
                "sxss_url is only accepted with profile=stored (separate gate, DX-11)",
            ));
        }
        _ => None,
    };
    // Pinned parameters: explicit, or derived from the URL query.
    let mut params: Vec<String> = Vec::new();
    for raw in &args.params {
        let raw = raw.trim();
        let (name, location) = match raw.split_once(':') {
            Some((name, location)) => (name, location.to_ascii_lowercase()),
            None => (raw, "query".to_string()),
        };
        if !valid_param_name(name) {
            return Err(ToolError::validation(format!(
                "parameter '{raw}' must be a bare parameter name (optionally name:query|body)"
            )));
        }
        if !matches!(location.as_str(), "query" | "body") {
            return Err(ToolError::validation(format!(
                "parameter location '{location}' is denied in the reflected-only profile (query|body only; header/cookie/path/fragment reflection is disabled)"
            )));
        }
        if credential_key(&format!("{name}=")) {
            return Err(ToolError::validation(format!(
                "credential parameter '{name}' is refused; credential attacks are a non-goal"
            )));
        }
        let pinned = format!("{name}:{location}");
        if !params.contains(&pinned) {
            params.push(pinned);
        }
    }
    if params.is_empty() {
        if let Some((_, query)) = target.split_once('?') {
            for pair in query.split('&') {
                let name = pair.split('=').next().unwrap_or("");
                if valid_param_name(name) && !credential_key(&format!("{name}=")) {
                    let pinned = format!("{name}:query");
                    if !params.contains(&pinned) {
                        params.push(pinned);
                    }
                }
            }
        }
        if params.is_empty() {
            if let Some(data) = &args.data {
                for pair in data.split('&') {
                    let name = pair.split('=').next().unwrap_or("");
                    if valid_param_name(name) && !credential_key(&format!("{name}=")) {
                        let pinned = format!("{name}:body");
                        if !params.contains(&pinned) {
                            params.push(pinned);
                        }
                    }
                }
            }
        }
    }
    if params.is_empty() {
        return Err(ToolError::validation(
            "dalfox requires pinned parameters: pass params or a parameterized URL (parameter mining is denied v1, DX-11); use katana inventory to find parameterized endpoints",
        ));
    }
    if params.len() > DALFOX_MAX_PARAMS {
        return Err(ToolError::validation(format!(
            "params capped at {DALFOX_MAX_PARAMS} per run (volume containment, DX-11)"
        )));
    }
    params.sort();
    let target_display = strip_query_values(&target);
    Ok(ValidatedDalfox {
        args,
        method,
        target,
        target_display,
        params,
        sxss_url,
    })
}

pub struct DalfoxXss(pub(crate) Adapter);
impl Tool for DalfoxXss {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "dalfox_xss",
            description: "Reflected XSS scan of one in-scope parameterized URL with dalfox v3 (intrusive, approve-each; blind/remote/WAF-evasion denied, stored is a separate profile).",
            parameters: json!({"type":"object","properties":{
                "target":{"type":"string"},
                "params":{"type":"array","items":{"type":"string"},"maxItems":20},
                "profile":{"type":"string","enum":["reflected","stored"],"default":"reflected"},
                "method":{"type":"string","enum":["GET","POST"]},
                "data":{"type":"string"},
                "sxss_url":{"type":"string"},
                "min_confidence":{"type":"string","enum":["low","high"],"default":"low"},
                "max_payloads_per_param":{"type":"integer","minimum":1,"maximum":300,"default":100},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            risk_class: RiskClass::Intrusive,
            allowed_modes: &[Mode::Lab, Mode::BugBounty],
            timeout_default: Duration::from_secs(300),
            timeout_max: Duration::from_secs(600),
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
        let a: DalfoxArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let validated = validate_dalfox(a)?;
        let adapter = self.0.clone();
        let rate_cap = adapter.settings.rate_per_second.clamp(1, 10);
        let volume = dalfox_volume_estimate(
            validated.params.len(),
            validated.args.max_payloads_per_param,
            rate_cap,
        );
        let mut normalized = json!({
            "target": validated.target_display,
            "params": validated.params,
            "profile": validated.args.profile,
            "method": validated.method,
            "min_confidence": validated.args.min_confidence,
            "max_payloads_per_param": validated.args.max_payloads_per_param,
            "volume_estimate": volume,
            "cache": "none (active payloads, DX-17)",
            "denied": ["blind/OOB", "remote payloads/wordlists", "WAF evasion (bypass off)", "custom payload files", "parameter mining", "AST DOM analysis", "header/cookie/path reflection"],
            "revalidate": validated.args.revalidate,
        });
        if validated.args.profile == "stored" {
            normalized["sxss_url"] = json!(
                validated
                    .sxss_url
                    .as_deref()
                    .map(strip_query_values)
                    .unwrap_or_default()
            );
            normalized["stored_disclosure"] = json!(
                "stored XSS profile: payloads are submitted to the target and may persist there; retrieval is GET on sxss_url; approve-each, never pre-approvable"
            );
        }
        if let Some(data) = &validated.args.data {
            // Body keys only in approval/audit; values are test
            // input and stay out of the normalized surface.
            let keys: Vec<String> = data
                .split('&')
                .map(|pair| pair.split('=').next().unwrap_or("").to_string())
                .filter(|k| valid_param_name(k))
                .collect();
            normalized["data_keys"] = json!(keys);
        }
        if adapter.settings.auth.is_some() {
            normalized["auth_injection"] = json!(
                "argv (--cookies/-H): dalfox v3 has no header-file channel; values are redacted from audit/evidence/envelope/model but visible in the local process list during execution; session loss aborts (--on-session-loss abort)"
            );
        }
        let normalized = with_auth_label(&adapter, normalized);
        let estimated = volume["estimated_requests_upper_bound"]
            .as_u64()
            .unwrap_or(0);
        let label = format!(
            "{} profile={} params={} est_requests<={}",
            validated.target_display,
            validated.args.profile,
            validated.params.len(),
            estimated
        );
        let mut scope_targets = vec![validated.target.clone()];
        if let Some(sxss) = &validated.sxss_url {
            scope_targets.push(sxss.clone());
        }
        let auth = adapter.auth_binding(&scope_targets);
        let revalidate = validated.args.revalidate;
        Ok(PreparedCall {
            tool: "dalfox_xss".into(),
            // Intrusive in both profiles: approve each run, never
            // pre-approvable (DX-11, plan §9.1).
            risk_class: RiskClass::Intrusive,
            target: Some(label),
            canonical_args: normalized.to_string(),
            normalized_args: normalized.clone(),
            args_redacted: normalized,
            scope_check: ScopeCheck::NetworkMulti(scope_targets),
            // No cache (DX-17): cache_kind_for returns None, so
            // these extras are never used as key material.
            cache_extra: vec![format!("dalfox@{}", adapter.version())],
            revalidate,
            auth,
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| run_dalfox(&adapter, &validated, ctx)),
        })
    }
}

fn run_dalfox(adapter: &Adapter, validated: &ValidatedDalfox, ctx: &ToolContext) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let Some(scope) = &ctx.scope else {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "network tools require a scope file (--scope); none is loaded",
        );
    };
    if !scope.verdict(&validated.target).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "dalfox target is out of scope or excluded",
        );
    }
    if let Some(sxss) = &validated.sxss_url
        && !scope.verdict(sxss).allowed()
    {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "dalfox sxss_url is out of scope or excluded",
        );
    }
    let temp = match TempDir::new("dalfox") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    // Ambient-config suppression: explicit controlled config so a
    // stray ~/.config/dalfox/config.toml cannot inject blind
    // callbacks, remote payloads, or headers. Only documented
    // [scan] keys are set; the argv below re-pins every policy
    // flag regardless. (Config semantics unverified against a
    // real binary, Appendix C.)
    let config_path = temp.0.join("dalfox.toml");
    if let Err(e) = std::fs::write(&config_path, "[scan]\nformat = \"jsonl\"\nsilence = true\n") {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("cannot write controlled dalfox config: {e}"),
        );
    }
    let rate = adapter.rate_capped_10(ctx);
    let scan_timeout = ctx
        .timeout
        .as_secs()
        .clamp(1, DALFOX_SCAN_TIMEOUT_CAP_SECONDS);
    let config_s = config_path.to_string_lossy().to_string();
    // Argv allowlist (DX-11). Banned and unreachable: -b/--blind,
    // --blind-oob*, --remote-payloads, --remote-wordlists,
    // --waf-evasion, --custom-payload/--only-custom-payload,
    // --custom-blind-xss-payload, -W/--mining-dict-word, --proxy,
    // --follow-redirects, --include-request/--include-response/
    // --include-all (raw request carries auth), server/mcp/payload
    // subcommands, file/pipe/raw-http/har/openapi input types.
    let mut argv: Vec<String> = vec![
        "--config".into(),
        config_s,
        "scan".into(),
        validated.target.clone(),
        "-i".into(),
        "url".into(),
        "-f".into(),
        "jsonl".into(),
        "-S".into(),
        "--no-color".into(),
        "--workers".into(),
        DALFOX_WORKERS.to_string(),
        "--max-concurrent-targets".into(),
        "1".into(),
        "--max-targets-per-host".into(),
        "1".into(),
        "-r".into(),
        rate.to_string(),
        "--timeout".into(),
        "10".into(),
        "--scan-timeout".into(),
        scan_timeout.to_string(),
        "--retries".into(),
        "0".into(),
        "--insecure=false".into(),
        "--min-confidence".into(),
        validated.args.min_confidence.clone(),
        "--max-payloads-per-param".into(),
        validated.args.max_payloads_per_param.to_string(),
        "--skip-mining".into(),
        "--skip-ast-analysis".into(),
        "--skip-reflection-header".into(),
        "--skip-reflection-cookie".into(),
        "--skip-reflection-path".into(),
        "--waf-bypass".into(),
        "off".into(),
        "--skip-waf-probe".into(),
        "--encoders".into(),
        "url,html".into(),
        "--only-poc".into(),
        "v,r".into(),
        "--exclude-url".into(),
        "/logout".into(),
        "-X".into(),
        validated.method.clone(),
    ];
    for param in &validated.params {
        argv.push("-p".into());
        argv.push(param.clone());
    }
    if let Some(data) = &validated.args.data {
        argv.push("-d".into());
        argv.push(data.clone());
    }
    if validated.args.profile == "stored"
        && let Some(sxss) = &validated.sxss_url
    {
        argv.push("--sxss".into());
        argv.push("--sxss-url".into());
        argv.push(sxss.clone());
        argv.push("--sxss-method".into());
        argv.push("GET".into());
        argv.push("--sxss-retries".into());
        argv.push("2".into());
    }
    // Plain-host exclusions also become dalfox --out-of-scope
    // patterns (defense in depth for form actions); port/path
    // exclusions cannot be expressed there and stay post-filtered.
    for exclusion in scope.exclusions_raw() {
        let plain_host = !exclusion.contains(['/', ':']) || exclusion.starts_with("*.");
        if plain_host && !exclusion.contains("://") {
            argv.push("--out-of-scope".into());
            argv.push(exclusion.clone());
        }
    }
    // DX-13 argv injection (disclosed in approval + envelope).
    if let Some(material) = &adapter.settings.auth {
        for (name, value) in material.header_pairs() {
            if name.eq_ignore_ascii_case("cookie") {
                argv.push("--cookies".into());
                argv.push(value.to_string());
            } else {
                argv.push("-H".into());
                argv.push(format!("{name}: {value}"));
            }
        }
        argv.push("--on-session-loss".into());
        argv.push("abort".into());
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
        Err(e) => return timeout_or_failed("dalfox", e),
    };
    // Scrub auth material before parse/persist (DX-13).
    let stdout = match &adapter.settings.auth {
        Some(material) => material.scrub_bytes(&out.stdout),
        None => out.stdout.clone(),
    };
    // Exit codes (v3 reference): 0 clean, 1 findings, 2 error /
    // session-lost / incomplete-with-no-findings.
    if !matches!(out.exit_status, Some(0) | Some(1) | Some(2)) {
        let mut outcome = tool_failed("dalfox", &out);
        if let Some(material) = &adapter.settings.auth {
            outcome.raw = material.scrub_bytes(&outcome.raw);
            outcome.summary = material.scrub(&outcome.summary);
        }
        return outcome;
    }
    match parse_dalfox(&stdout, scope, &validated.args.profile) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            let session_lost = outcome.data["session_lost"].as_bool().unwrap_or(false);
            let incomplete = outcome.data["incomplete"].as_bool().unwrap_or(false);
            if let Some(obj) = outcome.data.as_object_mut() {
                obj.insert("profile".into(), json!(validated.args.profile));
                obj.insert("method".into(), json!(validated.method));
                obj.insert("params".into(), json!(validated.params));
                obj.insert(
                    "volume_estimate".into(),
                    dalfox_volume_estimate(
                        validated.params.len(),
                        validated.args.max_payloads_per_param,
                        adapter.settings.rate_per_second.clamp(1, 10),
                    ),
                );
                obj.insert("rate_per_second".into(), json!(rate));
                obj.insert("cache".into(), json!("none (active payloads, DX-17)"));
            }
            if adapter.settings.auth.is_some() {
                add_auth_disclosure(&mut outcome, adapter, Some(session_lost));
                if let Some(auth) = outcome.data.get_mut("auth").and_then(|v| v.as_object_mut()) {
                    auth.insert("injection".into(), json!("argv"));
                    auth.insert(
                        "argv_visible_disclosure".into(),
                        json!("auth material passed via dalfox argv (--cookies/-H, no header-file channel in dalfox v3); redacted from audit/evidence/envelope/model, visible in the local process list during execution"),
                    );
                    auth.insert(
                        "session_lost_detection".into(),
                        json!("dalfox native (--on-session-loss abort, SESSION_LOST)"),
                    );
                }
                outcome.warnings.push(
                    "auth material passed via dalfox argv (no header-file channel); redacted everywhere RustySec persists, visible in the local process list during execution"
                        .into(),
                );
            }
            outcome.data = cap_data(outcome.data, 1000, &["results", "findings"]);
            if session_lost {
                // Typed outcome, never a clean scan (plan §7.1).
                // Findings already parsed are preserved in data.
                let mut error = ToolOutcome::error(
                    ErrorCode::ToolFailed,
                    format!(
                        "dalfox: SESSION_LOST — authenticated session died mid-scan; results are incomplete and must not be read as clean ({} finding(s) before loss); re-add the auth profile",
                        outcome.counts.total
                    ),
                );
                error.data = outcome.data;
                error.counts = outcome.counts;
                error.warnings = outcome.warnings;
                error.raw = outcome.raw;
                error.raw_truncated = outcome.raw_truncated;
                error.exit_status = out.exit_status;
                return error;
            }
            if out.exit_status == Some(2) {
                let mut error = ToolOutcome::error(
                    ErrorCode::ToolFailed,
                    "dalfox exited 2 (input/config/runtime error or incomplete run with no findings); see envelope counts — not a clean result",
                );
                error.data = outcome.data;
                error.counts = outcome.counts;
                error.warnings = outcome.warnings;
                error.raw = outcome.raw;
                error.raw_truncated = outcome.raw_truncated;
                error.exit_status = out.exit_status;
                return error;
            }
            if !incomplete {
                // Wave A coverage derivation: a completed dalfox run
                // tested xss on the pinned target/params; clean is
                // tested-clean, never "secure". Session-lost and
                // incomplete runs returned/warned above and must not
                // mark coverage.
                if let Some(ep) = obs::observe_endpoint(
                    &mut outcome.observations,
                    &validated.target,
                    json!({"profile": validated.args.profile}),
                ) {
                    let finding = outcome.counts.total > 0;
                    outcome.observations.coverage.push(obs::CoverageSignal {
                        asset: ep.clone(),
                        vuln_class: "xss".into(),
                        finding,
                    });
                    for param in &validated.params {
                        let name = param.split(':').next().unwrap_or(param);
                        if !name.is_empty() {
                            let param_asset = obs::parameter_asset(&ep, name);
                            outcome.observations.asset(
                                param_asset.clone(),
                                Some(ep.clone()),
                                json!({"name": name}),
                            );
                            outcome.observations.coverage.push(obs::CoverageSignal {
                                asset: param_asset,
                                vuln_class: "xss".into(),
                                finding,
                            });
                        }
                    }
                }
            }
            if incomplete {
                outcome.warnings.push(
                    "dalfox reports the run incomplete (meta.incomplete); coverage is partial"
                        .into(),
                );
            }
            if validated.args.profile == "stored" {
                outcome.warnings.push(
                    "stored profile: payloads were submitted to the target and may persist there; clean up test data per engagement rules"
                        .into(),
                );
            }
            outcome
        }
        Err(e) => parse_failed("dalfox", e, stdout),
    }
}

/// Parse dalfox `-f jsonl` stdout: first line `{"meta": {...}}`,
/// then one finding object per line (official output guide). A
/// whole-document `{"meta": ..., "findings": [...]}` shape is
/// accepted defensively. `request`/`response` fields are dropped
/// by construction (they can carry auth); evidence is the
/// sanitized inventory including payloads, the envelope carries
/// payload hash/length only. Findings are post-filtered through
/// scope (exclusions win, port-aware); blind/OOB/AST findings —
/// impossible under the injected argv — are dropped and counted
/// if a hostile or misconfigured binary emits them.
pub fn parse_dalfox(
    bytes: &[u8],
    scope: &crate::scope::NetworkScope,
    profile: &str,
) -> Result<ToolOutcome, String> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    let (mut meta, records, malformed, capped) = if trimmed.is_empty() {
        (json!({}), Vec::new(), 0, false)
    } else if let Ok(whole) = serde_json::from_str::<Value>(trimmed) {
        match whole.get("findings").and_then(|v| v.as_array()) {
            Some(findings) => (
                whole.get("meta").cloned().unwrap_or_else(|| json!({})),
                findings
                    .iter()
                    .filter(|r| r.is_object())
                    .cloned()
                    .collect::<Vec<_>>(),
                0,
                false,
            ),
            None => {
                let (records, malformed, capped) = parse_jsonl(bytes, 50_000);
                (json!({}), records, malformed, capped)
            }
        }
    } else {
        let (records, malformed, capped) = parse_jsonl(bytes, 50_000);
        (json!({}), records, malformed, capped)
    };
    // Split the meta line out of JSONL records.
    let mut finding_records: Vec<Value> = Vec::new();
    for record in records {
        if let Some(m) = record.get("meta") {
            if meta.as_object().is_some_and(|o| o.is_empty()) {
                meta = m.clone();
            }
        } else {
            finding_records.push(record);
        }
    }
    if finding_records.is_empty() && malformed > 0 && meta.as_object().is_some_and(|o| o.is_empty())
    {
        return Err(format!(
            "no parseable dalfox JSONL records ({malformed} malformed line(s))"
        ));
    }
    let session_lost = meta
        .get("target_summary")
        .and_then(|v| v.as_array())
        .is_some_and(|summaries| {
            summaries
                .iter()
                .any(|s| s.get("error_code").and_then(|v| v.as_str()) == Some("SESSION_LOST"))
        });
    let incomplete = meta
        .get("incomplete")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let total_requests = meta
        .get("total_requests")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let failed_requests = meta
        .get("failed_requests")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    #[derive(Clone)]
    struct Row {
        tier: String,
        detection_method: String,
        confidence: String,
        inject_type: String,
        method: String,
        url: String,
        param: String,
        location: String,
        payload: String,
        severity: String,
        evidence: String,
    }
    let mut rows: Vec<Row> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut out_of_scope = 0usize;
    let mut denied_class = 0usize;
    for record in &finding_records {
        let tier = clean_field(record.get("type"), 4).to_ascii_uppercase();
        let detection_method = clean_field(record.get("detection_method"), 40).to_ascii_lowercase();
        let inject_type = clean_field(record.get("inject_type"), 80);
        // Containment: only reflected (or stored-profile) V/R
        // findings are admissible. AST (A), informational (I),
        // OOB/blind, and stored findings under a reflected run are
        // dropped and counted, never promoted into findings.
        let stored_finding = inject_type.to_ascii_lowercase().starts_with("sxss");
        let admissible = matches!(tier.as_str(), "V" | "R")
            && detection_method != "oob"
            && detection_method != "ast"
            && !inject_type.to_ascii_lowercase().contains("blind")
            && (profile == "stored" || !stored_finding);
        if !admissible {
            denied_class += 1;
            continue;
        }
        let poc_url = clean_field(record.get("data"), 2048);
        if poc_url.is_empty() || !scope.verdict(&poc_url).allowed() {
            out_of_scope += 1;
            continue;
        }
        let param = clean_field(record.get("param"), 64);
        let payload = clean_field(record.get("payload"), 500);
        let url = strip_query_values(&poc_url);
        if !seen.insert(format!("{tier}|{url}|{param}|{payload}")) {
            continue;
        }
        let severity_raw = clean_field(record.get("severity"), 20).to_ascii_lowercase();
        let severity = match severity_raw.as_str() {
            "critical" | "high" | "medium" | "low" | "info" => severity_raw,
            _ if tier == "V" => "high".to_string(),
            _ => "info".to_string(),
        };
        rows.push(Row {
            tier,
            detection_method,
            confidence: clean_field(record.get("confidence"), 20).to_ascii_lowercase(),
            inject_type,
            method: clean_field(record.get("method"), 10).to_ascii_uppercase(),
            url,
            param,
            location: clean_field(record.get("location"), 30),
            payload,
            severity,
            evidence: clean_field(record.get("evidence"), 300),
        });
    }
    // V before R, then param/URL: deterministic shown order.
    rows.sort_by(|a, b| {
        let rank = |t: &str| if t == "V" { 0 } else { 1 };
        rank(&a.tier)
            .cmp(&rank(&b.tier))
            .then_with(|| a.param.cmp(&b.param))
            .then_with(|| a.url.cmp(&b.url))
    });
    let total = rows.len() as u64;
    let mut observations = obs::Observations::default();
    for row in &rows {
        if let Some(ep) = obs::observe_endpoint(
            &mut observations,
            &row.url,
            json!({"tier": row.tier, "param": row.param, "method": row.method}),
        ) {
            let asset = if row.param.is_empty() {
                ep
            } else {
                let param = obs::parameter_asset(&ep, &row.param);
                observations.asset(param.clone(), Some(ep), json!({"name": row.param}));
                param
            };
            observations.coverage.push(obs::CoverageSignal {
                asset,
                vuln_class: "xss".into(),
                finding: true,
            });
        }
    }
    let by_tier = severity_counts(rows.iter().map(|r| r.tier.as_str()));
    let by_severity = severity_counts(rows.iter().map(|r| r.severity.as_str()));
    let mut findings = Vec::new();
    for row in rows.iter().take(25) {
        let class = if profile == "stored" {
            "xss-stored"
        } else {
            "xss-reflected"
        };
        let mut f = finding(
            &format!(
                "{} XSS (dalfox {}): param {}",
                if profile == "stored" {
                    "Stored"
                } else {
                    "Reflected"
                },
                row.tier,
                if row.param.is_empty() {
                    "(unknown)"
                } else {
                    &row.param
                }
            ),
            &row.severity,
            &row.url,
            if row.tier == "V" && row.confidence == "high" {
                "high"
            } else if row.tier == "V" {
                "medium"
            } else {
                "low"
            },
            "dalfox PoC URL re-validated in scope; payload in evidence inventory only",
        );
        if let Some(obj) = f.as_object_mut() {
            obj.insert("cwe_ids".into(), json!(["CWE-79"]));
            obj.insert(
                "validation".into(),
                json!({
                    "class": class,
                    "param": row.param,
                    "location": row.location,
                    "method": row.method,
                    "dalfox_tier": row.tier,
                    "detection_method": row.detection_method,
                }),
            );
            obj.insert(
                "remediation".into(),
                json!("context-aware output encoding; validate with `rustysec findings validate <id>` (safe marker re-probe) before reporting"),
            );
        }
        findings.push(f);
    }
    let shown: Vec<Value> = rows
        .iter()
        .take(40)
        .map(|row| {
            json!({
                "tier": row.tier,
                "detection_method": row.detection_method,
                "confidence": row.confidence,
                "inject_type": row.inject_type,
                "method": row.method,
                "url": row.url,
                "param": row.param,
                "location": row.location,
                "severity": row.severity,
                "payload_sha256_prefix": &crate::sha256_hex(row.payload.as_bytes())[..12],
                "payload_length": row.payload.len(),
            })
        })
        .collect();
    let shown_count = shown.len() as u64;
    let data = cap_data(
        json!({
            "results": shown,
            "findings": findings,
            "by_tier": by_tier,
            "by_severity": by_severity,
            "session_lost": session_lost,
            "incomplete": incomplete,
            "total_requests": total_requests,
            "failed_requests": failed_requests,
            "counts_detail": {
                "findings_in_scope": total,
                "out_of_scope_results": out_of_scope,
                "denied_class_results": denied_class,
                "malformed_lines": malformed,
                "records_capped": capped,
            },
            "note": "query values stripped; payloads in evidence inventory only (hash/length here); request/response fields dropped; findings unverified until validation probe",
        }),
        850,
        &["results", "findings"],
    );
    let evidence_rows: Vec<Value> = rows
        .iter()
        .take(5000)
        .map(|row| {
            json!({
                "tier": row.tier,
                "detection_method": row.detection_method,
                "confidence": row.confidence,
                "inject_type": row.inject_type,
                "method": row.method,
                "url": row.url,
                "param": row.param,
                "location": row.location,
                "payload": row.payload,
                "severity": row.severity,
                "evidence": row.evidence,
            })
        })
        .collect();
    let mut outcome = ToolOutcome::ok(
        format!(
            "dalfox: {total} in-scope XSS finding(s) (unverified), {out_of_scope} out-of-scope excluded, {denied_class} denied-class dropped{}",
            if session_lost { ", SESSION_LOST" } else { "" }
        ),
        data,
        Counts::new(total, shown_count),
        serde_json::to_vec(&json!({
            "meta": {
                "total_requests": total_requests,
                "failed_requests": failed_requests,
                "incomplete": incomplete,
                "session_lost": session_lost,
            },
            "results": evidence_rows,
        }))
        .unwrap_or_default(),
    );
    outcome.observations = observations;
    if malformed > 0 {
        outcome
            .warnings
            .push(format!("{malformed} malformed output line(s) skipped"));
    }
    if denied_class > 0 {
        outcome.warnings.push(format!(
            "{denied_class} dalfox result(s) dropped as denied class (AST/informational/OOB/blind or stored under reflected profile)"
        ));
    }
    if failed_requests > 0 {
        outcome.warnings.push(format!(
            "{failed_requests} dalfox request(s) never got a response; coverage may be partial"
        ));
    }
    Ok(outcome)
}

pub fn register_wave_c(registry: &mut crate::Registry, settings: &ExternalSettings) {
    registry.register(Box::new(DalfoxXss(Adapter::new("dalfox_xss", settings))));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthVault;
    use crate::policy::{ApprovalDecision, ApprovalHandler, GateConfig, MemoryAuditSink};
    use crate::scope::NetworkScope;
    use crate::{PolicyGate, Registry};
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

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
    fn dalfox_parser_golden_post_filter_and_secrecy() {
        let out = parse_dalfox(&fixture("dalfox", "results.jsonl"), &scope(), "reflected").unwrap();
        // V(q) + R(name) in scope; A, I, OOB, sxss, evil dropped.
        assert_eq!(out.counts.total, 2, "{}", out.data);
        assert_eq!(out.data["by_tier"]["V"], 1);
        assert_eq!(out.data["by_tier"]["R"], 1);
        assert_eq!(out.data["counts_detail"]["out_of_scope_results"], 1);
        assert_eq!(out.data["counts_detail"]["denied_class_results"], 4);
        assert_eq!(out.data["counts_detail"]["malformed_lines"], 1);
        assert_eq!(out.data["total_requests"], 87);
        assert_eq!(out.data["session_lost"], false);
        let data = out.data.to_string();
        let raw = String::from_utf8_lossy(&out.raw).to_string();
        for secret in [
            "synthetic-session-value-0001",
            "evil.other.com",
            "alert(1)",
            "token=",
        ] {
            assert!(!data.contains(secret), "envelope leaks {secret}: {data}");
        }
        // Payloads are in the evidence inventory only.
        assert!(raw.contains("alert(1)"), "{raw}");
        assert!(!raw.contains("synthetic-session"), "{raw}");
        assert!(!raw.contains("evil.other.com"), "{raw}");
        let first = &out.data["findings"][0];
        assert_eq!(first["status"], "unverified");
        assert_eq!(first["severity"], "high");
        assert_eq!(first["cwe_ids"][0], "CWE-79");
        assert_eq!(first["validation"]["class"], "xss-reflected");
        assert_eq!(first["validation"]["param"], "q");
        assert!(data.len() <= 1000 * 4, "{}", data.len());
        // Stored profile admits sxss findings.
        let out = parse_dalfox(&fixture("dalfox", "results.jsonl"), &scope(), "stored").unwrap();
        assert_eq!(out.counts.total, 3, "{}", out.data);
        // Whole-document shape + SESSION_LOST meta.
        let whole = br#"{"meta":{"total_requests":3,"incomplete":true,"target_summary":[{"target":"http://127.0.0.1:8080/x?q=a","status":"incomplete","error_code":"SESSION_LOST"}]},"findings":[]}"#;
        let out = parse_dalfox(whole, &scope(), "reflected").unwrap();
        assert_eq!(out.counts.total, 0);
        assert_eq!(out.data["session_lost"], true);
        assert_eq!(out.data["incomplete"], true);
        // Empty = clean zero; garbage = parse failure.
        assert_eq!(
            parse_dalfox(b"", &scope(), "reflected")
                .unwrap()
                .counts
                .total,
            0
        );
        assert!(parse_dalfox(b"not json\n", &scope(), "reflected").is_err());
    }

    #[test]
    fn dalfox_parser_huge_input_stays_capped() {
        let mut jsonl = String::from("{\"meta\":{\"total_requests\":9999,\"incomplete\":false}}\n");
        for i in 0..20_000 {
            jsonl.push_str(&format!(
                "{{\"type\":\"R\",\"detection_method\":\"reflection\",\"confidence\":\"low\",\"inject_type\":\"inHTML\",\"method\":\"GET\",\"data\":\"http://127.0.0.1:8080/x?p{i}=a\",\"param\":\"p{i}\",\"location\":\"Query\",\"payload\":\"<svg onload=alert({i})>\",\"severity\":\"Info\"}}\n"
            ));
        }
        let out = parse_dalfox(jsonl.as_bytes(), &scope(), "reflected").unwrap();
        assert_eq!(out.counts.total, 20_000);
        assert!(out.data.to_string().len() <= 1000 * 4);
    }

    #[test]
    fn dalfox_volume_estimate_math() {
        let volume = dalfox_volume_estimate(2, 100, 10);
        assert_eq!(volume["payload_requests_cap"], 200);
        assert_eq!(volume["estimated_requests_upper_bound"], 233);
        assert_eq!(volume["rate_cap_per_second"], 10);
        // Rate ceiling clamps even if config asks for more.
        assert_eq!(
            dalfox_volume_estimate(1, 100, 100)["rate_cap_per_second"],
            10
        );
    }

    #[cfg(unix)]
    fn fake_binary(dir: &Path, name: &str, version: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ] || [ \"$1\" = \"-V\" ]; then echo \"{name} {version}\"; exit 0; fi\necho \"$@\" >> \"{}/argv.log\"\n{body}\n",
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
                preapproved_classes: vec![RiskClass::NetworkActive],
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
    fn fake_dalfox_argv_policy_auth_and_gate_flow() {
        let dir = tempfile::tempdir().unwrap();
        let fixture_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dalfox/results.jsonl");
        let mut settings = ExternalSettings::default();
        let path = fake_binary(
            dir.path(),
            "dalfox",
            "3.3.0",
            &format!("cat \"{}\"; exit 1", fixture_path.display()),
        );
        settings.binary_paths.insert("dalfox_xss".into(), path);
        settings.auth = Some(auth_material(dir.path()));
        let registry = crate::registry::phase5_registry(&settings);
        assert!(registry.available_names().contains(&"dalfox_xss"));
        // No cache for active payloads (DX-17).
        assert!(crate::cache::cache_kind_for("dalfox_xss").is_none());

        let mut gate = gate_with(&settings, dir.path());
        // Intrusive: pre-approved network-active class does not
        // cover it; denial = zero execution. Approval prompt
        // carries volume + argv-auth disclosure, never the secret
        // or query values.
        let mut deny = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Deny,
        };
        let out = gate.process(
            "dalfox_xss",
            r#"{"target":"http://127.0.0.1:8080/vuln/xss/?name=token-value"}"#,
            &mut deny,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::ApprovalDenied));
        assert_eq!(deny.seen.len(), 1);
        assert_eq!(deny.seen[0].risk_class, RiskClass::Intrusive);
        let prompt_args = deny.seen[0].args_redacted.to_string();
        assert!(prompt_args.contains("volume_estimate"), "{prompt_args}");
        assert!(prompt_args.contains("argv"), "{prompt_args}");
        assert!(!prompt_args.contains("synthetic-session"), "{prompt_args}");
        assert!(!prompt_args.contains("token-value"), "{prompt_args}");
        assert!(!dir.path().join("argv.log").exists());

        let mut approve = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Once,
        };
        let out = gate.process(
            "dalfox_xss",
            r#"{"target":"http://127.0.0.1:8080/vuln/xss/?name=test"}"#,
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
        assert_eq!(out.envelope.data["cache"], "none (active payloads, DX-17)");
        assert!(!out.envelope.data.to_string().contains("synthetic-session"));
        // Approve-each: second run consults the handler again.
        let seen_before = approve.seen.len();
        let out = gate.process(
            "dalfox_xss",
            r#"{"target":"http://127.0.0.1:8080/vuln/xss/?name=test","profile":"stored","sxss_url":"http://127.0.0.1:8080/vuln/xss/"}"#,
            &mut approve,
            0,
        );
        assert_eq!(out.envelope.status, crate::envelope::Status::Ok);
        assert_eq!(approve.seen.len(), seen_before + 1);
        let stored_args = approve.seen.last().unwrap().args_redacted.to_string();
        assert!(stored_args.contains("stored_disclosure"), "{stored_args}");

        let argv_log = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        for flag in [
            "scan http://127.0.0.1:8080/vuln/xss/?name=test",
            "-i url",
            "-f jsonl",
            "-S",
            "--workers 5",
            "--max-concurrent-targets 1",
            "-r 5",
            "--timeout 10",
            "--scan-timeout 300",
            "--retries 0",
            "--insecure=false",
            "--min-confidence low",
            "--max-payloads-per-param 100",
            "--skip-mining",
            "--skip-ast-analysis",
            "--skip-reflection-header",
            "--waf-bypass off",
            "--only-poc v,r",
            "-p name:query",
            "--cookies PHPSESSID=synthetic-session-value-0001",
            "--on-session-loss abort",
            "--sxss",
            "--sxss-url http://127.0.0.1:8080/vuln/xss/",
            "--out-of-scope admin.example.com",
        ] {
            assert!(argv_log.contains(flag), "missing {flag}: {argv_log}");
        }
        for banned in [
            "--blind",
            " -b ",
            "--remote-payloads",
            "--remote-wordlists",
            "--waf-evasion",
            "--custom-payload",
            "--proxy",
            "--follow-redirects",
            "--include-request",
            "--include-response",
            " server",
            " mcp",
            "--insecure=true",
        ] {
            assert!(!argv_log.contains(banned), "banned {banned}: {argv_log}");
        }
        // Secret appears only in the disclosed argv residual.
        assert_eq!(argv_log.matches("synthetic-session").count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn dalfox_v2_refused_and_validation_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = ExternalSettings::default();
        let path = fake_binary(dir.path(), "dalfox", "2.9.3", "exit 0");
        settings.binary_paths.insert("dalfox_xss".into(), path);
        let registry = crate::registry::phase5_registry(&settings);
        assert!(!registry.available_names().contains(&"dalfox_xss"));
        let descriptors = crate::external::descriptors(&settings);
        let dalfox = descriptors.iter().find(|d| d.tool == "dalfox_xss").unwrap();
        assert!(
            dalfox.availability.label().contains("too old"),
            "{}",
            dalfox.availability.label()
        );
        assert!(dalfox.install_hint.contains("v3"));

        // v3 fake for validation/scope matrix.
        let path = fake_binary(dir.path(), "dalfox", "3.0.0", "exit 0");
        settings.binary_paths.insert("dalfox_xss".into(), path);
        let mut gate = gate_with(&settings, dir.path());
        let mut approve = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Once,
        };
        for args in [
            r#"{"target":"http://127.0.0.1:8080/x?q=a","blind":"https://oast.example.com"}"#,
            r#"{"target":"http://127.0.0.1:8080/x?q=a","remote_payloads":true}"#,
            r#"{"target":"http://127.0.0.1:8080/x?q=a","remote_wordlists":true}"#,
            r#"{"target":"http://127.0.0.1:8080/x?q=a","waf_evasion":true}"#,
            r#"{"target":"http://127.0.0.1:8080/x?q=a","custom_payload_file":"/tmp/p.txt"}"#,
            r#"{"target":"http://127.0.0.1:8080/x?q=a","mining":true}"#,
            r#"{"target":"http://127.0.0.1:8080/x"}"#,
            r#"{"target":"http://127.0.0.1:8080/x?q=a","params":["q:header"]}"#,
            r#"{"target":"http://127.0.0.1:8080/x?password=a"}"#,
            r#"{"target":"http://127.0.0.1:8080/x?q=a","profile":"stored"}"#,
            r#"{"target":"http://127.0.0.1:8080/x?q=a","sxss_url":"http://127.0.0.1:8080/y"}"#,
            r#"{"target":"127.0.0.1:8080"}"#,
            r#"{"target":"http://127.0.0.1:8080/x?q=a","max_payloads_per_param":10000}"#,
        ] {
            let out = gate.process("dalfox_xss", args, &mut approve, 0);
            assert_eq!(
                out.envelope.error_code,
                Some(ErrorCode::Validation),
                "{args}: {}",
                out.envelope.summary
            );
        }
        for args in [
            r#"{"target":"http://evil.other.com/x?q=a"}"#,
            r#"{"target":"http://admin.example.com/x?q=a"}"#,
            r#"{"target":"http://127.0.0.1:9999/x?q=a"}"#,
            r#"{"target":"http://127.0.0.1:8080/x?q=a","profile":"stored","sxss_url":"http://evil.other.com/y"}"#,
        ] {
            let out = gate.process("dalfox_xss", args, &mut approve, 0);
            assert_eq!(
                out.envelope.error_code,
                Some(ErrorCode::Scope),
                "{args}: {}",
                out.envelope.summary
            );
        }
        assert!(!dir.path().join("argv.log").exists());
        // Learn mode never sees the intrusive adapter.
        let learn: Vec<&str> = registry
            .advertised(Mode::Learn, rustysec_core::Autonomy::Assisted, true)
            .iter()
            .map(|s| s.name)
            .collect();
        assert!(!learn.contains(&"dalfox_xss"));
    }

    #[cfg(unix)]
    #[test]
    fn dalfox_session_lost_is_typed_error_not_clean() {
        let dir = tempfile::tempdir().unwrap();
        let body = "printf '%s\\n' '{\"meta\":{\"total_requests\":5,\"incomplete\":true,\"target_summary\":[{\"target\":\"http://127.0.0.1:8080/x?q=a\",\"status\":\"incomplete\",\"error_code\":\"SESSION_LOST\",\"error_message\":\"login redirect\"}]}}'; exit 2";
        let mut settings = ExternalSettings::default();
        let path = fake_binary(dir.path(), "dalfox", "3.3.0", body);
        settings.binary_paths.insert("dalfox_xss".into(), path);
        settings.auth = Some(auth_material(dir.path()));
        let mut gate = gate_with(&settings, dir.path());
        let mut approve = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Once,
        };
        let out = gate.process(
            "dalfox_xss",
            r#"{"target":"http://127.0.0.1:8080/x?q=a"}"#,
            &mut approve,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::ToolFailed));
        assert!(
            out.envelope.summary.contains("SESSION_LOST"),
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["auth"]["session_lost"], true);
    }
}
