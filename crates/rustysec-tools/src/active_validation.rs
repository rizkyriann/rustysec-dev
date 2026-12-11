//! Phase 11 Wave E active validation (deep-hunting plan §8,
//! DH-14..DH-17): SSRF operator-callback, SSTI differential canary,
//! sqlmap detection-only (nuclei sqli/ssti tag profiles live in
//! `external`), IDOR two-account read-only, race/cache/smuggling
//! safe-differential probes.
//!
//! Invariants: every probe is intrusive approve-each (never
//! pre-approvable, never cached), single in-scope target/parameter
//! per run, rate ceiling ≤10 req/s (race burst is the one bounded
//! exception, disclosed), unique canary tokens, detection only —
//! no data extraction, persistence, credential attacks, cache
//! poisoning of shared caches, or smuggling desync payloads.
//! Findings land `unverified` with a proof candidate; promotion to
//! `validated` still requires bound proof (DH-10, Wave C gate) or
//! validation-engine evidence. Coverage signals are emitted only
//! for conclusive runs (finding or tested-clean); inconclusive
//! runs mark nothing.

use crate::deep_recon::{
    FetchResponse, Pacer, strip_query_values, typed_fetch_custom, typed_fetch_headers,
};
use crate::envelope::{Counts, ErrorCode};
use crate::external::{
    Adapter, Availability, ExternalDescriptor, ExternalSettings, TempDir, cap_data, descriptor,
    finding, run_argv, timeout_or_failed, validate_target, with_auth_label,
};
use crate::observations as obs;
use crate::{
    PreparedCall, RateLimitClass, ScopeCheck, Tool, ToolContext, ToolError, ToolOutcome, ToolSpec,
};
use rustysec_core::{Mode, RiskClass};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

const PROBE_MODES: &[Mode] = &[Mode::Lab, Mode::BugBounty];
const MAX_BODY: usize = 512 * 1024;

// ------------------------------------------------------------ common

#[derive(Debug, Clone)]
struct ProbeTarget {
    target: String,
    parameter: Option<String>,
    method: String,
    data: Option<String>,
}

fn get_method() -> String {
    "GET".into()
}

fn valid_param_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']'))
}

/// Credential-naming parameters are never probed with canary
/// values (same rule as param_discover, DH-13).
fn credential_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "pwd",
        "secret",
        "otp",
        "credential",
        "auth_token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "private_key",
        "session_token",
        "csrf",
    ]
    .iter()
    .any(|k| lower == *k || lower.contains(k))
}

fn query_param_names(url: &str) -> Vec<String> {
    match url.split_once('?') {
        Some((_, query)) => query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| p.split('=').next().unwrap_or("").to_string())
            .filter(|n| valid_param_name(n))
            .collect(),
        None => Vec::new(),
    }
}

/// Validate the shared probe target shape. `need_param` probes
/// (ssrf/ssti/sqlmap) require one explicit or inferable parameter.
fn validate_probe(
    raw_target: &str,
    parameter: Option<&str>,
    method: &str,
    data: Option<&str>,
    need_param: bool,
    allow_post: bool,
) -> Result<ProbeTarget, ToolError> {
    let target = validate_target(raw_target)?;
    if !target.contains("://") {
        return Err(ToolError::validation(
            "probe target must be an explicit http(s) URL",
        ));
    }
    if target.contains('#') {
        return Err(ToolError::validation(
            "probe target must not contain a fragment",
        ));
    }
    let method = method.to_ascii_uppercase();
    if method != "GET" && !(allow_post && method == "POST") {
        return Err(ToolError::validation(if allow_post {
            "method must be GET or POST"
        } else {
            "this probe is read-only: method must be GET"
        }));
    }
    if method == "GET" && data.is_some() {
        return Err(ToolError::validation("data requires method POST"));
    }
    if let Some(data) = data {
        if data.len() > 4096 || data.chars().any(|c| c.is_control()) {
            return Err(ToolError::validation(
                "data must be <= 4096 bytes without control characters",
            ));
        }
        for pair in data.split('&').filter(|p| !p.is_empty()) {
            let name = pair.split('=').next().unwrap_or("");
            if credential_param(name) {
                return Err(ToolError::validation(format!(
                    "data field '{name}' names a credential; credential fields are never probed"
                )));
            }
        }
    }
    let parameter = match parameter {
        Some(name) => {
            if !valid_param_name(name) {
                return Err(ToolError::validation(format!(
                    "invalid parameter name '{name}'"
                )));
            }
            if credential_param(name) {
                return Err(ToolError::validation(format!(
                    "parameter '{name}' names a credential; credential parameters are never probed"
                )));
            }
            Some(name.to_string())
        }
        None => query_param_names(&target).into_iter().next().or_else(|| {
            data.and_then(|d| d.split('&').next())
                .map(|p| p.split('=').next().unwrap_or("").to_string())
                .filter(|n| valid_param_name(n) && !credential_param(n))
        }),
    };
    if let Some(name) = &parameter
        && credential_param(name)
    {
        return Err(ToolError::validation(format!(
            "parameter '{name}' names a credential; credential parameters are never probed"
        )));
    }
    if need_param && parameter.is_none() {
        return Err(ToolError::validation(
            "probe needs a parameter: target has no query parameter; pass parameter explicitly",
        ));
    }
    Ok(ProbeTarget {
        target,
        parameter,
        method,
        data: data.map(|d| d.to_string()),
    })
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Set one query/body parameter value, preserving the rest verbatim.
fn with_param(pairs_source: &str, param: &str, value: &str) -> String {
    let mut pairs: Vec<String> = Vec::new();
    let mut replaced = false;
    for pair in pairs_source.split('&').filter(|p| !p.is_empty()) {
        let name = pair.split('=').next().unwrap_or("");
        if name == param {
            if !replaced {
                pairs.push(format!("{param}={}", percent_encode(value)));
                replaced = true;
            }
        } else {
            pairs.push(pair.to_string());
        }
    }
    if !replaced {
        pairs.push(format!("{param}={}", percent_encode(value)));
    }
    pairs.join("&")
}

/// (url, body) for one probe request with `value` in the parameter.
fn probe_request(pt: &ProbeTarget, value: &str) -> (String, Option<String>) {
    let param = pt.parameter.as_deref().unwrap_or("");
    if pt.method == "POST" {
        (
            pt.target.clone(),
            Some(with_param(pt.data.as_deref().unwrap_or(""), param, value)),
        )
    } else {
        let (base, query) = match pt.target.split_once('?') {
            Some((b, q)) => (b, q),
            None => (pt.target.as_str(), ""),
        };
        (format!("{base}?{}", with_param(query, param, value)), None)
    }
}

fn canary_token(tag: &str) -> String {
    format!(
        "rsx{tag}{}",
        &crate::sha256_hex(rustysec_core::new_id("canary").as_bytes())[..16]
    )
}

/// (authority, path?query) of an http(s) URL.
fn authority_path(target: &str) -> (String, String) {
    let rest = target.split_once("://").map(|(_, r)| r).unwrap_or(target);
    match rest.find('/') {
        Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
        None => (rest.to_string(), "/".to_string()),
    }
}

fn body_text(resp: &FetchResponse) -> String {
    String::from_utf8_lossy(&resp.body).to_string()
}

fn similarity(a: &str, b: &str) -> f64 {
    let tokens = |text: &str| -> std::collections::BTreeSet<String> {
        text.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| t.len() > 2)
            .map(|t| t.to_ascii_lowercase())
            .collect()
    };
    let (ta, tb) = (tokens(a), tokens(b));
    if ta.is_empty() && tb.is_empty() {
        return 1.0;
    }
    let union = ta.union(&tb).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        ta.intersection(&tb).count() as f64 / union
    }
}

/// Redacted snippet around a needle (proof candidate quote).
fn snippet(adapter: &Adapter, text: &str, needle: &str) -> String {
    let Some(pos) = text.find(needle) else {
        return String::new();
    };
    let start = pos.saturating_sub(60);
    let end = (pos + needle.len() + 60).min(text.len());
    let mut lo = start;
    while lo > 0 && !text.is_char_boundary(lo) {
        lo -= 1;
    }
    let mut hi = end;
    while hi < text.len() && !text.is_char_boundary(hi) {
        hi += 1;
    }
    let raw: String = text[lo..hi]
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    crate::compact_summary(&adapter.scrub_auth(&raw))
}

/// Paced probe client: rate ceiling, request counting, deadline,
/// cancellation, session-lost heuristic. Auth material is injected
/// in-process from the vault, never argv/evidence.
struct ProbeClient<'a> {
    scope: &'a crate::scope::NetworkScope,
    pacer: Pacer,
    requests: u64,
    session_lost: bool,
    deadline: Instant,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl<'a> ProbeClient<'a> {
    fn new(adapter: &'a Adapter, scope: &'a crate::scope::NetworkScope, ctx: &ToolContext) -> Self {
        Self {
            scope,
            pacer: Pacer::new(adapter.rate_capped_10(ctx)),
            requests: 0,
            session_lost: false,
            deadline: Instant::now() + ctx.timeout,
            cancel: ctx.cancel.clone(),
        }
    }

    fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&str>,
        auth: Option<&crate::auth::AuthMaterial>,
        extra_headers: &[(String, String)],
    ) -> Result<(FetchResponse, Duration), String> {
        if self.cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("cancelled".into());
        }
        if Instant::now() > self.deadline {
            return Err("timeout".into());
        }
        if !self.scope.verdict(url).allowed() {
            return Err(format!(
                "probe URL {} is out of scope or excluded; refusing",
                strip_query_values(url)
            ));
        }
        self.pacer.wait();
        self.requests += 1;
        let started = Instant::now();
        let resp = typed_fetch_headers(
            method,
            url,
            body,
            auth,
            Some(self.scope),
            Duration::from_secs(15),
            MAX_BODY,
            extra_headers,
        )?;
        let elapsed = started.elapsed();
        if auth.is_some()
            && crate::auth::session_lost_heuristic(
                resp.status,
                resp.header("location").unwrap_or(""),
                "",
                url,
            )
        {
            self.session_lost = true;
        }
        Ok((resp, elapsed))
    }
}

fn scope_or_error(ctx: &ToolContext) -> Result<&crate::scope::NetworkScope, Box<ToolOutcome>> {
    ctx.scope.as_ref().ok_or_else(|| {
        Box::new(ToolOutcome::error(
            ErrorCode::Scope,
            "network tools require a scope file (--scope); none is loaded",
        ))
    })
}

/// Build the standard Wave E outcome: compact envelope, findings
/// unverified with proof candidate, coverage signal only when the
/// run was conclusive (`coverage: Some((class, finding))`).
#[allow(clippy::too_many_arguments)]
fn probe_outcome(
    adapter: &Adapter,
    tool: &str,
    pt: &ProbeTarget,
    verdict: &str,
    summary: String,
    mut data: Value,
    findings: Vec<Value>,
    coverage: Option<(&str, bool)>,
    requests: u64,
    session_lost: bool,
) -> ToolOutcome {
    let mut observations = obs::Observations::default();
    if let Some(endpoint) = obs::observe_endpoint(
        &mut observations,
        &pt.target,
        json!({"source": tool, "verdict": verdict}),
    ) {
        let asset = match &pt.parameter {
            Some(name) => {
                let param = obs::parameter_asset(&endpoint, name);
                observations.asset(
                    param.clone(),
                    Some(endpoint.clone()),
                    json!({"name": name, "source": tool}),
                );
                observations.edge(endpoint, param.clone(), "has-parameter");
                param
            }
            None => endpoint,
        };
        if let Some((class, is_finding)) = coverage {
            observations.coverage.push(obs::CoverageSignal {
                asset,
                vuln_class: class.to_string(),
                finding: is_finding,
            });
        }
    }
    if let Some(obj) = data.as_object_mut() {
        obj.insert("target".into(), json!(strip_query_values(&pt.target)));
        obj.insert("parameter".into(), json!(pt.parameter));
        obj.insert("method".into(), json!(pt.method));
        obj.insert("verdict".into(), json!(verdict));
        obj.insert("requests_sent".into(), json!(requests));
        obj.insert(
            "proof".into(),
            json!({
                "required_for_validated": true,
                "rule": "finding stays unverified until bound req/resp proof (proof bind over a proxy capture) or validation-engine evidence promotes it (DH-10); model opinion never promotes",
            }),
        );
        obj.insert(
            "coverage".into(),
            match coverage {
                Some((class, true)) => json!({"class": class, "state": "finding"}),
                Some((class, false)) => json!({"class": class, "state": "tested-clean"}),
                None => json!({"state": "not-marked (inconclusive run)"}),
            },
        );
        obj.insert("findings".into(), json!(findings));
    }
    let total = data
        .get("findings")
        .and_then(|f| f.as_array())
        .map(|f| f.len() as u64)
        .unwrap_or(0);
    let data = cap_data(data, 1000, &["findings", "probes", "ids"]);
    let evidence = serde_json::to_vec(&data).unwrap_or_default();
    let mut outcome = ToolOutcome::ok(summary, data, Counts::new(total, total), evidence);
    outcome.observations = observations;
    if adapter.settings.auth.is_some() {
        crate::external::add_auth_disclosure(&mut outcome, adapter, Some(session_lost));
    }
    if let Some(material_b) = &adapter.settings.auth_b
        && let Some(obj) = outcome.data.as_object_mut()
    {
        obj.insert(
            "auth_b".into(),
            material_b.disclosure(crate::cache::now_epoch_seconds()),
        );
    }
    outcome
}

/// One unverified finding with validation hint + proof candidate.
#[allow(clippy::too_many_arguments)]
fn probe_finding(
    title: &str,
    severity: &str,
    pt: &ProbeTarget,
    confidence: &str,
    class: &str,
    cwe: &str,
    proof_quote: &str,
    reproduction: &str,
) -> Value {
    let mut f = finding(
        title,
        severity,
        &strip_query_values(&pt.target),
        confidence,
        "single in-scope target/parameter, intrusive approve-each probe; detection only",
    );
    if let Some(obj) = f.as_object_mut() {
        obj.insert("vuln_class".into(), json!(class));
        obj.insert("cwe_ids".into(), json!([cwe]));
        obj.insert(
            "validation".into(),
            json!({"class": class, "param": pt.parameter}),
        );
        obj.insert(
            "proof_candidate".into(),
            json!({
                "quote": proof_quote,
                "source": "active-validation probe differential (evidence store); bind proxy-capture proof or run findings validate before promotion",
            }),
        );
        obj.insert("reproduction".into(), json!([reproduction]));
    }
    f
}

fn spec(
    name: &'static str,
    description: &'static str,
    parameters: Value,
    timeout_default: u64,
) -> ToolSpec {
    ToolSpec {
        name,
        description,
        parameters,
        risk_class: RiskClass::Intrusive,
        allowed_modes: PROBE_MODES,
        timeout_default: Duration::from_secs(timeout_default),
        timeout_max: Duration::from_secs(900),
        rate_limit_class: RateLimitClass::PerTarget,
    }
}

fn prepared(
    adapter: &Adapter,
    tool: &str,
    pt: &ProbeTarget,
    mut normalized: Value,
    label: String,
    auth: Option<crate::AuthBinding>,
    execute: crate::ExecuteFn,
) -> PreparedCall {
    if let Some(obj) = normalized.as_object_mut() {
        obj.insert("target".into(), json!(strip_query_values(&pt.target)));
        obj.insert("parameter".into(), json!(pt.parameter));
        obj.insert("method".into(), json!(pt.method));
        obj.insert(
            "risk_class".into(),
            json!("intrusive (approve each run, never pre-approvable)"),
        );
        obj.insert("cache".into(), json!("none (active probe)"));
        obj.insert(
            "rate_cap_per_second".into(),
            json!(adapter.settings.rate_per_second.clamp(1, 10)),
        );
    }
    let normalized = with_auth_label(adapter, normalized);
    PreparedCall {
        tool: tool.into(),
        risk_class: RiskClass::Intrusive,
        target: Some(label),
        canonical_args: normalized.to_string(),
        normalized_args: normalized.clone(),
        args_redacted: normalized,
        scope_check: ScopeCheck::Network(pt.target.clone()),
        cache_extra: vec![format!("{tool}@1")],
        revalidate: true,
        auth,
        requires_privilege: false,
        execute,
    }
}

// ------------------------------------------------------------ SSRF

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SsrfArgs {
    target: String,
    #[serde(default)]
    parameter: Option<String>,
    #[serde(default = "get_method")]
    method: String,
    #[serde(default)]
    data: Option<String>,
    /// Callback wait window for the loopback listener (seconds).
    #[serde(default)]
    wait_seconds: Option<u64>,
    #[serde(default)]
    revalidate: bool,
}

pub struct SsrfProbe(pub(crate) Adapter);
impl Tool for SsrfProbe {
    fn spec(&self) -> ToolSpec {
        spec(
            "ssrf_probe",
            "SSRF detection: baseline + one callback probe to operator-owned listener (loopback default; public OAST denied). Intrusive.",
            json!({"type":"object","properties":{
                "target":{"type":"string"},
                "parameter":{"type":"string"},
                "method":{"type":"string","enum":["GET","POST"],"default":"GET"},
                "data":{"type":"string"},
                "wait_seconds":{"type":"integer","minimum":1,"maximum":30},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            120,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: SsrfArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let _ = a.revalidate;
        let pt = validate_probe(
            &a.target,
            a.parameter.as_deref(),
            &a.method,
            a.data.as_deref(),
            true,
            true,
        )?;
        let wait = a.wait_seconds.unwrap_or(5).clamp(1, 30);
        // Callback destination is operator config only, never a
        // model argument (DH-14); re-validate here so a hand-edited
        // settings value cannot smuggle public OAST past config.
        let callback_base = match &self.0.settings.ssrf_callback_url {
            Some(raw) => Some(
                rustysec_core::config::validate_ssrf_callback_url(raw)
                    .map_err(|e| ToolError::validation(format!("tools.ssrf_callback_url {e}")))?,
            ),
            None => None,
        };
        let callback_disclosure = match &callback_base {
            Some(base) => json!({
                "mode": "operator-url",
                "base_host": base.split('/').nth(2).unwrap_or(""),
                "note": "operator-owned listener from tools.ssrf_callback_url; unique token path appended; check your listener for the token after the run",
            }),
            None => json!({
                "mode": "loopback-listener",
                "bind": "127.0.0.1 (ephemeral port)",
                "note": "native operator lab listener; only reachable by targets that can route to this host's loopback (lab). For remote engagements set tools.ssrf_callback_url to your own listener; public OAST is denied",
            }),
        };
        let adapter = self.0.clone();
        let label = format!(
            "{} {} ssrf callback probe (2 requests, wait {wait}s)",
            strip_query_values(&pt.target),
            pt.parameter.as_deref().unwrap_or("")
        );
        let normalized = json!({
            "wait_seconds": wait,
            "requests_planned": 2,
            "callback": callback_disclosure,
            "detection_only": "callback = egress evidence, not exploitable-SSRF proof; no internal-service payloads, no SMB/NTLM listeners",
        });
        let auth = adapter.auth_binding(std::slice::from_ref(&pt.target));
        let pt_exec = pt.clone();
        let adapter_exec = adapter.clone();
        Ok(prepared(
            &adapter,
            "ssrf_probe",
            &pt,
            normalized,
            label,
            auth,
            Box::new(move |ctx, _| {
                run_ssrf(&adapter_exec, &pt_exec, wait, callback_base.as_deref(), ctx)
            }),
        ))
    }
}

fn run_ssrf(
    adapter: &Adapter,
    pt: &ProbeTarget,
    wait_seconds: u64,
    callback_base: Option<&str>,
    ctx: &ToolContext,
) -> ToolOutcome {
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(&pt.target).allowed() {
        return ToolOutcome::error(ErrorCode::Scope, "ssrf target is out of scope or excluded");
    }
    let token = canary_token("ssrf");
    // Bind the loopback listener before probing so the callback
    // URL carries the real ephemeral port.
    let mut listener: Option<TcpListener> = None;
    let callback_url = match callback_base {
        Some(base) => format!("{base}/{token}"),
        None => match TcpListener::bind("127.0.0.1:0") {
            Ok(bound) => {
                let local = bound
                    .local_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                let _ = bound.set_nonblocking(true);
                listener = Some(bound);
                format!("http://{local}/{token}")
            }
            Err(e) => {
                return ToolOutcome::error(
                    ErrorCode::ToolFailed,
                    format!("cannot bind loopback SSRF listener: {e}"),
                );
            }
        },
    };
    // Listener accepts concurrently: a target that fetches the
    // callback synchronously before responding would otherwise
    // deadlock against a listener that only starts after the
    // probe response returns.
    let callback_rx = listener.map(|listener| {
        let token_thread = token.clone();
        let (tx, rx) = std::sync::mpsc::channel::<Value>();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(wait_seconds + 60);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, peer)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let read = stream.read(&mut buf).unwrap_or(0);
                        let text = String::from_utf8_lossy(&buf[..read]).to_string();
                        let first_line = text.lines().next().unwrap_or("").to_string();
                        if first_line.contains(&token_thread) {
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\nConnection: close\r\n\r\nrustysec callback ok\n",
                            );
                            let _ = tx.send(json!({
                                "received": true,
                                "request_line": crate::compact_summary(&first_line),
                                "source_ip": peer.ip().to_string(),
                            }));
                            return;
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => return,
                }
            }
        });
        rx
    });
    let mut client = ProbeClient::new(adapter, scope, ctx);
    let auth = adapter.settings.auth.clone();
    let (url, body) = probe_request(pt, &format!("rustysec-ssrf-baseline-{}", &token[..12]));
    let baseline = client.request(&pt.method, &url, body.as_deref(), auth.as_deref(), &[]);
    let (url, body) = probe_request(pt, &callback_url);
    let probe = client.request(&pt.method, &url, body.as_deref(), auth.as_deref(), &[]);
    let (baseline, probe) = match (baseline, probe) {
        (Ok(b), Ok(p)) => (b.0, p.0),
        (Err(e), _) | (_, Err(e)) => {
            // A callback may still have arrived during a failed
            // probe response; check briefly before inconclusive.
            if let Some(rx) = &callback_rx
                && let Ok(received) = rx.recv_timeout(Duration::from_secs(1))
            {
                let data = json!({
                    "callback_mode": "loopback-listener",
                    "callback_token": token,
                    "callback": received,
                    "probe_error": e,
                    "note": "callback received although the probe response failed; egress evidence only",
                });
                let quote = format!("callback received for token {token}");
                let f = probe_finding(
                    &format!(
                        "SSRF egress callback received via parameter {}",
                        pt.parameter.as_deref().unwrap_or("")
                    ),
                    "medium",
                    pt,
                    "high (unique-token callback from target)",
                    "ssrf",
                    "CWE-918",
                    &quote,
                    "re-run ssrf_probe or findings validate --class ssrf against the lab listener; bind proxy proof before reporting as validated",
                );
                return probe_outcome(
                    adapter,
                    "ssrf_probe",
                    pt,
                    "callback-received",
                    "ssrf_probe: callback received (egress evidence; probe response failed)".into(),
                    data,
                    vec![f],
                    Some(("ssrf", true)),
                    client.requests,
                    client.session_lost,
                );
            }
            return probe_outcome(
                adapter,
                "ssrf_probe",
                pt,
                "inconclusive",
                format!("ssrf_probe: inconclusive ({e})"),
                json!({"callback_token": token, "error": e}),
                Vec::new(),
                None,
                client.requests,
                client.session_lost,
            );
        }
    };
    let differential = baseline.status != probe.status
        || baseline.body.len().abs_diff(probe.body.len()) > (baseline.body.len() / 5).max(256);
    let callback: Option<Value> = callback_rx
        .as_ref()
        .and_then(|rx| rx.recv_timeout(Duration::from_secs(wait_seconds)).ok());
    let data = json!({
        "callback_mode": if callback_base.is_some() { "operator-url" } else { "loopback-listener" },
        "callback_token": token,
        "callback": callback.clone().unwrap_or_else(|| json!({"received": false})),
        "baseline_status": baseline.status,
        "probe_status": probe.status,
        "baseline_length": baseline.body.len(),
        "probe_length": probe.body.len(),
        "response_differential": differential,
        "wait_seconds": wait_seconds,
        "note": "callback receipt is egress evidence, not exploitable-SSRF proof; promotion needs response differential or internal-service evidence plus bound proof (DH-10/DH-14). DNS-only confirmation is not in the native listener v1.",
    });
    if client.session_lost {
        return probe_outcome(
            adapter,
            "ssrf_probe",
            pt,
            "inconclusive",
            "ssrf_probe: inconclusive (auth session-lost heuristic)".into(),
            data,
            Vec::new(),
            None,
            client.requests,
            true,
        );
    }
    match (&callback, callback_base) {
        (Some(_), _) => {
            let quote = format!("callback received for token {token}");
            let f = probe_finding(
                &format!(
                    "SSRF egress callback received via parameter {}",
                    pt.parameter.as_deref().unwrap_or("")
                ),
                "medium",
                pt,
                "high (unique-token callback from target)",
                "ssrf",
                "CWE-918",
                &quote,
                "re-run ssrf_probe or findings validate --class ssrf against the lab listener; bind proxy proof before reporting as validated",
            );
            probe_outcome(
                adapter,
                "ssrf_probe",
                pt,
                "callback-received",
                format!(
                    "ssrf_probe: callback received (egress evidence) via {} on {}",
                    pt.parameter.as_deref().unwrap_or(""),
                    strip_query_values(&pt.target)
                ),
                data,
                vec![f],
                Some(("ssrf", true)),
                client.requests,
                false,
            )
        }
        (None, Some(_)) => probe_outcome(
            adapter,
            "ssrf_probe",
            pt,
            "inconclusive-egress-unconfirmed",
            format!(
                "ssrf_probe: probe sent to operator callback; check listener for token {token} (egress unconfirmed here)"
            ),
            data,
            Vec::new(),
            None,
            client.requests,
            false,
        ),
        (None, None) => probe_outcome(
            adapter,
            "ssrf_probe",
            pt,
            "no-callback",
            format!(
                "ssrf_probe: no callback within {wait_seconds}s on {} (tested-clean for this parameter/method)",
                strip_query_values(&pt.target)
            ),
            data,
            Vec::new(),
            Some(("ssrf", false)),
            client.requests,
            false,
        ),
    }
}

// ------------------------------------------------------------ SSTI

/// Arithmetic-canary families (detection only: no code-execution,
/// file, or shell payloads, DH-15).
pub const SSTI_FAMILIES: &[(&str, &str, &str)] = &[
    ("jinja2/twig/nunjucks", "{{", "}}"),
    ("freemarker/velocity/mako", "${", "}"),
    ("erb/ejs", "<%= ", " %>"),
    ("ruby/pug", "#{", "}"),
    ("smarty", "{", "}"),
];

pub fn ssti_operands(seed: &str) -> (u64, u64, u64) {
    let hash = crate::sha256_hex(seed.as_bytes());
    let n = u64::from_str_radix(&hash[..8], 16).unwrap_or(0);
    let a = 700 + (n % 200);
    let b = 700 + ((n >> 8) % 200);
    (a, b, a * b)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SstiArgs {
    target: String,
    #[serde(default)]
    parameter: Option<String>,
    #[serde(default = "get_method")]
    method: String,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    revalidate: bool,
}

pub struct SstiProbe(pub(crate) Adapter);
impl Tool for SstiProbe {
    fn spec(&self) -> ToolSpec {
        spec(
            "ssti_probe",
            "SSTI detection: arithmetic-canary differential per template family (rendered product check; no code-exec payloads). Intrusive.",
            json!({"type":"object","properties":{
                "target":{"type":"string"},
                "parameter":{"type":"string"},
                "method":{"type":"string","enum":["GET","POST"],"default":"GET"},
                "data":{"type":"string"},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            120,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: SstiArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let _ = a.revalidate;
        let pt = validate_probe(
            &a.target,
            a.parameter.as_deref(),
            &a.method,
            a.data.as_deref(),
            true,
            true,
        )?;
        let adapter = self.0.clone();
        let label = format!(
            "{} {} ssti canary probe ({} requests)",
            strip_query_values(&pt.target),
            pt.parameter.as_deref().unwrap_or(""),
            SSTI_FAMILIES.len() + 1
        );
        let normalized = json!({
            "requests_planned": SSTI_FAMILIES.len() + 1,
            "families": SSTI_FAMILIES.iter().map(|f| f.0).collect::<Vec<_>>(),
            "detection_only": "arithmetic canary rendered-value check only; no code-execution/file/shell payloads (DH-15)",
        });
        let auth = adapter.auth_binding(std::slice::from_ref(&pt.target));
        let pt_exec = pt.clone();
        let adapter_exec = adapter.clone();
        Ok(prepared(
            &adapter,
            "ssti_probe",
            &pt,
            normalized,
            label,
            auth,
            Box::new(move |ctx, _| run_ssti(&adapter_exec, &pt_exec, ctx)),
        ))
    }
}

fn run_ssti(adapter: &Adapter, pt: &ProbeTarget, ctx: &ToolContext) -> ToolOutcome {
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(&pt.target).allowed() {
        return ToolOutcome::error(ErrorCode::Scope, "ssti target is out of scope or excluded");
    }
    let (a, b, product) = ssti_operands(&canary_token("ssti"));
    let product_s = product.to_string();
    let mut client = ProbeClient::new(adapter, scope, ctx);
    let auth = adapter.settings.auth.clone();
    let (url, body) = probe_request(pt, &format!("rustysec-ssti-baseline-{a}"));
    let baseline = match client.request(&pt.method, &url, body.as_deref(), auth.as_deref(), &[]) {
        Ok((resp, _)) => resp,
        Err(e) => {
            return probe_outcome(
                adapter,
                "ssti_probe",
                pt,
                "inconclusive",
                format!("ssti_probe: inconclusive (baseline failed: {e})"),
                json!({"error": e}),
                Vec::new(),
                None,
                client.requests,
                client.session_lost,
            );
        }
    };
    let baseline_text = body_text(&baseline);
    let product_in_baseline = baseline_text.contains(&product_s);
    let mut probes: Vec<Value> = Vec::new();
    let mut evaluated: Option<(String, String)> = None; // family, snippet
    let mut error_differential = false;
    let mut completed = 0usize;
    for (family, open, close) in SSTI_FAMILIES {
        let expr = format!("{open}{a}*{b}{close}");
        let (url, body) = probe_request(pt, &expr);
        match client.request(&pt.method, &url, body.as_deref(), auth.as_deref(), &[]) {
            Ok((resp, _)) => {
                completed += 1;
                let text = body_text(&resp);
                let rendered =
                    !product_in_baseline && text.contains(&product_s) && !text.contains(&expr);
                let reflected = text.contains(&expr);
                let error_diff = resp.status >= 500 && baseline.status < 500;
                if error_diff {
                    error_differential = true;
                }
                probes.push(json!({
                    "family": family,
                    "status": resp.status,
                    "length": resp.body.len(),
                    "rendered_product": rendered,
                    "reflected_literal": reflected,
                    "error_differential": error_diff,
                }));
                if rendered {
                    evaluated = Some((family.to_string(), snippet(adapter, &text, &product_s)));
                    break;
                }
            }
            Err(e) => {
                probes.push(json!({"family": family, "error": e}));
                break;
            }
        }
    }
    let data = json!({
        "operands": [a, b],
        "expected_product": product,
        "product_in_baseline": product_in_baseline,
        "baseline_status": baseline.status,
        "probes": probes,
        "error_differential": error_differential,
        "note": "rendered arithmetic product (absent from baseline, literal expression absent) is the detection criterion; reflection alone is not SSTI",
    });
    if client.session_lost {
        return probe_outcome(
            adapter,
            "ssti_probe",
            pt,
            "inconclusive",
            "ssti_probe: inconclusive (auth session-lost heuristic)".into(),
            data,
            Vec::new(),
            None,
            client.requests,
            true,
        );
    }
    if let Some((family, quote)) = evaluated {
        let f = probe_finding(
            &format!(
                "SSTI arithmetic canary evaluated ({family}) via parameter {}",
                pt.parameter.as_deref().unwrap_or("")
            ),
            "high",
            pt,
            "high (rendered canary product)",
            "ssti",
            "CWE-1336",
            &quote,
            "re-run ssti_probe or findings validate --class ssti; bind proxy proof before reporting as validated",
        );
        return probe_outcome(
            adapter,
            "ssti_probe",
            pt,
            "evaluated",
            format!(
                "ssti_probe: canary evaluated ({family}) on {}",
                strip_query_values(&pt.target)
            ),
            data,
            vec![f],
            Some(("ssti", true)),
            client.requests,
            false,
        );
    }
    if completed == SSTI_FAMILIES.len() && !error_differential && !product_in_baseline {
        return probe_outcome(
            adapter,
            "ssti_probe",
            pt,
            "not-evaluated",
            format!(
                "ssti_probe: no family evaluated the canary on {} (tested-clean for this parameter)",
                strip_query_values(&pt.target)
            ),
            data,
            Vec::new(),
            Some(("ssti", false)),
            client.requests,
            false,
        );
    }
    probe_outcome(
        adapter, "ssti_probe", pt, "inconclusive",
        "ssti_probe: inconclusive (error differential, incomplete families, or product in baseline)".into(),
        data, Vec::new(), None, client.requests, false,
    )
}

// ------------------------------------------------------------ sqlmap

/// Hard flag allowlist (plan §8.3 tier 2, DH-15): detection-only
/// boolean/error techniques at level/risk 1, single thread, paced,
/// redirects ignored, output confined to a temp dir. Enumeration /
/// dump / OS / file / stacked flags are never constructed here;
/// there is no model path to add flags. sqlmap is GPL-2.0 and runs
/// only as a user-installed subprocess (never bundled/linked).
pub fn sqlmap_argv(
    request_file: &str,
    parameter: &str,
    delay_seconds: u64,
    output_dir: &str,
) -> Vec<String> {
    vec![
        "-r".into(),
        request_file.into(),
        "-p".into(),
        parameter.into(),
        "--level=1".into(),
        "--risk=1".into(),
        "--threads=1".into(),
        format!("--delay={}", delay_seconds.max(1)),
        "--technique=BE".into(),
        "--batch".into(),
        "--flush-session".into(),
        "--fresh-queries".into(),
        "--disable-coloring".into(),
        "--ignore-redirects".into(),
        "--timeout=15".into(),
        "--retries=1".into(),
        format!("--output-dir={output_dir}"),
    ]
}

pub const SQLMAP_FORBIDDEN_FLAGS: &[&str] = &[
    "--dump",
    "--dump-all",
    "--dbs",
    "--tables",
    "--columns",
    "--os-shell",
    "--os-cmd",
    "--sql-shell",
    "--file-read",
    "--file-write",
    "--stacked-queries",
    "--banner",
    "--current-user",
    "--passwords",
    "--privileges",
    "--roles",
    "--tamper",
    "--proxy",
    "--tor",
];

#[derive(Debug, Clone, PartialEq)]
pub struct SqlmapVerdict {
    pub state: &'static str, // vulnerable | not-injectable | inconclusive
    pub types: Vec<String>,
    pub titles: Vec<String>,
}

/// Text-parse sqlmap detection output (no structured output is
/// documented; envelope is marked lower-confidence). Payload lines
/// are dropped, never stored.
pub fn parse_sqlmap_output(text: &str) -> SqlmapVerdict {
    let mut types = Vec::new();
    let mut titles = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Type:") {
            let value = crate::compact_summary(rest.trim());
            if !value.is_empty() && !types.contains(&value) {
                types.push(value);
            }
        } else if let Some(rest) = line.strip_prefix("Title:") {
            let value = crate::compact_summary(rest.trim());
            if !value.is_empty() && !titles.contains(&value) {
                titles.push(value);
            }
        }
        // "Payload:" lines intentionally dropped.
    }
    let lower = text.to_ascii_lowercase();
    let state = if !types.is_empty()
        || lower.contains("is vulnerable")
        || lower.contains("parameter(s) tested")
            && lower.contains("injectable")
            && !lower.contains("do not appear to be injectable")
    {
        "vulnerable"
    } else if lower.contains("do not appear to be injectable")
        || lower.contains("not injectable")
        || lower.contains("all tested parameters do not appear")
    {
        "not-injectable"
    } else {
        "inconclusive"
    };
    SqlmapVerdict {
        state,
        types,
        titles,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SqlmapArgs {
    target: String,
    #[serde(default)]
    parameter: Option<String>,
    #[serde(default = "get_method")]
    method: String,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    revalidate: bool,
}

pub struct SqlmapDetect(pub(crate) Adapter);
impl Tool for SqlmapDetect {
    fn spec(&self) -> ToolSpec {
        spec(
            "sqlmap_detect",
            "SQLi detection only via sqlmap subprocess (level/risk 1, technique BE, 1 thread, flag allowlist; no dump/enumeration). Intrusive.",
            json!({"type":"object","properties":{
                "target":{"type":"string"},
                "parameter":{"type":"string"},
                "method":{"type":"string","enum":["GET","POST"],"default":"GET"},
                "data":{"type":"string"},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            600,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: SqlmapArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let _ = a.revalidate;
        let pt = validate_probe(
            &a.target,
            a.parameter.as_deref(),
            &a.method,
            a.data.as_deref(),
            true,
            true,
        )?;
        let adapter = self.0.clone();
        let label = format!(
            "{} {} sqlmap detection (level/risk 1, technique BE, 1 thread)",
            strip_query_values(&pt.target),
            pt.parameter.as_deref().unwrap_or("")
        );
        let normalized = json!({
            "engine": "sqlmap (user-installed GPL subprocess, never bundled)",
            "flag_allowlist": ["-r <0600 request file>", "-p <parameter>", "--level=1", "--risk=1", "--threads=1", "--delay>=1", "--technique=BE", "--batch", "--flush-session", "--fresh-queries", "--disable-coloring", "--ignore-redirects", "--timeout=15", "--retries=1", "--output-dir=<temp>"],
            "detection_only": "boolean/error techniques only; no union/time/stacked, no enumeration/dump/os/file flags are ever constructed (DH-15); text-parse verdict is lower-confidence",
        });
        let auth = adapter.auth_binding(std::slice::from_ref(&pt.target));
        let pt_exec = pt.clone();
        let adapter_exec = adapter.clone();
        Ok(prepared(
            &adapter,
            "sqlmap_detect",
            &pt,
            normalized,
            label,
            auth,
            Box::new(move |ctx, _| run_sqlmap(&adapter_exec, &pt_exec, ctx)),
        ))
    }
}

fn run_sqlmap(adapter: &Adapter, pt: &ProbeTarget, ctx: &ToolContext) -> ToolOutcome {
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(&pt.target).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "sqlmap target is out of scope or excluded",
        );
    }
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let temp = match TempDir::new("sqlmap") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    // Request file (0600) carries target + auth headers so neither
    // credentials nor the full URL need argv exposure beyond -p.
    let parsed = match crate::scope::target_host(&pt.target) {
        Some(host) => host,
        None => return ToolOutcome::error(ErrorCode::Validation, "cannot determine target host"),
    };
    let (host_header, path_query) = authority_path(&pt.target);
    let _ = &parsed;
    let mut request = format!(
        "{} {path_query} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: rustysec-sqlmap-detect/1\r\nAccept: */*\r\n",
        pt.method
    );
    if let Some(material) = &adapter.settings.auth {
        for (name, value) in material.header_pairs() {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    if let Some(data) = &pt.data {
        request.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", data.len()));
    }
    request.push_str("Connection: close\r\n\r\n");
    if let Some(data) = &pt.data {
        request.push_str(data);
    }
    let request_path = temp.0.join("request.txt");
    if let Err(e) = std::fs::write(&request_path, &request) {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("cannot write request file: {e}"),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&request_path, std::fs::Permissions::from_mode(0o600));
    }
    let output_dir = temp.0.join("out");
    let rate = adapter.rate_capped_10(ctx);
    let delay = (1.0 / rate as f64).ceil() as u64;
    let argv = sqlmap_argv(
        &request_path.to_string_lossy(),
        pt.parameter.as_deref().unwrap_or(""),
        delay,
        &output_dir.to_string_lossy(),
    );
    debug_assert!(argv.iter().all(|a| {
        !SQLMAP_FORBIDDEN_FLAGS
            .iter()
            .any(|f| a == f || a.starts_with(&format!("{f}=")))
    }));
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
        Err(e) => return timeout_or_failed("sqlmap", e),
    };
    let stdout = adapter.scrub_auth(&String::from_utf8_lossy(&out.stdout));
    let verdict = parse_sqlmap_output(&stdout);
    // Evidence: verdict lines only — payload lines and raw bodies
    // are dropped; query values stripped.
    let evidence_lines: Vec<String> = stdout
        .lines()
        .filter(|line| {
            let t = line.trim();
            t.starts_with("Parameter:")
                || t.starts_with("Type:")
                || t.starts_with("Title:")
                || t.contains("injectable")
                || t.contains("is vulnerable")
        })
        .map(|line| strip_query_values(&crate::compact_summary(line)))
        .take(40)
        .collect();
    let data = json!({
        "engine": "sqlmap",
        "sqlmap_version": adapter.version(),
        "types": verdict.types,
        "titles": verdict.titles,
        "evidence_lines": evidence_lines,
        "exit_status": out.exit_status,
        "confidence_note": "text-parse verdict (sqlmap has no documented structured output); lower-confidence until proof-bound",
        "note": "detection only (technique BE, level/risk 1); no data was enumerated or extracted",
    });
    match verdict.state {
        "vulnerable" => {
            let quote = verdict
                .titles
                .first()
                .cloned()
                .unwrap_or_else(|| "sqlmap reported injectable parameter".into());
            let f = probe_finding(
                &format!(
                    "SQL injection detected by sqlmap ({}) via parameter {}",
                    verdict.types.join(", "),
                    pt.parameter.as_deref().unwrap_or("")
                ),
                "high",
                pt,
                "medium (sqlmap text-parse, detection-only)",
                "sqli",
                "CWE-89",
                &quote,
                "re-run sqlmap_detect or findings validate --class sqli; bind proxy proof before reporting as validated",
            );
            probe_outcome(
                adapter,
                "sqlmap_detect",
                pt,
                "vulnerable",
                format!(
                    "sqlmap_detect: injectable ({}) on {}",
                    verdict.types.join(", "),
                    strip_query_values(&pt.target)
                ),
                data,
                vec![f],
                Some(("sqli", true)),
                0,
                false,
            )
        }
        "not-injectable" => probe_outcome(
            adapter,
            "sqlmap_detect",
            pt,
            "not-injectable",
            format!(
                "sqlmap_detect: parameter not injectable (BE, level/risk 1) on {} (tested-clean)",
                strip_query_values(&pt.target)
            ),
            data,
            Vec::new(),
            Some(("sqli", false)),
            0,
            false,
        ),
        _ => probe_outcome(
            adapter,
            "sqlmap_detect",
            pt,
            "inconclusive",
            "sqlmap_detect: inconclusive (no injectable/not-injectable verdict in output)".into(),
            data,
            Vec::new(),
            None,
            0,
            false,
        ),
    }
}

// ------------------------------------------------------------ IDOR

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdorArgs {
    target: String,
    #[serde(default)]
    parameter: Option<String>,
    /// Up to 2 additional object ids for the parameter (bounded;
    /// no bulk enumeration, DH-16).
    #[serde(default)]
    alt_ids: Vec<String>,
    /// Optional owner marker expected in account A's response
    /// (e.g. A's username); presence in B's response is strong
    /// evidence. Never a secret value.
    #[serde(default)]
    owner_marker: Option<String>,
    #[serde(default)]
    revalidate: bool,
}

pub struct IdorProbe(pub(crate) Adapter);
impl Tool for IdorProbe {
    fn spec(&self) -> ToolSpec {
        spec(
            "idor_probe",
            "IDOR/broken-access detection: two-account read-only comparison (A vs B vs unauthenticated, bounded ids). Intrusive.",
            json!({"type":"object","properties":{
                "target":{"type":"string"},
                "parameter":{"type":"string"},
                "alt_ids":{"type":"array","items":{"type":"string"},"maxItems":2},
                "owner_marker":{"type":"string"},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            180,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: IdorArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let _ = a.revalidate;
        let pt = validate_probe(&a.target, a.parameter.as_deref(), "GET", None, false, false)?;
        if a.alt_ids.len() > 2 {
            return Err(ToolError::validation(
                "alt_ids capped at 2 (bounded comparison, no bulk enumeration)",
            ));
        }
        for id in &a.alt_ids {
            if id.is_empty()
                || id.len() > 64
                || !id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err(ToolError::validation(format!(
                    "invalid alt id '{id}': use 1-64 chars of [A-Za-z0-9-_.]"
                )));
            }
        }
        if !a.alt_ids.is_empty() && pt.parameter.is_none() {
            return Err(ToolError::validation(
                "alt_ids requires a parameter naming the object id",
            ));
        }
        if let Some(marker) = &a.owner_marker
            && (marker.is_empty() || marker.len() > 128 || marker.chars().any(|c| c.is_control()))
        {
            return Err(ToolError::validation(
                "owner_marker must be 1-128 chars without control characters (never a secret)",
            ));
        }
        // Two distinct operator profiles are mandatory (DH-16).
        let (Some(material_a), Some(material_b)) = (&self.0.settings.auth, &self.0.settings.auth_b)
        else {
            return Err(ToolError::validation(
                "idor_probe requires two operator auth profiles: run with --auth <profile-a> --auth-b <profile-b> (add them with `rustysec auth add`)",
            ));
        };
        if material_a.label() == material_b.label()
            || material_a.hash_prefix() == material_b.hash_prefix()
        {
            return Err(ToolError::validation(
                "idor_probe requires two distinct auth profiles (account A and account B must differ)",
            ));
        }
        let adapter = self.0.clone();
        let ids = 1 + a.alt_ids.len();
        let label = format!(
            "{} idor two-account read-only comparison ({ids} id(s) x A/B/unauthenticated = {} requests)",
            strip_query_values(&pt.target),
            ids * 3
        );
        let normalized = json!({
            "alt_ids": a.alt_ids,
            "owner_marker_present": a.owner_marker.is_some(),
            "requests_planned": ids * 3,
            "read_only": "GET only; state-changing comparisons are not constructed in v1 (DH-16 read-only default, enforced)",
            "note": "proof is the differential (status/length/hash/marker), not collected data; bodies are hashed, never stored",
        });
        let auth = adapter.auth_binding_two(std::slice::from_ref(&pt.target));
        let pt_exec = pt.clone();
        let alt_ids = a.alt_ids.clone();
        let owner_marker = a.owner_marker.clone();
        let adapter_exec = adapter.clone();
        Ok(prepared(
            &adapter,
            "idor_probe",
            &pt,
            normalized,
            label,
            auth,
            Box::new(move |ctx, _| {
                run_idor(
                    &adapter_exec,
                    &pt_exec,
                    &alt_ids,
                    owner_marker.as_deref(),
                    ctx,
                )
            }),
        ))
    }
}

fn run_idor(
    adapter: &Adapter,
    pt: &ProbeTarget,
    alt_ids: &[String],
    owner_marker: Option<&str>,
    ctx: &ToolContext,
) -> ToolOutcome {
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(&pt.target).allowed() {
        return ToolOutcome::error(ErrorCode::Scope, "idor target is out of scope or excluded");
    }
    let (Some(material_a), Some(material_b)) = (&adapter.settings.auth, &adapter.settings.auth_b)
    else {
        return ToolOutcome::error(
            ErrorCode::Validation,
            "idor_probe requires --auth <profile-a> and --auth-b <profile-b>",
        );
    };
    let mut urls = vec![pt.target.clone()];
    for id in alt_ids {
        urls.push(probe_request(pt, id).0);
    }
    let mut client = ProbeClient::new(adapter, scope, ctx);
    let mut ids_out: Vec<Value> = Vec::new();
    let mut finding_ids: Vec<Value> = Vec::new();
    let mut any_clean = false;
    let mut any_inconclusive = false;
    for (idx, url) in urls.iter().enumerate() {
        let fetch = |client: &mut ProbeClient,
                     auth: Option<&crate::auth::AuthMaterial>|
         -> Result<FetchResponse, String> {
            client
                .request("GET", url, None, auth, &[])
                .map(|(resp, _)| resp)
        };
        let resp_a = fetch(&mut client, Some(material_a.as_ref()));
        let resp_b = fetch(&mut client, Some(material_b.as_ref()));
        let resp_u = fetch(&mut client, None);
        let (resp_a, resp_b, resp_u) = match (resp_a, resp_b, resp_u) {
            (Ok(a), Ok(b), Ok(u)) => (a, b, u),
            _ => {
                any_inconclusive = true;
                ids_out.push(json!({"index": idx, "verdict": "inconclusive (request failed)"}));
                continue;
            }
        };
        let (text_a, text_b, text_u) = (body_text(&resp_a), body_text(&resp_b), body_text(&resp_u));
        let marker_in = |text: &str| owner_marker.is_some_and(|m| text.contains(m));
        let same = |status: u64, text: &str| {
            (200..300).contains(&status)
                && (crate::sha256_hex(text.as_bytes()) == crate::sha256_hex(text_a.as_bytes())
                    || similarity(&text_a, text) >= 0.9
                    || marker_in(text))
        };
        let a_ok = (200..300).contains(&resp_a.status);
        let b_same = same(resp_b.status, &text_b);
        let u_same = same(resp_u.status, &text_u);
        let verdict = if !a_ok {
            any_inconclusive = true;
            "inconclusive (account A cannot access the object; wrong id or session)"
        } else if b_same && !u_same {
            "idor-suspected (B accessed A's object; unauthenticated could not)"
        } else if b_same && u_same {
            any_clean = true;
            "public-or-shared (unauthenticated sees the same object)"
        } else {
            any_clean = true;
            "access-controlled (B denied or different object)"
        };
        if verdict.starts_with("idor-suspected") {
            let quote = match owner_marker {
                Some(marker) if marker_in(&text_b) => snippet(adapter, &text_b, marker),
                _ => format!(
                    "account B status {} length {} vs account A status {} length {}; unauthenticated status {}",
                    resp_b.status,
                    resp_b.body.len(),
                    resp_a.status,
                    resp_a.body.len(),
                    resp_u.status
                ),
            };
            finding_ids.push(probe_finding(
                &format!(
                    "IDOR/broken access control: account B accessed account A's object ({})",
                    strip_query_values(url)
                ),
                "high",
                pt,
                if owner_marker.is_some_and(|_| marker_in(&text_b)) {
                    "high (owner marker in B response)"
                } else {
                    "medium (response differential)"
                },
                "idor",
                "CWE-862",
                &quote,
                "re-run idor_probe with the same two profiles; bind proxy proof for A/B captures before reporting as validated",
            ));
        }
        ids_out.push(json!({
            "index": idx,
            "url": strip_query_values(url),
            "a": {"status": resp_a.status, "length": resp_a.body.len(), "body_sha256": crate::sha256_hex(&resp_a.body), "owner_marker": marker_in(&text_a)},
            "b": {"status": resp_b.status, "length": resp_b.body.len(), "body_sha256": crate::sha256_hex(&resp_b.body), "owner_marker": marker_in(&text_b), "similarity_to_a": (similarity(&text_a, &text_b) * 1000.0).round() / 1000.0},
            "unauthenticated": {"status": resp_u.status, "length": resp_u.body.len(), "body_sha256": crate::sha256_hex(&resp_u.body), "owner_marker": marker_in(&text_u)},
            "verdict": verdict,
        }));
    }
    let data = json!({
        "ids": ids_out,
        "account_a": material_a.label(),
        "account_b": material_b.label(),
        "note": "read-only GET comparison; bodies hashed not stored; no bulk enumeration (<=3 ids)",
    });
    if client.session_lost {
        return probe_outcome(
            adapter,
            "idor_probe",
            pt,
            "inconclusive",
            "idor_probe: inconclusive (auth session-lost heuristic)".into(),
            data,
            Vec::new(),
            None,
            client.requests,
            true,
        );
    }
    if !finding_ids.is_empty() {
        let n = finding_ids.len();
        return probe_outcome(
            adapter,
            "idor_probe",
            pt,
            "idor-suspected",
            format!(
                "idor_probe: {n} id(s) accessible cross-account on {}",
                strip_query_values(&pt.target)
            ),
            data,
            finding_ids,
            Some(("idor", true)),
            client.requests,
            false,
        );
    }
    if any_clean && !any_inconclusive {
        return probe_outcome(
            adapter,
            "idor_probe",
            pt,
            "access-controlled",
            format!(
                "idor_probe: no cross-account access on {} (tested-clean for compared ids)",
                strip_query_values(&pt.target)
            ),
            data,
            Vec::new(),
            Some(("idor", false)),
            client.requests,
            false,
        );
    }
    probe_outcome(
        adapter,
        "idor_probe",
        pt,
        "inconclusive",
        "idor_probe: inconclusive (account A access or request failure)".into(),
        data,
        Vec::new(),
        None,
        client.requests,
        false,
    )
}

// ------------------------------------------------------------ race

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RaceArgs {
    target: String,
    #[serde(default = "get_method")]
    method: String,
    #[serde(default)]
    data: Option<String>,
    /// Parallel burst size (2..=8, single burst).
    #[serde(default)]
    parallel: Option<u64>,
    /// Optional success marker; duplicate marker successes on a
    /// POST burst are the finding criterion.
    #[serde(default)]
    success_marker: Option<String>,
    #[serde(default)]
    revalidate: bool,
}

pub struct RaceProbe(pub(crate) Adapter);
impl Tool for RaceProbe {
    fn spec(&self) -> ToolSpec {
        spec(
            "race_probe",
            "Race-condition safe probe: sequential baseline + one bounded parallel burst (<=8), timing/count differential. Intrusive.",
            json!({"type":"object","properties":{
                "target":{"type":"string"},
                "method":{"type":"string","enum":["GET","POST"],"default":"GET"},
                "data":{"type":"string"},
                "parallel":{"type":"integer","minimum":2,"maximum":8},
                "success_marker":{"type":"string"},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            120,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: RaceArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let _ = a.revalidate;
        let pt = validate_probe(&a.target, None, &a.method, a.data.as_deref(), false, true)?;
        let parallel = a.parallel.unwrap_or(5).clamp(2, 8);
        if let Some(marker) = &a.success_marker
            && (marker.is_empty() || marker.len() > 128 || marker.chars().any(|c| c.is_control()))
        {
            return Err(ToolError::validation(
                "success_marker must be 1-128 chars without control characters",
            ));
        }
        let adapter = self.0.clone();
        let label = format!(
            "{} {} race probe (2 sequential + {parallel} parallel burst{})",
            strip_query_values(&pt.target),
            pt.method,
            if pt.method == "POST" {
                "; POST may duplicate a state change — operator-chosen endpoint only"
            } else {
                ""
            }
        );
        let normalized = json!({
            "parallel": parallel,
            "requests_planned": 2 + parallel,
            "success_marker_present": a.success_marker.is_some(),
            "note": "single bounded burst (rate-ceiling exception disclosed, <=8 concurrent, no repeat bursts); differential only, no exploitation",
        });
        let auth = adapter.auth_binding(std::slice::from_ref(&pt.target));
        let pt_exec = pt.clone();
        let marker = a.success_marker.clone();
        let adapter_exec = adapter.clone();
        Ok(prepared(
            &adapter,
            "race_probe",
            &pt,
            normalized,
            label,
            auth,
            Box::new(move |ctx, _| {
                run_race(&adapter_exec, &pt_exec, parallel, marker.as_deref(), ctx)
            }),
        ))
    }
}

fn run_race(
    adapter: &Adapter,
    pt: &ProbeTarget,
    parallel: u64,
    success_marker: Option<&str>,
    ctx: &ToolContext,
) -> ToolOutcome {
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(&pt.target).allowed() {
        return ToolOutcome::error(ErrorCode::Scope, "race target is out of scope or excluded");
    }
    let mut client = ProbeClient::new(adapter, scope, ctx);
    let auth = adapter.settings.auth.clone();
    let mut baseline: Vec<Value> = Vec::new();
    let mut baseline_sigs: Vec<(u64, usize, bool)> = Vec::new();
    for _ in 0..2 {
        match client.request(
            &pt.method,
            &pt.target,
            pt.data.as_deref(),
            auth.as_deref(),
            &[],
        ) {
            Ok((resp, elapsed)) => {
                let marker = success_marker.is_some_and(|m| body_text(&resp).contains(m));
                baseline_sigs.push((resp.status, resp.body.len(), marker));
                baseline.push(json!({
                    "status": resp.status, "length": resp.body.len(),
                    "elapsed_ms": elapsed.as_millis() as u64, "success_marker": marker,
                }));
            }
            Err(e) => {
                return probe_outcome(
                    adapter,
                    "race_probe",
                    pt,
                    "inconclusive",
                    format!("race_probe: inconclusive (baseline failed: {e})"),
                    json!({"error": e}),
                    Vec::new(),
                    None,
                    client.requests,
                    client.session_lost,
                );
            }
        }
    }
    // One bounded parallel burst. Threads share only cloned,
    // already-validated inputs; scope was checked above and the
    // transport rebinding guard still applies per connection.
    let burst_started = Instant::now();
    let handles: Vec<_> = (0..parallel)
        .map(|_| {
            let target = pt.target.clone();
            let method = pt.method.clone();
            let data = pt.data.clone();
            let auth = auth.clone();
            let scope = scope.clone();
            let marker = success_marker.map(|m| m.to_string());
            std::thread::spawn(move || {
                let started = Instant::now();
                let result = typed_fetch_headers(
                    &method,
                    &target,
                    data.as_deref(),
                    auth.as_deref(),
                    Some(&scope),
                    Duration::from_secs(15),
                    MAX_BODY,
                    &[],
                );
                match result {
                    Ok(resp) => {
                        let has_marker = marker
                            .as_deref()
                            .is_some_and(|m| body_text(&resp).contains(m));
                        json!({
                            "status": resp.status, "length": resp.body.len(),
                            "elapsed_ms": started.elapsed().as_millis() as u64,
                            "success_marker": has_marker,
                        })
                    }
                    Err(e) => {
                        json!({"error": e, "elapsed_ms": started.elapsed().as_millis() as u64})
                    }
                }
            })
        })
        .collect();
    let burst: Vec<Value> = handles
        .into_iter()
        .map(|h| {
            h.join()
                .unwrap_or_else(|_| json!({"error": "burst thread panicked"}))
        })
        .collect();
    let burst_ms = burst_started.elapsed().as_millis() as u64;
    let requests = client.requests + parallel;
    let burst_ok: Vec<&Value> = burst.iter().filter(|r| r.get("status").is_some()).collect();
    let marker_successes = burst_ok
        .iter()
        .filter(|r| r["success_marker"].as_bool() == Some(true))
        .count();
    let statuses: std::collections::BTreeSet<u64> = burst_ok
        .iter()
        .filter_map(|r| r["status"].as_u64())
        .collect();
    let lengths: Vec<usize> = burst_ok
        .iter()
        .filter_map(|r| r["length"].as_u64().map(|l| l as usize))
        .collect();
    let length_spread = match (lengths.iter().max(), lengths.iter().min()) {
        (Some(max), Some(min)) => max - min,
        _ => 0,
    };
    let baseline_consistent = baseline_sigs.len() == 2
        && baseline_sigs[0].0 == baseline_sigs[1].0
        && baseline_sigs[0].1.abs_diff(baseline_sigs[1].1) <= 64;
    let differential = statuses.len() > 1 || length_spread > 256;
    let data = json!({
        "baseline": baseline,
        "burst": burst,
        "burst_wall_ms": burst_ms,
        "parallel": parallel,
        "marker_successes_in_burst": marker_successes,
        "baseline_consistent": baseline_consistent,
        "differential": differential,
        "note": "timing/count differential only; a differential alone is not race proof and marks no coverage",
    });
    if client.session_lost {
        return probe_outcome(
            adapter,
            "race_probe",
            pt,
            "inconclusive",
            "race_probe: inconclusive (auth session-lost heuristic)".into(),
            data,
            Vec::new(),
            None,
            requests,
            true,
        );
    }
    if pt.method == "POST" && success_marker.is_some() && marker_successes > 1 {
        let f = probe_finding(
            &format!(
                "Possible race condition: {marker_successes} duplicate success markers in one parallel POST burst"
            ),
            "medium",
            pt,
            "medium (duplicate success differential)",
            "race",
            "CWE-362",
            &format!(
                "{marker_successes} of {parallel} parallel POST responses contained the success marker"
            ),
            "re-run race_probe on the same operator-chosen endpoint; bind proxy proof before reporting as validated",
        );
        return probe_outcome(
            adapter,
            "race_probe",
            pt,
            "duplicate-success",
            format!(
                "race_probe: {marker_successes} duplicate successes in burst on {}",
                strip_query_values(&pt.target)
            ),
            data,
            vec![f],
            Some(("race", true)),
            requests,
            false,
        );
    }
    if burst_ok.len() as u64 == parallel && baseline_consistent && !differential {
        return probe_outcome(
            adapter,
            "race_probe",
            pt,
            "consistent",
            format!(
                "race_probe: burst consistent with baseline on {} (tested-clean for this profile)",
                strip_query_values(&pt.target)
            ),
            data,
            Vec::new(),
            Some(("race", false)),
            requests,
            false,
        );
    }
    probe_outcome(
        adapter,
        "race_probe",
        pt,
        "inconclusive-differential",
        "race_probe: differential observed; manual follow-up needed (no coverage marked)".into(),
        data,
        Vec::new(),
        None,
        requests,
        false,
    )
}

// ------------------------------------------------------------ cache

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheArgs {
    target: String,
    #[serde(default)]
    revalidate: bool,
}

pub struct CacheProbe(pub(crate) Adapter);
impl Tool for CacheProbe {
    fn spec(&self) -> ToolSpec {
        spec(
            "cache_probe",
            "Cache safe probe: unique cache-buster paths + unkeyed-header canary differential; never poisons shared caches. Intrusive.",
            json!({"type":"object","properties":{
                "target":{"type":"string"},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            120,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: CacheArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let _ = a.revalidate;
        let pt = validate_probe(&a.target, None, "GET", None, false, false)?;
        let adapter = self.0.clone();
        let label = format!(
            "{} cache differential probe (4 requests, unique cache-busters)",
            strip_query_values(&pt.target)
        );
        let normalized = json!({
            "requests_planned": 4,
            "note": "every request carries a unique cache-buster; canary is an inert .invalid host token; no stored malicious content, shared caches are never poisoned (DH-17)",
        });
        let auth = adapter.auth_binding(std::slice::from_ref(&pt.target));
        let pt_exec = pt.clone();
        let adapter_exec = adapter.clone();
        Ok(prepared(
            &adapter,
            "cache_probe",
            &pt,
            normalized,
            label,
            auth,
            Box::new(move |ctx, _| run_cache(&adapter_exec, &pt_exec, ctx)),
        ))
    }
}

fn cache_headers(resp: &FetchResponse) -> Value {
    let mut out = serde_json::Map::new();
    for name in ["cache-control", "age", "x-cache", "expires", "vary", "etag"] {
        if let Some(value) = resp.header(name) {
            out.insert(name.into(), json!(crate::compact_summary(value)));
        }
    }
    Value::Object(out)
}

fn response_cacheable(resp: &FetchResponse) -> bool {
    let cc = resp
        .header("cache-control")
        .unwrap_or("")
        .to_ascii_lowercase();
    if cc.contains("no-store") || cc.contains("private") {
        return false;
    }
    cc.contains("public")
        || cc.contains("max-age")
        || cc.contains("s-maxage")
        || resp.header("age").is_some()
        || resp
            .header("x-cache")
            .is_some_and(|v| v.to_ascii_lowercase().contains("hit"))
}

fn run_cache(adapter: &Adapter, pt: &ProbeTarget, ctx: &ToolContext) -> ToolOutcome {
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(&pt.target).allowed() {
        return ToolOutcome::error(ErrorCode::Scope, "cache target is out of scope or excluded");
    }
    let token = canary_token("cache");
    let canary_host = format!("{token}.invalid");
    let busted = |suffix: &str| {
        let sep = if pt.target.contains('?') { "&" } else { "?" };
        format!("{}{sep}rustysec_cb={token}{suffix}", pt.target)
    };
    let mut client = ProbeClient::new(adapter, scope, ctx);
    let auth = adapter.settings.auth.clone();
    type CacheStep = (&'static str, String, Vec<(String, String)>);
    let steps: Vec<CacheStep> = vec![
        ("baseline", busted("a"), Vec::new()),
        ("repeat-same-buster", busted("a"), Vec::new()),
        (
            "unkeyed-header-canary",
            busted("b"),
            vec![("X-Forwarded-Host".into(), canary_host.clone())],
        ),
        (
            "no-cache-control",
            busted("c"),
            vec![("Cache-Control".into(), "no-cache".into())],
        ),
    ];
    let mut probes: Vec<Value> = Vec::new();
    let mut canary_reflected = false;
    let mut canary_cacheable = false;
    let mut canary_snippet = String::new();
    let mut completed = 0usize;
    for (name, url, headers) in &steps {
        match client.request("GET", url, None, auth.as_deref(), headers) {
            Ok((resp, elapsed)) => {
                completed += 1;
                let text = body_text(&resp);
                let location = resp.header("location").unwrap_or("");
                let reflected = text.contains(&canary_host) || location.contains(&canary_host);
                if *name == "unkeyed-header-canary" {
                    canary_reflected = reflected;
                    canary_cacheable = response_cacheable(&resp);
                    if reflected {
                        canary_snippet = snippet(adapter, &text, &canary_host);
                        if canary_snippet.is_empty() {
                            canary_snippet = format!("Location reflects canary host {canary_host}");
                        }
                    }
                }
                probes.push(json!({
                    "step": name,
                    "status": resp.status,
                    "length": resp.body.len(),
                    "elapsed_ms": elapsed.as_millis() as u64,
                    "cache_headers": cache_headers(&resp),
                    "canary_reflected": reflected,
                }));
            }
            Err(e) => {
                probes.push(json!({"step": name, "error": e}));
                break;
            }
        }
    }
    let data = json!({
        "canary_host": canary_host,
        "probes": probes,
        "canary_reflected": canary_reflected,
        "canary_response_cacheable": canary_cacheable,
        "note": "unique cache-buster on every request; reflection + cacheable response indicates poisoning surface, but no shared cache entry was poisoned (DH-17)",
    });
    if client.session_lost {
        return probe_outcome(
            adapter,
            "cache_probe",
            pt,
            "inconclusive",
            "cache_probe: inconclusive (auth session-lost heuristic)".into(),
            data,
            Vec::new(),
            None,
            client.requests,
            true,
        );
    }
    if canary_reflected && canary_cacheable {
        let f = probe_finding(
            "Cache poisoning surface: unkeyed X-Forwarded-Host canary reflected in cacheable response",
            "medium",
            pt,
            "medium (canary reflection + cacheable headers, unique buster)",
            "cache",
            "CWE-444",
            &canary_snippet,
            "re-run cache_probe; bind proxy proof before reporting as validated; do not poison shared caches to confirm",
        );
        return probe_outcome(
            adapter,
            "cache_probe",
            pt,
            "canary-reflected-cacheable",
            format!(
                "cache_probe: canary reflected in cacheable response on {}",
                strip_query_values(&pt.target)
            ),
            data,
            vec![f],
            Some(("cache", true)),
            client.requests,
            false,
        );
    }
    if completed == steps.len() && !canary_reflected {
        return probe_outcome(
            adapter,
            "cache_probe",
            pt,
            "no-reflection",
            format!(
                "cache_probe: canary not reflected on {} (tested-clean for this profile)",
                strip_query_values(&pt.target)
            ),
            data,
            Vec::new(),
            Some(("cache", false)),
            client.requests,
            false,
        );
    }
    probe_outcome(
        adapter,
        "cache_probe",
        pt,
        "inconclusive-differential",
        "cache_probe: inconclusive (canary reflected but not cacheable, or incomplete)".into(),
        data,
        Vec::new(),
        None,
        client.requests,
        false,
    )
}

// ------------------------------------------------------------ smuggling

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SmugglingArgs {
    target: String,
    #[serde(default)]
    revalidate: bool,
}

pub struct SmugglingProbe(pub(crate) Adapter);
impl Tool for SmugglingProbe {
    fn spec(&self) -> ToolSpec {
        spec(
            "smuggling_probe",
            "Request-smuggling safe probe: parser differential only (absolute-form/header-shape variants, no desync payloads). Intrusive.",
            json!({"type":"object","properties":{
                "target":{"type":"string"},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            120,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: SmugglingArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let _ = a.revalidate;
        let pt = validate_probe(&a.target, None, "GET", None, false, false)?;
        let adapter = self.0.clone();
        let label = format!(
            "{} smuggling safe-differential probe (5 requests, no desync payloads)",
            strip_query_values(&pt.target)
        );
        let normalized = json!({
            "requests_planned": 5,
            "note": "detection-only timing/differential v1 (DH-17): no CL/TE conflicts, no body ambiguity, Connection: close per request; consistent results do not rule out desync",
        });
        let auth = adapter.auth_binding(std::slice::from_ref(&pt.target));
        let pt_exec = pt.clone();
        let adapter_exec = adapter.clone();
        Ok(prepared(
            &adapter,
            "smuggling_probe",
            &pt,
            normalized,
            label,
            auth,
            Box::new(move |ctx, _| run_smuggling(&adapter_exec, &pt_exec, ctx)),
        ))
    }
}

fn run_smuggling(adapter: &Adapter, pt: &ProbeTarget, ctx: &ToolContext) -> ToolOutcome {
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(&pt.target).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "smuggling target is out of scope or excluded",
        );
    }
    let token = canary_token("smug");
    let (authority, path_query) = authority_path(&pt.target);
    let auth_headers = match &adapter.settings.auth {
        Some(material) => material
            .header_pairs()
            .iter()
            .map(|(n, v)| format!("{n}: {v}\r\n"))
            .collect::<String>(),
        None => String::new(),
    };
    let head = |request_target: &str, extra: &str| {
        format!(
            "GET {request_target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: rustysec-smuggling-probe/1\r\nAccept: */*\r\nAccept-Encoding: identity\r\n{auth_headers}{extra}Connection: close\r\n\r\n"
        )
    };
    let steps: Vec<(&str, String)> = vec![
        ("baseline", head(&path_query, "")),
        ("baseline-repeat", head(&path_query, "")),
        (
            "absolute-form",
            head(
                &format!(
                    "{}://{authority}{path_query}",
                    pt.target.split("://").next().unwrap_or("http")
                ),
                "",
            ),
        ),
        (
            "header-whitespace",
            head(&path_query, &format!("X-RustySec-Probe : {token}\r\n")),
        ),
        (
            "duplicate-benign-header",
            head(
                &path_query,
                &format!("X-RustySec-Probe: {token}\r\nX-RustySec-Probe: {token}\r\n"),
            ),
        ),
    ];
    let mut pacer = Pacer::new(adapter.rate_capped_10(ctx));
    let mut probes: Vec<Value> = Vec::new();
    let mut baseline: Option<(u64, usize, u64)> = None;
    let mut differential = false;
    let mut completed = 0usize;
    let mut requests = 0u64;
    for (name, request_head) in &steps {
        if ctx.cancel.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        pacer.wait();
        requests += 1;
        let started = Instant::now();
        match typed_fetch_custom(
            &pt.target,
            request_head,
            Some(scope),
            Duration::from_secs(15),
            MAX_BODY,
        ) {
            Ok(resp) => {
                completed += 1;
                let elapsed_ms = started.elapsed().as_millis() as u64;
                match baseline {
                    None => baseline = Some((resp.status, resp.body.len(), elapsed_ms)),
                    Some((b_status, b_len, b_ms)) => {
                        if resp.status != b_status
                            || resp.body.len().abs_diff(b_len) > (b_len / 5).max(256)
                            || elapsed_ms > b_ms.saturating_mul(3).saturating_add(2000)
                        {
                            differential = true;
                        }
                    }
                }
                probes.push(json!({
                    "step": name,
                    "status": resp.status,
                    "length": resp.body.len(),
                    "elapsed_ms": elapsed_ms,
                }));
            }
            Err(e) => {
                probes.push(json!({"step": name, "error": adapter.scrub_auth(&e)}));
                break;
            }
        }
    }
    let data = json!({
        "probes": probes,
        "differential": differential,
        "note": "safe differential v1 only (DH-17): no desync payloads were sent; a differential indicates parser discrepancy surface for manual follow-up, consistency does not rule out smuggling",
    });
    if completed == steps.len() && !differential {
        return probe_outcome(
            adapter,
            "smuggling_probe",
            pt,
            "consistent",
            format!(
                "smuggling_probe: parser responses consistent on {} (tested-clean for safe profile)",
                strip_query_values(&pt.target)
            ),
            data,
            Vec::new(),
            Some(("smuggling", false)),
            requests,
            false,
        );
    }
    probe_outcome(
        adapter, "smuggling_probe", pt, "inconclusive-differential",
        "smuggling_probe: differential or incomplete; manual follow-up needed (no coverage marked, no finding asserted)".into(),
        data, Vec::new(), None, requests, false,
    )
}

/// Register Wave E active-validation probes.
pub fn register_active_validation(registry: &mut crate::Registry, settings: &ExternalSettings) {
    registry.register(Box::new(SsrfProbe(Adapter::new("ssrf_probe", settings))));
    registry.register(Box::new(SstiProbe(Adapter::new("ssti_probe", settings))));
    registry.register(Box::new(SqlmapDetect(Adapter::new(
        "sqlmap_detect",
        settings,
    ))));
    registry.register(Box::new(IdorProbe(Adapter::new("idor_probe", settings))));
    registry.register(Box::new(RaceProbe(Adapter::new("race_probe", settings))));
    registry.register(Box::new(CacheProbe(Adapter::new("cache_probe", settings))));
    registry.register(Box::new(SmugglingProbe(Adapter::new(
        "smuggling_probe",
        settings,
    ))));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ApprovalDecision, ApprovalHandler, GateConfig, MemoryAuditSink};
    use crate::scope::NetworkScope;
    use crate::{PolicyGate, Registry};
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    struct ApproveOnce;
    impl ApprovalHandler for ApproveOnce {
        fn request(&mut self, _r: &crate::policy::ApprovalRequest) -> ApprovalDecision {
            ApprovalDecision::Once
        }
    }
    struct Deny;
    impl ApprovalHandler for Deny {
        fn request(&mut self, _r: &crate::policy::ApprovalRequest) -> ApprovalDecision {
            ApprovalDecision::Deny
        }
    }

    fn percent_decode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
            {
                out.push(v);
                i += 3;
            } else if bytes[i] == b'+' {
                out.push(b' ');
                i += 1;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).to_string()
    }

    fn query_value(request: &str, name: &str) -> String {
        let target = request.split_whitespace().nth(1).unwrap_or("");
        let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == name
            {
                return percent_decode(v);
            }
        }
        String::new()
    }

    /// Localhost fixture app: SSRF fetcher, SSTI evaluator, IDOR
    /// object, cache reflector, race endpoint, consistent parser.
    fn fixture_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 8192];
                    let read = stream.read(&mut buf).unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..read]).to_string();
                    let target = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let (status, headers, body) = if target.starts_with("/ssrf") {
                        let url = query_value(&request, "url");
                        if url.starts_with("http://127.0.0.1:") {
                            // Vulnerable fetcher: server-side GET.
                            let rest = url.strip_prefix("http://").unwrap_or("");
                            let (authority, path) = match rest.find('/') {
                                Some(i) => (&rest[..i], &rest[i..]),
                                None => (rest, "/"),
                            };
                            if let Ok(mut cb) = std::net::TcpStream::connect(authority) {
                                let _ = cb.write_all(
                                    format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
                                        .as_bytes(),
                                );
                                let mut sink = [0u8; 1024];
                                let _ = cb.read(&mut sink);
                            }
                            (200, "", "fetched".to_string())
                        } else {
                            (200, "", "baseline page".to_string())
                        }
                    } else if target.starts_with("/ssti") {
                        let q = query_value(&request, "q");
                        if let Some(inner) = q.strip_prefix("{{").and_then(|s| s.strip_suffix("}}"))
                            && let Some((a, b)) = inner.split_once('*')
                            && let (Ok(a), Ok(b)) = (a.parse::<u64>(), b.parse::<u64>())
                        {
                            (200, "", format!("result {}", a * b))
                        } else {
                            (200, "", format!("echo {q}"))
                        }
                    } else if target.starts_with("/idor") {
                        let alice = request.contains("session=alice");
                        let bob = request.contains("session=bob");
                        if alice || (bob && target.starts_with("/idor?id=")) {
                            (
                                200,
                                "",
                                "owner alice private object data for account alice only"
                                    .to_string(),
                            )
                        } else {
                            (403, "", "forbidden".to_string())
                        }
                    } else if target.starts_with("/cache") {
                        let host = request
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("x-forwarded-host:"))
                            .and_then(|l| l.split_once(':'))
                            .map(|(_, v)| v.trim().to_string())
                            .unwrap_or_default();
                        (
                            200,
                            "Cache-Control: public, max-age=60\r\n",
                            format!("page for host {host}"),
                        )
                    } else if target.starts_with("/race") {
                        (200, "", "redeemed success".to_string())
                    } else {
                        (200, "", "consistent response body".to_string())
                    };
                    let response = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                });
            }
        });
        port
    }

    fn scope_for(port: u16) -> NetworkScope {
        NetworkScope::parse(&format!(
            "name=\"lab\"\nallowlist=[\"127.0.0.1:{port}\"]\nexclusions=[]\nrate_limit_per_target_per_minute=6000\n"
        ))
        .unwrap()
    }

    fn gate_with(settings: &ExternalSettings, root: &Path, scope: NetworkScope) -> PolicyGate {
        let registry: Registry = crate::registry::phase5_registry(settings);
        let mut permissions = BTreeMap::new();
        for class in ["network-passive", "network-active", "intrusive"] {
            permissions.insert(class.to_string(), "approval".to_string());
        }
        PolicyGate::new(
            registry,
            GateConfig {
                mode: Mode::Lab,
                autonomy: rustysec_core::Autonomy::Assisted,
                permissions,
                roots: vec![root.to_path_buf()],
                scope: Some(scope),
                require_scope_for_network_active: true,
                default_timeout: Duration::from_secs(120),
                max_timeout: Duration::from_secs(900),
                capture_cap_bytes: 16 * 1024 * 1024,
                rate_limit_per_target_per_minute: 6000,
                rate_limit_global_per_minute: 60000,
                session_id: "sess_test".into(),
                preapproved_classes: vec![RiskClass::Intrusive],
            },
            Box::new(MemoryAuditSink::default()),
            Box::new(MemoryAuditSink::default()),
        )
    }

    #[test]
    fn ssrf_ssti_cache_race_smuggling_fixture_flow() {
        let port = fixture_server();
        let dir = tempfile::tempdir().unwrap();
        let settings = ExternalSettings::default();
        let mut gate = gate_with(&settings, dir.path(), scope_for(port));
        let base = format!("http://127.0.0.1:{port}");

        // Intrusive approve-each: preapproved class never bypasses
        // the prompt; denial blocks with zero execution.
        let out = gate.process(
            "ssti_probe",
            &format!(r#"{{"target":"{base}/ssti?q=test"}}"#),
            &mut Deny,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::ApprovalDenied));

        // SSRF callback received -> unverified finding + coverage.
        let out = gate.process(
            "ssrf_probe",
            &format!(r#"{{"target":"{base}/ssrf?url=test","wait_seconds":3}}"#),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.data["verdict"], "callback-received",
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["findings"][0]["status"], "unverified");
        assert_eq!(out.envelope.data["coverage"]["state"], "finding");
        assert_eq!(out.envelope.data["proof"]["required_for_validated"], true);

        // SSTI evaluated canary.
        let out = gate.process(
            "ssti_probe",
            &format!(r#"{{"target":"{base}/ssti?q=test"}}"#),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.data["verdict"], "evaluated",
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["findings"][0]["vuln_class"], "ssti");

        // Cache canary reflected + cacheable.
        let out = gate.process(
            "cache_probe",
            &format!(r#"{{"target":"{base}/cache"}}"#),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.data["verdict"], "canary-reflected-cacheable",
            "{}",
            out.envelope.summary
        );

        // Race duplicate success on POST burst.
        let out = gate.process(
            "race_probe",
            &format!(
                r#"{{"target":"{base}/race","method":"POST","data":"coupon=TEST","parallel":4,"success_marker":"redeemed"}}"#
            ),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.data["verdict"], "duplicate-success",
            "{}",
            out.envelope.summary
        );

        // Smuggling safe profile consistent -> tested-clean.
        let out = gate.process(
            "smuggling_probe",
            &format!(r#"{{"target":"{base}/page"}}"#),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.data["verdict"], "consistent",
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["coverage"]["state"], "tested-clean");

        // Validation rejects: credential parameter, public OAST
        // callback config, out-of-scope target.
        let out = gate.process(
            "ssti_probe",
            &format!(r#"{{"target":"{base}/ssti?password=test"}}"#),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Validation));
        let out = gate.process(
            "ssrf_probe",
            r#"{"target":"http://127.0.0.1:9/ssrf?url=test"}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Scope));

        let oast_settings = ExternalSettings {
            ssrf_callback_url: Some("https://abc.oast.fun".into()),
            ..Default::default()
        };
        let mut gate = gate_with(&oast_settings, dir.path(), scope_for(port));
        let out = gate.process(
            "ssrf_probe",
            &format!(r#"{{"target":"{base}/ssrf?url=test"}}"#),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Validation));
        assert!(
            out.envelope.summary.contains("public OAST"),
            "{}",
            out.envelope.summary
        );
    }

    #[test]
    fn idor_two_account_fixture_flow() {
        let port = fixture_server();
        let dir = tempfile::tempdir().unwrap();
        let scope = scope_for(port);
        let vault = crate::auth::AuthVault::new(dir.path());
        let now = crate::cache::now_epoch_seconds();
        for (label, cookie) in [("alice", "session=alice"), ("bob", "session=bob")] {
            vault
                .add(
                    label,
                    cookie,
                    &scope.hash,
                    &["127.0.0.1".into()],
                    1,
                    false,
                    now,
                )
                .unwrap();
        }
        let settings = ExternalSettings {
            auth: Some(std::sync::Arc::new(vault.load("alice").unwrap())),
            auth_b: Some(std::sync::Arc::new(vault.load("bob").unwrap())),
            ..Default::default()
        };
        let mut gate = gate_with(&settings, dir.path(), scope);
        let out = gate.process(
            "idor_probe",
            &format!(r#"{{"target":"http://127.0.0.1:{port}/idor?id=1","owner_marker":"alice"}}"#),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.data["verdict"], "idor-suspected",
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["findings"][0]["status"], "unverified");
        // Bodies hashed, never stored; cookie material absent.
        let serialized = out.envelope.data.to_string();
        assert!(!serialized.contains("session=alice"), "{serialized}");
        assert!(serialized.contains("body_sha256"));

        // Missing second profile is a typed validation error.
        let single = ExternalSettings {
            auth: settings.auth.clone(),
            ..Default::default()
        };
        let mut gate = gate_with(&single, dir.path(), scope_for(port));
        let out = gate.process(
            "idor_probe",
            &format!(r#"{{"target":"http://127.0.0.1:{port}/idor?id=1"}}"#),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Validation));
        assert!(
            out.envelope.summary.contains("--auth-b"),
            "{}",
            out.envelope.summary
        );
    }

    #[test]
    fn sqlmap_argv_allowlist_and_parser() {
        let argv = sqlmap_argv("/tmp/req.txt", "id", 1, "/tmp/out");
        for flag in [
            "--level=1",
            "--risk=1",
            "--threads=1",
            "--delay=1",
            "--technique=BE",
            "--batch",
            "--ignore-redirects",
        ] {
            assert!(argv.iter().any(|a| a == flag), "missing {flag}: {argv:?}");
        }
        for banned in SQLMAP_FORBIDDEN_FLAGS {
            assert!(
                !argv
                    .iter()
                    .any(|a| a == banned || a.starts_with(&format!("{banned}="))),
                "banned {banned} in {argv:?}"
            );
        }
        let vulnerable = parse_sqlmap_output(
            "Parameter: id (GET)\n    Type: boolean-based blind\n    Title: AND boolean-based blind - WHERE or HAVING clause\n    Payload: id=1 AND 1=1\n",
        );
        assert_eq!(vulnerable.state, "vulnerable");
        assert_eq!(vulnerable.types, vec!["boolean-based blind"]);
        let clean =
            parse_sqlmap_output("[INFO] all tested parameters do not appear to be injectable");
        assert_eq!(clean.state, "not-injectable");
        assert_eq!(
            parse_sqlmap_output("connection failed").state,
            "inconclusive"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sqlmap_fake_binary_gate_flow() {
        use std::os::unix::fs::PermissionsExt;
        let port = fixture_server();
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("sqlmap");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"1.10.12\"; exit 0; fi\necho \"$@\" >> \"{}/argv.log\"\necho \"Parameter: id (GET)\"\necho \"    Type: error-based\"\necho \"    Title: MySQL >= 5.0 AND error-based\"\necho \"    Payload: id=1 AND extractvalue(1,concat(0x7e,version()))\"\n",
            dir.path().display()
        );
        std::fs::write(&fake, script).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut settings = ExternalSettings::default();
        settings.binary_paths.insert("sqlmap_detect".into(), fake);
        let mut gate = gate_with(&settings, dir.path(), scope_for(port));
        let out = gate.process(
            "sqlmap_detect",
            &format!(r#"{{"target":"http://127.0.0.1:{port}/item?id=1"}}"#),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.data["verdict"], "vulnerable",
            "{}",
            out.envelope.summary
        );
        // Payload line dropped from envelope/evidence.
        assert!(!out.envelope.data.to_string().contains("extractvalue"));
        let argv_log = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        for flag in [
            "--level=1",
            "--risk=1",
            "--threads=1",
            "--technique=BE",
            "-p id",
        ] {
            assert!(argv_log.contains(flag), "missing {flag}: {argv_log}");
        }
        for banned in ["--dump", "--dbs", "--os-shell", "--file-read", "--banner"] {
            assert!(!argv_log.contains(banned), "banned {banned}: {argv_log}");
        }
        let _ = PathBuf::new();
    }
}
