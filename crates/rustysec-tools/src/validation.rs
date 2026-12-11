//! Phase 10 Wave C validation engine (expansion plan §7.2, DX-14):
//! safe deterministic re-probes that can promote a finding from
//! `unverified` to `validated` only with attached probe evidence.
//! Model opinion never promotes; a negative probe never
//! auto-rejects as false-positive (operator notes rule stands).
//!
//! Playbooks are Rust data tables per vulnerability class (DX-15),
//! not authored skills:
//! - reflected XSS: unique non-executing marker, then marker +
//!   special characters; promotion requires raw (unencoded)
//!   reflection of the special-character probe. No script/event
//!   payload is ever sent by the validation engine itself.
//! - SQLi: baseline, single-quote error probe, boolean true/false
//!   pair with benign values only. No extraction, no UNION, no
//!   time-based probes.
//! - SSTI: arithmetic-canary differential per template family
//!   (Wave E); rendered product only, no code-execution payloads.
//! - SSRF: callback to an operator lab listener only (loopback
//!   bind, in-scope callback URL, unique token). No public OAST.
//! - exposed file/config: presence re-check + soft-404 control
//!   request + content signatures (signature names only in
//!   evidence; bodies are hashed, never stored for this class).
//! - header/TLS misconfig: security-header re-check on one GET.
//! - secret validity: never tested, against anyone. Classified
//!   findings are refused before any request.
//!
//! Containment: single target, scope verdict re-checked for every
//! probe URL (and the SSRF callback URL), redirects never
//! followed (Location post-checked and disclosed), rate clamped
//! to the DX-16 ceiling, request volume fixed by the class table
//! and shown before approval, auth material injected from the
//! vault in-process (never argv, never evidence), no cache
//! (active probes), zero LLM calls.
//!
//! Transport is std-only HTTP/1.1 (no new dependency in Phase 10,
//! DX-4): HTTPS targets fail typed before approval in the CLI
//! rather than silently downgrading. DNS is resolved by Rust and
//! the resolved address is recorded in evidence; an exclusion
//! verdict on the resolved IP blocks the probe.

use crate::auth::AuthMaterial;
use crate::scope::NetworkScope;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationClass {
    ReflectedXss,
    Sqli,
    Ssti,
    Ssrf,
    ExposedFile,
    HeaderTls,
    /// Secret findings: validity is never tested (plan §7.2).
    SecretNever,
}

impl ValidationClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            ValidationClass::ReflectedXss => "xss-reflected",
            ValidationClass::Sqli => "sqli",
            ValidationClass::Ssti => "ssti",
            ValidationClass::Ssrf => "ssrf",
            ValidationClass::ExposedFile => "exposed-file",
            ValidationClass::HeaderTls => "header-tls",
            ValidationClass::SecretNever => "secret-never-validate",
        }
    }
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "xss" | "xss-reflected" | "reflected-xss" => Some(Self::ReflectedXss),
            "sqli" | "sql-injection" => Some(Self::Sqli),
            "ssti" | "template-injection" => Some(Self::Ssti),
            "ssrf" => Some(Self::Ssrf),
            "exposed-file" | "exposure" | "exposed" => Some(Self::ExposedFile),
            "header-tls" | "header" | "headers" | "tls" | "misconfig" => Some(Self::HeaderTls),
            _ => None,
        }
    }
    /// Fixed request volume per class table (approval disclosure).
    pub fn request_volume(&self) -> u64 {
        match self {
            ValidationClass::ReflectedXss => 2,
            ValidationClass::Sqli => 4,
            ValidationClass::Ssti => 6,
            ValidationClass::Ssrf => 2,
            ValidationClass::ExposedFile => 2,
            ValidationClass::HeaderTls => 1,
            ValidationClass::SecretNever => 0,
        }
    }
}

/// Deterministic classifier input: one durable finding row.
#[derive(Debug, Clone)]
pub struct FindingRef {
    pub source_class: String,
    pub rule_id: Option<String>,
    pub title: String,
    pub asset: String,
    pub detail: Value,
}

/// Classify a finding into a validation playbook, deterministically
/// from adapter hints (`detail.validation.class`), CWE ids, source
/// class, rule id, and title — in that order. Secret findings win
/// over every other signal so they can never be probed. Returns
/// `None` when no safe playbook applies (operator may pass
/// `--class` explicitly in the CLI).
pub fn classify_finding(finding: &FindingRef) -> Option<ValidationClass> {
    let source = finding.source_class.to_ascii_lowercase();
    let rule = finding
        .rule_id
        .clone()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let title = finding.title.to_ascii_lowercase();
    let haystack = format!("{source} {rule} {title}");
    let cwes: Vec<String> = finding
        .detail
        .get("cwe_ids")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.to_ascii_uppercase())
                .collect()
        })
        .unwrap_or_default();
    let has_cwe = |n: &str| cwes.iter().any(|c| c == n || c.ends_with(&format!("-{n}")));

    // Secrets first: validity never tested against third parties
    // or the target (plan §7.2).
    if source == "gitleaks"
        || haystack.contains("hardcoded secret")
        || haystack.contains("secret pattern")
        || has_cwe("798")
        || has_cwe("259")
        || finding.detail.get("class").and_then(|v| v.as_str()) == Some("secret")
    {
        return Some(ValidationClass::SecretNever);
    }
    if let Some(class) = finding
        .detail
        .get("validation")
        .and_then(|v| v.get("class"))
        .and_then(|v| v.as_str())
    {
        // Stored XSS has no safe reflected re-probe; it needs the
        // dalfox stored profile, not a marker GET.
        if class == "xss-stored" {
            return None;
        }
        if let Some(parsed) = ValidationClass::parse(class) {
            return Some(parsed);
        }
    }
    if source.starts_with("dalfox") || has_cwe("79") || haystack.contains("xss") {
        return Some(ValidationClass::ReflectedXss);
    }
    if has_cwe("89") || haystack.contains("sqli") || haystack.contains("sql injection") {
        return Some(ValidationClass::Sqli);
    }
    if has_cwe("1336") || haystack.contains("ssti") || haystack.contains("template injection") {
        return Some(ValidationClass::Ssti);
    }
    if has_cwe("918") || haystack.contains("ssrf") {
        return Some(ValidationClass::Ssrf);
    }
    // ffuf sensitive-path findings and nuclei exposure templates.
    if (source.starts_with("ffuf") && title.contains("sensitive-looking path"))
        || has_cwe("200")
        || has_cwe("201")
        || has_cwe("359")
        || has_cwe("538")
        || [
            "exposed",
            "exposure",
            ".git",
            ".env",
            "wp-config",
            "phpinfo",
            "backup file",
            "config file",
            "directory listing",
        ]
        .iter()
        .any(|k| haystack.contains(k))
    {
        return Some(ValidationClass::ExposedFile);
    }
    if has_cwe("693")
        || has_cwe("1021")
        || has_cwe("319")
        || [
            "missing header",
            "security header",
            "content-security-policy",
            "csp",
            "hsts",
            "x-frame",
            "x-content-type",
            "tls",
            "ssl",
            "cookie flag",
            "httponly",
        ]
        .iter()
        .any(|k| haystack.contains(k))
    {
        return Some(ValidationClass::HeaderTls);
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct ValidationOptions {
    /// Operator override for the probe URL (must be in scope).
    pub url: Option<String>,
    /// Operator override for the probed parameter name.
    pub param: Option<String>,
    /// GET (default) or POST with `data` form body.
    pub method: Option<String>,
    pub data: Option<String>,
    /// SSRF lab listener bind `host:port` (loopback only).
    pub ssrf_listener: Option<String>,
    /// Header/TLS class: specific header expected to be present.
    pub header: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProbeRequest {
    pub purpose: String,
    pub method: String,
    pub url: String,
    pub body: Option<String>,
}

impl ProbeRequest {
    /// Approval/evidence form: query values stripped.
    pub fn display_url(&self) -> String {
        crate::wave_c::strip_query_values(&self.url)
    }
}

#[derive(Debug, Clone)]
pub struct SsrfPlan {
    pub bind: String,
    pub callback_url: String,
    pub token: String,
}

#[derive(Debug, Clone)]
pub struct ProbePlan {
    pub class: ValidationClass,
    /// Execution target URL (query values kept).
    pub target_url: String,
    pub param: Option<String>,
    pub marker: String,
    pub requests: Vec<ProbeRequest>,
    pub ssrf: Option<SsrfPlan>,
    pub expected_header: Option<String>,
    pub description: String,
}

impl ProbePlan {
    pub fn target_display(&self) -> String {
        crate::wave_c::strip_query_values(&self.target_url)
    }
    /// Approval-prompt disclosure: class, target, fixed volume,
    /// rate ceiling, no cache, zero LLM calls.
    pub fn disclosure(&self, rate_cap: u64) -> Value {
        json!({
            "class": self.class.as_str(),
            "target": self.target_display(),
            "param": self.param,
            "description": self.description,
            "requests": self.requests.iter().map(|r| json!({
                "purpose": r.purpose, "method": r.method, "url": r.display_url(),
            })).collect::<Vec<_>>(),
            "request_volume": self.requests.len(),
            "rate_cap_per_second": rate_cap.clamp(1, 10),
            "cache": "none (active probe)",
            "llm_calls": 0,
            "risk_class": "intrusive (approve each run, never pre-approvable)",
        })
    }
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

/// Set one query parameter, preserving the others verbatim.
fn with_query_param(url: &str, param: &str, value: &str) -> String {
    let (base, query) = match url.split_once('?') {
        Some((base, query)) => (base, query),
        None => (url, ""),
    };
    let mut pairs: Vec<String> = Vec::new();
    let mut replaced = false;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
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
    format!("{base}?{}", pairs.join("&"))
}

fn with_body_param(data: &str, param: &str, value: &str) -> String {
    let mut pairs: Vec<String> = Vec::new();
    let mut replaced = false;
    for pair in data.split('&').filter(|p| !p.is_empty()) {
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

fn query_param_names(url: &str) -> Vec<String> {
    match url.split_once('?') {
        Some((_, query)) => query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| p.split('=').next().unwrap_or("").to_string())
            .filter(|n| !n.is_empty())
            .collect(),
        None => Vec::new(),
    }
}

/// Normalize an asset into an http(s) URL: bare host/host:port
/// gains a scheme (443 → https, else http), matching the katana/
/// whatweb seed convention.
fn asset_url(asset: &str) -> Result<String, String> {
    let asset = asset.trim();
    if asset.starts_with("http://") || asset.starts_with("https://") {
        return crate::external::validate_target(asset).map_err(|e| e.message);
    }
    if asset.contains('/') {
        return Err(format!(
            "finding asset '{asset}' is not a URL; pass --url with the in-scope probe URL"
        ));
    }
    let authority = asset.split('/').next().unwrap_or(asset);
    let port = authority
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u64>().ok());
    // Bare public hostname or :443: https. Loopback/IP:port lab: http.
    let bare_public_host = port.is_none()
        && !asset.contains(':')
        && asset.contains('.')
        && !asset.starts_with("127.")
        && !asset.starts_with("localhost");
    let scheme = if port == Some(443) || bare_public_host {
        "https"
    } else {
        "http"
    };
    crate::external::validate_target(&format!("{scheme}://{asset}")).map_err(|e| e.message)
}

/// Build the deterministic probe plan for one finding. Pure: no
/// network, no filesystem. Scope/auth/approval are enforced by
/// the caller before execution and re-checked at execution.
pub fn build_plan(
    class: ValidationClass,
    finding: &FindingRef,
    options: &ValidationOptions,
    marker_seed: &str,
) -> Result<ProbePlan, String> {
    if class == ValidationClass::SecretNever {
        return Err(
            "secret findings are never validated by probing: validity is not tested against the target or any third party (plan §7.2); rotate the secret and set status manually with notes"
                .into(),
        );
    }
    let target_url = match &options.url {
        Some(url) => crate::external::validate_target(url).map_err(|e| e.message)?,
        None => asset_url(&finding.asset)?,
    };
    if target_url.contains('#') {
        return Err("probe URL must not contain a fragment".into());
    }
    let marker = format!(
        "rustysecmarker{}",
        &crate::sha256_hex(marker_seed.as_bytes())[..12]
    );
    let method = options
        .method
        .clone()
        .unwrap_or_else(|| {
            if options.data.is_some() {
                "POST".into()
            } else {
                "GET".into()
            }
        })
        .to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST") {
        return Err("validation method must be GET|POST".into());
    }
    if method == "GET" && options.data.is_some() {
        return Err("--data requires --method POST".into());
    }
    if let Some(data) = &options.data
        && (data.len() > 4096 || data.chars().any(|c| c.is_control()))
    {
        return Err("validation data must be <= 4096 bytes without control characters".into());
    }
    let hint_param = finding
        .detail
        .get("validation")
        .and_then(|v| v.get("param"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let param = options
        .param
        .clone()
        .or(hint_param)
        .or_else(|| query_param_names(&target_url).into_iter().next())
        .or_else(|| {
            options
                .data
                .as_deref()
                .and_then(|d| d.split('&').next())
                .map(|p| p.split('=').next().unwrap_or("").to_string())
                .filter(|n| !n.is_empty())
        });
    let needs_param = matches!(
        class,
        ValidationClass::ReflectedXss | ValidationClass::Sqli | ValidationClass::Ssrf
    );
    if needs_param {
        match &param {
            None => {
                return Err(format!(
                    "{} validation needs a parameter: the finding asset has no query parameter; pass --param <name> (and --url if needed)",
                    class.as_str()
                ));
            }
            Some(name)
                if name.is_empty()
                    || name.len() > 64
                    || !name.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']')
                    }) =>
            {
                return Err(format!("invalid validation parameter name '{name}'"));
            }
            _ => {}
        }
    }
    let param = if needs_param { param } else { None };
    let make_request = |purpose: &str, value: &str| -> ProbeRequest {
        let name = param.as_deref().unwrap_or("");
        if method == "POST" {
            ProbeRequest {
                purpose: purpose.into(),
                method: method.clone(),
                url: target_url.clone(),
                body: Some(with_body_param(
                    options.data.as_deref().unwrap_or(""),
                    name,
                    value,
                )),
            }
        } else {
            ProbeRequest {
                purpose: purpose.into(),
                method: method.clone(),
                url: with_query_param(&target_url, name, value),
                body: None,
            }
        }
    };
    let (requests, ssrf, description) = match class {
        ValidationClass::ReflectedXss => (
            vec![
                make_request("marker-baseline", &marker),
                // Non-executing special-character probe: no tag,
                // event handler, or script is ever sent.
                make_request("special-char-reflection", &format!("{marker}\"'<>")),
            ],
            None,
            "unique non-executing marker, then marker + special characters; promotion requires raw unencoded reflection".to_string(),
        ),
        ValidationClass::Sqli => (
            vec![
                make_request("baseline", "1"),
                make_request("error-probe", "1'"),
                make_request("boolean-true", "1 AND 1=1"),
                make_request("boolean-false", "1 AND 1=2"),
            ],
            None,
            "benign baseline / single-quote error / boolean true-false differential; no extraction, UNION, or time-based probes".to_string(),
        ),
        ValidationClass::Ssti => {
            let (a, b, _product) = crate::active_validation::ssti_operands(&marker);
            let mut requests = vec![make_request("baseline", &marker)];
            for (family, open, close) in crate::active_validation::SSTI_FAMILIES {
                requests.push(make_request(
                    &format!("canary-{family}"),
                    &format!("{open}{a}*{b}{close}"),
                ));
            }
            (
                requests,
                None,
                "arithmetic-canary differential per template family; promotion requires the rendered product absent from baseline (no code-execution payloads)".to_string(),
            )
        }
        ValidationClass::Ssrf => {
            let bind = options
                .ssrf_listener
                .clone()
                .unwrap_or_else(|| "127.0.0.1:0".to_string());
            let (host, port) = bind
                .rsplit_once(':')
                .ok_or_else(|| "ssrf listener must be host:port (loopback)".to_string())?;
            let ip: std::net::IpAddr = host
                .parse()
                .map_err(|_| "ssrf listener host must be a loopback IP literal".to_string())?;
            if !ip.is_loopback() {
                return Err(
                    "ssrf listener must bind loopback only (operator lab listener; public OAST is denied)"
                        .into(),
                );
            }
            let port: u16 = port
                .parse()
                .map_err(|_| "ssrf listener port is invalid".to_string())?;
            let token = format!("rsx{}", &crate::sha256_hex(marker_seed.as_bytes())[..16]);
            // Port 0 is resolved at bind time in execute_plan; the
            // callback URL is finalized there and scope-checked
            // before the probe is sent.
            let callback_url = format!("http://{host}:{port}/{token}");
            (
                vec![
                    make_request("baseline", &marker),
                    make_request("callback-probe", &callback_url),
                ],
                Some(SsrfPlan {
                    bind,
                    callback_url,
                    token,
                }),
                "baseline plus one callback probe to the operator lab listener (loopback, in-scope, unique token); no public OAST".to_string(),
            )
        }
        ValidationClass::ExposedFile => {
            let (base, _) = target_url
                .split_once('?')
                .unwrap_or((target_url.as_str(), ""));
            let control = format!(
                "{}/{}-nonexistent",
                base.trim_end_matches('/'),
                marker
            );
            (
                vec![
                    ProbeRequest {
                        purpose: "presence-recheck".into(),
                        method: "GET".into(),
                        url: target_url.clone(),
                        body: None,
                    },
                    ProbeRequest {
                        purpose: "soft404-control".into(),
                        method: "GET".into(),
                        url: control,
                        body: None,
                    },
                ],
                None,
                "presence re-check plus nonexistent-path soft-404 control; content signatures only, body hashed not stored".to_string(),
            )
        }
        ValidationClass::HeaderTls => (
            vec![ProbeRequest {
                purpose: "header-recheck".into(),
                method: "GET".into(),
                url: target_url.clone(),
                body: None,
            }],
            None,
            "single GET; security-header presence re-check (redirects not followed)".to_string(),
        ),
        ValidationClass::SecretNever => unreachable!("refused above"),
    };
    Ok(ProbePlan {
        class,
        target_url,
        param,
        marker,
        requests,
        ssrf,
        expected_header: options.header.clone(),
        description,
    })
}

// ------------------------------------------------------------- transport

#[derive(Debug, Clone)]
pub struct ProbeResponse {
    pub status: u64,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
    pub resolved_ip: Option<String>,
}

impl ProbeResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

pub trait ProbeTransport {
    fn send(
        &mut self,
        request: &ProbeRequest,
        auth: Option<&AuthMaterial>,
    ) -> Result<ProbeResponse, String>;
}

/// Std-only HTTP/1.1 transport: no redirects, capped headers/body,
/// connect/read/write timeouts, rate delay between requests,
/// auth headers injected in-process from the vault.
pub struct HttpTransport {
    pub timeout: Duration,
    pub rate_per_second: u64,
    last_send: Option<Instant>,
}

impl HttpTransport {
    pub fn new(rate_per_second: u64) -> Self {
        Self {
            timeout: Duration::from_secs(10),
            rate_per_second: rate_per_second.clamp(1, 10),
            last_send: None,
        }
    }
    fn pace(&mut self) {
        if let Some(last) = self.last_send {
            let interval = Duration::from_millis(1000 / self.rate_per_second.max(1));
            let elapsed = last.elapsed();
            if elapsed < interval {
                std::thread::sleep(interval - elapsed);
            }
        }
        self.last_send = Some(Instant::now());
    }
}

fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| {
            "validation transport is HTTP-only in v1 (std-only, no new dependency): HTTPS targets fail typed rather than downgrading; re-check with dalfox/nuclei/httpx or validate the HTTP lab endpoint"
                .to_string()
        })?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') {
        return Err("probe URL must not contain userinfo".into());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| "invalid IPv6 authority".to_string())?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| "invalid port".to_string())?,
            None => 80,
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, p)) if !host.contains(':') => (
                host.to_string(),
                p.parse().map_err(|_| "invalid port".to_string())?,
            ),
            _ => (authority.to_string(), 80),
        }
    };
    Ok((host, port, path))
}

impl ProbeTransport for HttpTransport {
    fn send(
        &mut self,
        request: &ProbeRequest,
        auth: Option<&AuthMaterial>,
    ) -> Result<ProbeResponse, String> {
        self.pace();
        let (host, port, path) = parse_http_url(&request.url)?;
        let mut addrs = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {host}: {e}"))?;
        let addr = addrs
            .next()
            .ok_or_else(|| format!("cannot resolve {host}: no addresses"))?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout)
            .map_err(|e| format!("cannot connect to {host}:{port}: {e}"))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        let host_header = if host.contains(':') {
            format!("[{host}]:{port}")
        } else if port == 80 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rustysec-validation/1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
            request.method, path, host_header
        );
        if let Some(material) = auth {
            for (name, value) in material.header_pairs() {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        let body = request.body.clone().unwrap_or_default();
        if request.method == "POST" {
            head.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .and_then(|_| stream.write_all(body.as_bytes()))
            .map_err(|e| format!("cannot send probe request: {e}"))?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        let cap = 512 * 1024;
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len() < cap {
                        let take = (cap - raw.len()).min(n);
                        raw.extend_from_slice(&chunk[..take]);
                    }
                    if raw.len() >= cap {
                        break;
                    }
                }
                Err(e) => return Err(format!("cannot read probe response: {e}")),
            }
        }
        parse_http_response(&raw, Some(addr.ip().to_string()))
    }
}

fn parse_http_response(raw: &[u8], resolved_ip: Option<String>) -> Result<ProbeResponse, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response (no header terminator)".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u64 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {status_line}"))?;
    let mut headers = Vec::new();
    for line in lines.take(100) {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((
                name.trim().to_ascii_lowercase(),
                value.trim().chars().take(500).collect::<String>(),
            ));
        }
    }
    let mut body = raw[split + 4..].to_vec();
    let chunked = headers
        .iter()
        .any(|(n, v)| n == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        body = decode_chunked(&body);
    }
    let truncated = body.len() > 256 * 1024;
    body.truncate(256 * 1024);
    Ok(ProbeResponse {
        status,
        headers,
        body,
        truncated,
        resolved_ip,
    })
}

fn decode_chunked(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(eol) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_text = String::from_utf8_lossy(&raw[pos..pos + eol]).to_string();
        let Ok(size) = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or(""), 16)
        else {
            break;
        };
        pos += eol + 2;
        if size == 0 {
            break;
        }
        let take = size.min(raw.len().saturating_sub(pos));
        out.extend_from_slice(&raw[pos..pos + take]);
        pos += take + 2;
        if out.len() > 256 * 1024 {
            break;
        }
    }
    out
}

// -------------------------------------------------------------- evaluate

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Positive,
    Negative,
    Inconclusive,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Positive => "positive",
            Verdict::Negative => "negative",
            Verdict::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ValidationOutcome {
    pub verdict: Verdict,
    pub summary: String,
    pub evidence: Value,
    pub requests_sent: u64,
    pub session_lost: bool,
}

fn header_subset(response: &ProbeResponse) -> Value {
    let mut out = serde_json::Map::new();
    for name in [
        "content-type",
        "server",
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
    ] {
        if let Some(value) = response.header(name) {
            out.insert(
                name.into(),
                Value::String(rustysec_core::redact::truncate(
                    &rustysec_core::redact::redact(value),
                    200,
                )),
            );
        }
    }
    if let Some(location) = response.header("location") {
        out.insert(
            "location".into(),
            Value::String(crate::wave_c::strip_query_values(
                &rustysec_core::redact::redact(location),
            )),
        );
    }
    // Set-Cookie: names + flags only, values never in evidence.
    let cookies: Vec<Value> = response
        .headers
        .iter()
        .filter(|(n, _)| n == "set-cookie")
        .map(|(_, value)| {
            let name = value.split('=').next().unwrap_or("").trim().to_string();
            let lower = value.to_ascii_lowercase();
            json!({
                "name": name,
                "secure": lower.contains("; secure"),
                "httponly": lower.contains("; httponly"),
                "samesite": lower.contains("samesite"),
            })
        })
        .collect();
    if !cookies.is_empty() {
        out.insert("set_cookie".into(), Value::Array(cookies));
    }
    Value::Object(out)
}

fn response_evidence(request: &ProbeRequest, response: &ProbeResponse) -> Value {
    json!({
        "purpose": request.purpose,
        "method": request.method,
        "url": request.display_url(),
        "status": response.status,
        "resolved_ip": response.resolved_ip,
        "headers": header_subset(response),
        "body_length": response.body.len(),
        "body_sha256": crate::sha256_hex(&response.body),
        "body_truncated": response.truncated,
    })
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
    let intersection = ta.intersection(&tb).count() as f64;
    let union = ta.union(&tb).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        intersection / union
    }
}

const SQL_ERROR_SIGNATURES: &[&str] = &[
    "sql syntax",
    "mysql_fetch",
    "mysqli",
    "postgresql",
    "pg_query",
    "sqlite3",
    "ora-0",
    "sqlserver",
    "odbc",
    "unclosed quotation",
    "syntax error near",
    "you have an error in your sql",
];

fn exposed_signatures(url: &str, body: &str) -> Vec<&'static str> {
    let lower_url = url.to_ascii_lowercase();
    let lower = body.to_ascii_lowercase();
    let mut hits = Vec::new();
    if lower_url.contains(".git")
        && (lower.contains("[core]") || lower.contains("repositoryformatversion"))
    {
        hits.push("git-config");
    }
    if lower_url.contains(".env")
        && body.lines().any(|line| {
            let line = line.trim();
            line.split_once('=').is_some_and(|(k, _)| {
                !k.is_empty()
                    && k.chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            })
        })
    {
        hits.push("env-assignments");
    }
    if lower_url.contains("wp-config")
        && (lower.contains("db_name") || lower.contains("db_password"))
    {
        hits.push("wp-config-constants");
    }
    if lower.contains("phpinfo()") || lower.contains("php version") {
        hits.push("phpinfo");
    }
    if lower_url.contains("credentials") && lower.contains("[default]") {
        hits.push("aws-credentials-profile");
    }
    if (lower_url.contains("admin") || lower_url.contains("login"))
        && lower.contains("type=\"password\"")
    {
        hits.push("login-form");
    }
    if lower.contains("index of /") && lower.contains("parent directory") {
        hits.push("directory-listing");
    }
    hits
}

const SECURITY_HEADERS: &[&str] = &[
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
];

/// Pure evaluation over collected responses (benchmark + tests).
/// `callback_received` is the SSRF listener result.
pub fn evaluate(
    plan: &ProbePlan,
    responses: &[ProbeResponse],
    callback_received: bool,
) -> (Verdict, String, Value) {
    let mut signals = json!({});
    let verdict_summary = match plan.class {
        ValidationClass::ReflectedXss => {
            let baseline = responses.first();
            let special = responses.get(1);
            let marker_reflected = baseline.is_some_and(|r| r.body_text().contains(&plan.marker));
            let raw_special = special.is_some_and(|r| {
                let body = r.body_text();
                body.contains(&format!("{}\"'<>", plan.marker))
                    || body.contains(&format!("{}<>", plan.marker))
            });
            let encoded_special = special.is_some_and(|r| {
                let body = r.body_text();
                body.contains(&plan.marker)
                    && (body.contains("&lt;") || body.contains("&#"))
                    && !raw_special
            });
            signals = json!({
                "marker_reflected": marker_reflected,
                "special_chars_raw": raw_special,
                "special_chars_encoded": encoded_special,
            });
            if raw_special {
                (
                    Verdict::Positive,
                    "marker reflected with raw special characters (unencoded reflection confirmed; no executing payload sent)".into(),
                )
            } else if marker_reflected || encoded_special {
                (
                    Verdict::Negative,
                    "marker reflected but special characters encoded/absent; reflected XSS not confirmed".into(),
                )
            } else {
                (
                    Verdict::Negative,
                    "marker not reflected; reflected XSS not confirmed".into(),
                )
            }
        }
        ValidationClass::Sqli => {
            let body = |i: usize| {
                responses
                    .get(i)
                    .map(|r| r.body_text().to_ascii_lowercase())
                    .unwrap_or_default()
            };
            let (baseline, error, true_body, false_body) = (body(0), body(1), body(2), body(3));
            let error_hits: Vec<&str> = SQL_ERROR_SIGNATURES
                .iter()
                .filter(|sig| error.contains(**sig) && !baseline.contains(**sig))
                .copied()
                .collect();
            let true_sim = similarity(&baseline, &true_body);
            let false_sim = similarity(&baseline, &false_body);
            let boolean_differential =
                responses.len() >= 4 && true_sim > 0.85 && false_sim < true_sim - 0.25;
            signals = json!({
                "error_signatures": error_hits,
                "boolean_true_similarity": (true_sim * 1000.0).round() / 1000.0,
                "boolean_false_similarity": (false_sim * 1000.0).round() / 1000.0,
                "boolean_differential": boolean_differential,
            });
            if !error_hits.is_empty() {
                (
                    Verdict::Positive,
                    format!(
                        "SQL error signature(s) on quote probe absent from baseline: {}",
                        error_hits.join(", ")
                    ),
                )
            } else if boolean_differential {
                (
                    Verdict::Positive,
                    "boolean true/false differential against baseline (benign probes only)".into(),
                )
            } else {
                (
                    Verdict::Negative,
                    "no SQL error signature and no boolean differential; SQLi not confirmed".into(),
                )
            }
        }
        ValidationClass::Ssti => {
            let (a, b, product) = crate::active_validation::ssti_operands(&plan.marker);
            let product_s = product.to_string();
            let baseline_text = responses.first().map(|r| r.body_text()).unwrap_or_default();
            let product_in_baseline = baseline_text.contains(&product_s);
            let mut evaluated_family: Option<String> = None;
            for (idx, (family, open, close)) in
                crate::active_validation::SSTI_FAMILIES.iter().enumerate()
            {
                let expr = format!("{open}{a}*{b}{close}");
                if let Some(resp) = responses.get(idx + 1) {
                    let text = resp.body_text();
                    if !product_in_baseline && text.contains(&product_s) && !text.contains(&expr) {
                        evaluated_family = Some(family.to_string());
                        break;
                    }
                }
            }
            signals = json!({
                "operands": [a, b],
                "expected_product": product,
                "product_in_baseline": product_in_baseline,
                "evaluated_family": evaluated_family,
            });
            match evaluated_family {
                Some(family) => (
                    Verdict::Positive,
                    format!(
                        "SSTI arithmetic canary evaluated ({family}); rendered product confirmed, no code-execution payload sent"
                    ),
                ),
                None => (
                    Verdict::Negative,
                    "no template family evaluated the arithmetic canary; SSTI not confirmed".into(),
                ),
            }
        }
        ValidationClass::Ssrf => {
            signals = json!({"callback_received": callback_received});
            if callback_received {
                (
                    Verdict::Positive,
                    "lab listener received the unique-token callback from the target".into(),
                )
            } else {
                (
                    Verdict::Negative,
                    "no callback received at the lab listener within the wait window; SSRF not confirmed".into(),
                )
            }
        }
        ValidationClass::ExposedFile => {
            let presence = responses.first();
            let control = responses.get(1);
            let status = presence.map(|r| r.status).unwrap_or(0);
            let signatures = presence
                .map(|r| exposed_signatures(&plan.target_url, &r.body_text()))
                .unwrap_or_default();
            let control_status = control.map(|r| r.status).unwrap_or(0);
            let soft404 = control_status == 200
                && presence.is_some_and(|p| {
                    control.is_some_and(|c| similarity(&p.body_text(), &c.body_text()) > 0.9)
                });
            signals = json!({
                "status": status,
                "signatures": signatures,
                "control_status": control_status,
                "soft404_suspect": soft404,
            });
            if status == 200 && !signatures.is_empty() && !soft404 {
                (
                    Verdict::Positive,
                    format!(
                        "exposed content confirmed (signature(s): {}; soft-404 control differed)",
                        signatures.join(", ")
                    ),
                )
            } else if status == 200 && !soft404 && control_status != 200 {
                (
                    Verdict::Positive,
                    "path returns 200 while nonexistent-path control does not; presence confirmed (no content signature matched)".into(),
                )
            } else if status == 200 && soft404 {
                (
                    Verdict::Negative,
                    "control path returns near-identical 200 (soft-404); exposure not confirmed"
                        .into(),
                )
            } else {
                (
                    Verdict::Negative,
                    format!("path returned {status}; exposure not confirmed"),
                )
            }
        }
        ValidationClass::HeaderTls => {
            let response = responses.first();
            let missing: Vec<&str> = match &plan.expected_header {
                Some(header) => {
                    let header = header.to_ascii_lowercase();
                    if response.is_some_and(|r| r.header(&header).is_some()) {
                        Vec::new()
                    } else {
                        // Leak-free: report the operator-supplied name.
                        signals = json!({"expected_header": header, "present": false});
                        return (
                            Verdict::Positive,
                            format!("expected security header '{header}' is absent"),
                            signals,
                        );
                    }
                }
                None => SECURITY_HEADERS
                    .iter()
                    .filter(|h| response.is_none_or(|r| r.header(h).is_none()))
                    .copied()
                    .collect(),
            };
            signals = json!({"missing_headers": missing});
            if missing.is_empty() {
                (
                    Verdict::Negative,
                    "core security headers present; misconfig not confirmed".into(),
                )
            } else {
                (
                    Verdict::Positive,
                    format!("missing security header(s): {}", missing.join(", ")),
                )
            }
        }
        ValidationClass::SecretNever => (
            Verdict::Inconclusive,
            "secret validity is never probed".into(),
        ),
    };
    (verdict_summary.0, verdict_summary.1, signals)
}

/// Execute a plan through a transport with scope re-checks.
/// Approval must already have been granted by the caller; this
/// function still refuses out-of-scope probe/callback URLs and
/// never follows redirects.
pub fn execute_plan(
    plan: &ProbePlan,
    scope: &NetworkScope,
    transport: &mut dyn ProbeTransport,
    auth: Option<&AuthMaterial>,
    rate_cap: u64,
) -> ValidationOutcome {
    let mut evidence_requests: Vec<Value> = Vec::new();
    let mut responses: Vec<ProbeResponse> = Vec::new();
    let mut requests_sent = 0u64;
    let mut session_lost = false;
    let mut transport_error: Option<String> = None;

    // SSRF: bind the lab listener first, finalize the callback
    // URL with the real port, scope-check it, then probe.
    let mut plan = plan.clone();
    let mut listener: Option<TcpListener> = None;
    if let Some(ssrf) = &plan.ssrf {
        match TcpListener::bind(&ssrf.bind) {
            Ok(bound) => {
                let local = bound.local_addr().ok();
                if let Some(local) = local {
                    let callback = format!("http://{}/{}", local, ssrf.token);
                    if !scope.verdict(&callback).allowed() {
                        return ValidationOutcome {
                            verdict: Verdict::Inconclusive,
                            summary: format!(
                                "SSRF callback URL {callback} is not in scope; add the lab listener (host:port) to the scope allowlist — probe not sent"
                            ),
                            evidence: json!({
                                "schema_version": "validation-evidence/v1",
                                "class": plan.class.as_str(),
                                "verdict": "inconclusive",
                                "requests_sent": 0,
                            }),
                            requests_sent: 0,
                            session_lost: false,
                        };
                    }
                    if let Some(request) = plan
                        .requests
                        .iter_mut()
                        .find(|r| r.purpose == "callback-probe")
                    {
                        let param = plan.param.clone().unwrap_or_default();
                        if request.method == "POST" {
                            request.body = Some(with_body_param(
                                request.body.as_deref().unwrap_or(""),
                                &param,
                                &callback,
                            ));
                        } else {
                            request.url = with_query_param(&request.url, &param, &callback);
                        }
                    }
                    if let Some(ssrf) = &mut plan.ssrf {
                        ssrf.callback_url = callback;
                    }
                }
                let _ = bound.set_nonblocking(true);
                listener = Some(bound);
            }
            Err(e) => {
                return ValidationOutcome {
                    verdict: Verdict::Inconclusive,
                    summary: format!("cannot bind SSRF lab listener {}: {e}", ssrf.bind),
                    evidence: json!({
                        "schema_version": "validation-evidence/v1",
                        "class": plan.class.as_str(),
                        "verdict": "inconclusive",
                        "requests_sent": 0,
                    }),
                    requests_sent: 0,
                    session_lost: false,
                };
            }
        }
    }

    for request in &plan.requests {
        if !scope.verdict(&request.url).allowed() {
            transport_error = Some(format!(
                "probe URL {} is out of scope or excluded; refusing",
                request.display_url()
            ));
            break;
        }
        match transport.send(request, auth) {
            Ok(response) => {
                requests_sent += 1;
                if auth.is_some()
                    && crate::auth::session_lost_heuristic(
                        response.status,
                        response.header("location").unwrap_or(""),
                        "",
                        &request.url,
                    )
                {
                    session_lost = true;
                }
                let mut entry = response_evidence(request, &response);
                if let Some(location) = response.header("location") {
                    let in_scope = scope.verdict(location).allowed();
                    if let Some(obj) = entry.as_object_mut() {
                        obj.insert("redirect_location_in_scope".into(), Value::Bool(in_scope));
                        obj.insert("redirect_followed".into(), Value::Bool(false));
                    }
                }
                evidence_requests.push(entry);
                responses.push(response);
            }
            Err(e) => {
                transport_error = Some(e);
                break;
            }
        }
    }

    let mut callback_received = false;
    if let (Some(listener), Some(ssrf)) = (&listener, &plan.ssrf)
        && transport_error.is_none()
    {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _peer)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let read = stream.read(&mut buf).unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..read]).to_string();
                    if text.contains(&ssrf.token) {
                        callback_received = true;
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                        break;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    }

    let (mut verdict, mut summary, signals) = evaluate(&plan, &responses, callback_received);
    if let Some(error) = &transport_error {
        verdict = Verdict::Inconclusive;
        summary = format!("validation probe inconclusive: {error}");
    } else if session_lost {
        verdict = Verdict::Inconclusive;
        summary =
            "validation probe inconclusive: auth session-lost heuristic fired (login redirect/401); re-add the profile and re-validate"
                .into();
    } else if responses.len() < plan.requests.len() {
        verdict = Verdict::Inconclusive;
        summary = "validation probe inconclusive: incomplete response set".into();
    }
    let evidence = json!({
        "schema_version": "validation-evidence/v1",
        "class": plan.class.as_str(),
        "target": plan.target_display(),
        "param": plan.param,
        "marker": plan.marker,
        "verdict": verdict.as_str(),
        "summary": summary,
        "signals": signals,
        "requests": evidence_requests,
        "requests_sent": requests_sent,
        "rate_cap_per_second": rate_cap.clamp(1, 10),
        "cache": "none (active probe)",
        "llm_calls": 0,
        "session_lost": session_lost,
        "auth_profile": auth.map(|m| m.label().to_string()),
        "scope_hash_prefix": &scope.hash[..12.min(scope.hash.len())],
        "promotion_rule": "positive deterministic probe evidence only; model opinion never promotes; negative never auto-false-positive",
    });
    ValidationOutcome {
        verdict,
        summary,
        evidence,
        requests_sent,
        session_lost,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> NetworkScope {
        NetworkScope::parse(
            "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\",\"127.0.0.1:8080\",\"127.0.0.1\"]\nexclusions=[\"admin.example.com\"]\n",
        )
        .unwrap()
    }

    fn finding(source: &str, title: &str, asset: &str, detail: Value) -> FindingRef {
        FindingRef {
            source_class: source.into(),
            rule_id: None,
            title: title.into(),
            asset: asset.into(),
            detail,
        }
    }

    struct FakeTransport {
        responses: Vec<ProbeResponse>,
        sent: Vec<String>,
    }
    impl ProbeTransport for FakeTransport {
        fn send(
            &mut self,
            request: &ProbeRequest,
            _auth: Option<&AuthMaterial>,
        ) -> Result<ProbeResponse, String> {
            self.sent.push(request.url.clone());
            if self.responses.is_empty() {
                return Err("no fake response".into());
            }
            Ok(self.responses.remove(0))
        }
    }

    fn response(status: u64, body: &str) -> ProbeResponse {
        ProbeResponse {
            status,
            headers: vec![("content-type".into(), "text/html".into())],
            body: body.as_bytes().to_vec(),
            truncated: false,
            resolved_ip: Some("127.0.0.1".into()),
        }
    }

    #[test]
    fn classifier_matrix() {
        // Dalfox / ffuf / nuclei / gitleaks integration points.
        assert_eq!(
            classify_finding(&finding(
                "dalfox_xss",
                "Reflected XSS (dalfox V): param q",
                "http://127.0.0.1:8080/x?q",
                json!({"validation": {"class": "xss-reflected", "param": "q"}})
            )),
            Some(ValidationClass::ReflectedXss)
        );
        assert_eq!(
            classify_finding(&finding(
                "ffuf_discover",
                "Discovered sensitive-looking path (.git): http://127.0.0.1:8080/.git/config",
                "http://127.0.0.1:8080/.git/config",
                json!({})
            )),
            Some(ValidationClass::ExposedFile)
        );
        let mut nuclei = finding(
            "nuclei",
            "sqli-error-based: SQL Injection",
            "http://127.0.0.1:8080/item?id=1",
            json!({"cwe_ids": ["CWE-89"]}),
        );
        nuclei.rule_id = Some("sqli-error-based".into());
        assert_eq!(classify_finding(&nuclei), Some(ValidationClass::Sqli));
        assert_eq!(
            classify_finding(&finding(
                "gitleaks",
                "Hardcoded secret pattern: generic-api-key",
                "src/config.rs:3",
                json!({})
            )),
            Some(ValidationClass::SecretNever)
        );
        assert_eq!(
            classify_finding(&finding(
                "nuclei",
                "missing-csp: Missing Content-Security-Policy",
                "https://www.example.com",
                json!({})
            )),
            Some(ValidationClass::HeaderTls)
        );
        assert_eq!(
            classify_finding(&finding(
                "manual",
                "something odd",
                "https://www.example.com",
                json!({})
            )),
            None
        );
        // Stored XSS has no safe reflected playbook.
        assert_eq!(
            classify_finding(&finding(
                "dalfox_xss",
                "Stored XSS (dalfox V): param comment",
                "http://127.0.0.1:8080/guestbook?comment",
                json!({"validation": {"class": "xss-stored", "param": "comment"}})
            )),
            None
        );
    }

    #[test]
    fn xss_marker_probe_positive_negative_encoded() {
        let f = finding(
            "dalfox_xss",
            "Reflected XSS (dalfox V): param q",
            "http://127.0.0.1:8080/x?q",
            json!({"validation": {"class": "xss-reflected", "param": "q"}}),
        );
        let plan = build_plan(
            ValidationClass::ReflectedXss,
            &f,
            &ValidationOptions::default(),
            "seed-1",
        )
        .unwrap();
        assert_eq!(plan.requests.len(), 2);
        // No executing payload in any probe URL.
        for request in &plan.requests {
            assert!(!request.url.contains("alert"), "{}", request.url);
            assert!(!request.url.contains("script"), "{}", request.url);
        }
        let marker = plan.marker.clone();
        let mut transport = FakeTransport {
            responses: vec![
                response(200, &format!("hello {marker}")),
                response(200, &format!("hello {marker}\"'<>")),
            ],
            sent: Vec::new(),
        };
        let outcome = execute_plan(&plan, &scope(), &mut transport, None, 10);
        assert_eq!(outcome.verdict, Verdict::Positive, "{}", outcome.summary);
        assert_eq!(outcome.requests_sent, 2);
        // Encoded reflection is negative, never false-positive.
        let mut transport = FakeTransport {
            responses: vec![
                response(200, &format!("hello {marker}")),
                response(200, &format!("hello {marker}&quot;&#39;&lt;&gt;")),
            ],
            sent: Vec::new(),
        };
        let outcome = execute_plan(&plan, &scope(), &mut transport, None, 10);
        assert_eq!(outcome.verdict, Verdict::Negative);
        // Out-of-scope target refused before any request.
        let evil = finding(
            "dalfox_xss",
            "Reflected XSS (dalfox V): param q",
            "http://evil.other.com/x?q",
            json!({"validation": {"class": "xss-reflected", "param": "q"}}),
        );
        let plan = build_plan(
            ValidationClass::ReflectedXss,
            &evil,
            &ValidationOptions::default(),
            "seed-1",
        )
        .unwrap();
        let mut transport = FakeTransport {
            responses: vec![response(200, "x")],
            sent: Vec::new(),
        };
        let outcome = execute_plan(&plan, &scope(), &mut transport, None, 10);
        assert_eq!(outcome.verdict, Verdict::Inconclusive);
        assert_eq!(outcome.requests_sent, 0);
        assert!(transport.sent.is_empty());
    }

    #[test]
    fn sqli_error_and_boolean_differential() {
        let f = finding(
            "nuclei",
            "sqli: SQL Injection",
            "http://127.0.0.1:8080/item?id=1",
            json!({}),
        );
        let plan = build_plan(
            ValidationClass::Sqli,
            &f,
            &ValidationOptions::default(),
            "seed-2",
        )
        .unwrap();
        assert_eq!(plan.requests.len(), 4);
        let page = "product widget price ten dollars in stock now";
        let mut transport = FakeTransport {
            responses: vec![
                response(200, page),
                response(500, "You have an error in your SQL syntax near ''"),
                response(200, page),
                response(200, page),
            ],
            sent: Vec::new(),
        };
        let outcome = execute_plan(&plan, &scope(), &mut transport, None, 10);
        assert_eq!(outcome.verdict, Verdict::Positive, "{}", outcome.summary);
        // Boolean differential without error signature.
        let mut transport = FakeTransport {
            responses: vec![
                response(200, page),
                response(200, page),
                response(200, page),
                response(200, "no results found for this query at all"),
            ],
            sent: Vec::new(),
        };
        let outcome = execute_plan(&plan, &scope(), &mut transport, None, 10);
        assert_eq!(outcome.verdict, Verdict::Positive, "{}", outcome.summary);
        // Uniform responses: negative.
        let mut transport = FakeTransport {
            responses: vec![
                response(200, page),
                response(200, page),
                response(200, page),
                response(200, page),
            ],
            sent: Vec::new(),
        };
        let outcome = execute_plan(&plan, &scope(), &mut transport, None, 10);
        assert_eq!(outcome.verdict, Verdict::Negative);
    }

    #[test]
    fn exposed_file_signature_and_soft404() {
        let f = finding(
            "ffuf_discover",
            "Discovered sensitive-looking path (.git): http://127.0.0.1:8080/.git/config",
            "http://127.0.0.1:8080/.git/config",
            json!({}),
        );
        let plan = build_plan(
            ValidationClass::ExposedFile,
            &f,
            &ValidationOptions::default(),
            "seed-3",
        )
        .unwrap();
        let mut transport = FakeTransport {
            responses: vec![
                response(200, "[core]\nrepositoryformatversion = 0\n"),
                response(404, "not found"),
            ],
            sent: Vec::new(),
        };
        let outcome = execute_plan(&plan, &scope(), &mut transport, None, 10);
        assert_eq!(outcome.verdict, Verdict::Positive, "{}", outcome.summary);
        // Body never in evidence (hash only).
        assert!(
            !outcome
                .evidence
                .to_string()
                .contains("repositoryformatversion")
        );
        // Soft-404: control identical.
        let mut transport = FakeTransport {
            responses: vec![
                response(200, "welcome to the site home page"),
                response(200, "welcome to the site home page"),
            ],
            sent: Vec::new(),
        };
        let outcome = execute_plan(&plan, &scope(), &mut transport, None, 10);
        assert_eq!(outcome.verdict, Verdict::Negative);
    }

    #[test]
    fn header_tls_missing_and_present() {
        let f = finding(
            "nuclei",
            "missing headers",
            "http://127.0.0.1:8080/",
            json!({}),
        );
        let plan = build_plan(
            ValidationClass::HeaderTls,
            &f,
            &ValidationOptions::default(),
            "seed-4",
        )
        .unwrap();
        let mut transport = FakeTransport {
            responses: vec![response(200, "ok")],
            sent: Vec::new(),
        };
        let outcome = execute_plan(&plan, &scope(), &mut transport, None, 10);
        assert_eq!(outcome.verdict, Verdict::Positive);
        let mut full = response(200, "ok");
        for header in SECURITY_HEADERS {
            full.headers.push((header.to_string(), "value".into()));
        }
        let mut transport = FakeTransport {
            responses: vec![full],
            sent: Vec::new(),
        };
        let outcome = execute_plan(&plan, &scope(), &mut transport, None, 10);
        assert_eq!(outcome.verdict, Verdict::Negative);
    }

    #[test]
    fn ssrf_loopback_callback_and_denials() {
        // Non-loopback listener refused at plan time.
        let f = finding(
            "nuclei",
            "ssrf: SSRF",
            "http://127.0.0.1:8080/fetch?url=x",
            json!({}),
        );
        let options = ValidationOptions {
            ssrf_listener: Some("192.0.2.10:8899".into()),
            ..Default::default()
        };
        assert!(build_plan(ValidationClass::Ssrf, &f, &options, "seed-5").is_err());
        // Live loopback callback through the real HTTP transport:
        // fake target server that fetches the callback URL.
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = target_listener.accept().unwrap();
                let mut buf = [0u8; 8192];
                let read = stream.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..read]).to_string();
                if let Some(pos) = text.find("url=http") {
                    let encoded = text[pos + 4..]
                        .split(|c: char| c.is_whitespace() || c == '&')
                        .next()
                        .unwrap_or("")
                        .replace("%3A", ":")
                        .replace("%2F", "/");
                    if let Ok((host, port, path)) = parse_http_url(&encoded)
                        && let Ok(mut callback) = TcpStream::connect((host.as_str(), port))
                    {
                        let _ = callback.write_all(
                            format!(
                                "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                            )
                            .as_bytes(),
                        );
                    }
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let asset = format!("http://{target_addr}/fetch?url=x");
        let f = finding("nuclei", "ssrf: SSRF", &asset, json!({}));
        let plan = build_plan(
            ValidationClass::Ssrf,
            &f,
            &ValidationOptions::default(),
            "seed-5",
        )
        .unwrap();
        let mut transport = HttpTransport::new(10);
        let outcome = execute_plan(&plan, &scope(), &mut transport, None, 10);
        server.join().unwrap();
        assert_eq!(outcome.verdict, Verdict::Positive, "{}", outcome.summary);
        assert_eq!(outcome.requests_sent, 2);
    }

    #[test]
    fn secret_never_and_plan_refusals() {
        let f = finding(
            "gitleaks",
            "Hardcoded secret pattern: generic-api-key",
            "src/config.rs:3",
            json!({}),
        );
        assert!(
            build_plan(
                ValidationClass::SecretNever,
                &f,
                &ValidationOptions::default(),
                "seed-6"
            )
            .is_err()
        );
        // Missing param for XSS.
        let f = finding("manual", "xss?", "http://127.0.0.1:8080/page", json!({}));
        assert!(
            build_plan(
                ValidationClass::ReflectedXss,
                &f,
                &ValidationOptions::default(),
                "seed-6"
            )
            .is_err()
        );
    }

    #[test]
    fn http_transport_against_fake_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let read = stream.read(&mut buf).unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..read]).to_string();
            assert!(text.contains("GET /x?q=rustysecmarker"), "{text}");
            assert!(text.contains("User-Agent: rustysec-validation/1"), "{text}");
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: PHPSESSID=synthetic-session-value-0001; HttpOnly\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            );
        });
        let mut transport = HttpTransport::new(10);
        let request = ProbeRequest {
            purpose: "test".into(),
            method: "GET".into(),
            url: format!("http://{addr}/x?q=rustysecmarker"),
            body: None,
        };
        let response = transport.send(&request, None).unwrap();
        server.join().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body_text(), "hello");
        // Cookie value never in evidence header subset.
        let subset = header_subset(&response).to_string();
        assert!(!subset.contains("synthetic-session"), "{subset}");
        assert!(subset.contains("PHPSESSID"), "{subset}");
        // HTTPS fails typed.
        let https = ProbeRequest {
            url: "https://www.example.com/x?q=a".into(),
            ..request
        };
        assert!(transport.send(&https, None).is_err());
    }
}
