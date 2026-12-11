//! Phase 11 Wave D deep-recon adapters (deep-hunting plan §7,
//! DH-11..DH-13, Appendix A): `archive_urls` (gau), `cert_mining`
//! (native crt.sh), `dns_resolve` (dnsx + takeover candidates),
//! `js_analyze` (typed fetch + Rust extractor + optional offline
//! jsluice), `param_discover` (typed differential probe).
//! ffuf vhost mode lives in `wave_b` with the existing adapter.
//!
//! Invariants unchanged: typed args only, argv allowlists built in
//! Rust, scope post-filter with exclusions winning, pre-cap graph
//! observations, compact envelopes, secrets redacted before
//! persistence (JS secret values are hashed, never stored), no
//! auto-install/download of tools or wordlists. Passive sources
//! (gau providers, crt.sh, DNS resolvers) never receive auth
//! material; archived bodies are never fetched (DH-11).

use crate::envelope::{Counts, ErrorCode};
use crate::external::{
    Adapter, Availability, ExternalDescriptor, ExternalSettings, MAX_TARGETS, TempDir,
    add_auth_disclosure, cap_data, clean_field, descriptor, finding, parse_failed, parse_jsonl,
    run_argv, timeout_or_failed, tool_failed, validate_target, validate_targets, with_auth_label,
};
use crate::observations as obs;
use crate::{
    PreparedCall, RateLimitClass, ScopeCheck, Tool, ToolContext, ToolError, ToolOutcome, ToolSpec,
};
use rustysec_core::{Mode, RiskClass};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::{Duration, Instant};

// ------------------------------------------------------- typed HTTP(S)

/// One typed HTTP(S) response. Bodies are capped; redirects are
/// never followed by the transport (callers decide, scope-checked).
pub struct FetchResponse {
    pub status: u64,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
}

impl FetchResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path_query: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("URL must be http(s)".into());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') || authority.is_empty() {
        return Err("URL authority invalid (userinfo refused)".into());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| "invalid IPv6 authority".to_string())?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| "invalid port".to_string())?,
            None => {
                if https {
                    443
                } else {
                    80
                }
            }
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, p)) if !host.contains(':') => (
                host.to_string(),
                p.parse().map_err(|_| "invalid port".to_string())?,
            ),
            _ => (authority.to_string(), if https { 443 } else { 80 }),
        }
    };
    if host.is_empty() {
        return Err("URL host empty".into());
    }
    Ok(ParsedUrl {
        https,
        host: host.to_ascii_lowercase(),
        port,
        path_query: path.to_string(),
    })
}

fn ip_is_nonpublic(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

/// DNS-rebinding guard (Wave C proxy rule, applied to typed
/// fetches): a scope hostname resolving to a non-public address is
/// blocked unless that IP (or IP:port) is itself in scope — the
/// localhost lab case. `scope: None` (crt.sh) blocks all
/// non-public resolutions.
fn resolve_guarded(
    host: &str,
    port: u16,
    scope: Option<&crate::scope::NetworkScope>,
    allow_nonpublic: bool,
) -> Result<std::net::SocketAddr, String> {
    let addrs: Vec<std::net::SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("cannot resolve {host}: no addresses"));
    }
    for addr in &addrs {
        if ip_is_nonpublic(&addr.ip()) && !allow_nonpublic {
            let allowed = scope.is_some_and(|s| {
                s.verdict(&addr.ip().to_string()).allowed()
                    || s.verdict(&format!("{}:{}", addr.ip(), port)).allowed()
            });
            if !allowed {
                return Err(format!(
                    "DNS-rebinding guard: {host} resolves to non-public {} which is not itself in scope; blocked",
                    addr.ip()
                ));
            }
        }
    }
    Ok(addrs[0])
}

fn tls_client_config() -> Result<std::sync::Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    let result = rustls_native_certs::load_native_certs();
    for cert in result.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err("no system TLS roots available for typed HTTPS fetch".into());
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS config: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(std::sync::Arc::new(cfg))
}

/// Typed GET/POST fetch: no redirects, capped body, connect/read/
/// write timeouts, auth headers injected in-process from the vault
/// (never argv), rebinding guard. HTTPS verified against system
/// roots; there is no insecure mode.
#[allow(clippy::too_many_arguments)]
pub fn typed_fetch(
    method: &str,
    url: &str,
    body: Option<&str>,
    auth: Option<&crate::auth::AuthMaterial>,
    scope: Option<&crate::scope::NetworkScope>,
    timeout: Duration,
    max_body: usize,
) -> Result<FetchResponse, String> {
    typed_fetch_inner(
        method,
        url,
        body,
        auth,
        scope,
        timeout,
        max_body,
        false,
        &[],
        None,
    )
}

/// Wave E typed fetch with Rust-built extra headers (cache
/// differential canaries). Header names/values are allowlisted by
/// the caller in Rust; model input never reaches this list.
#[allow(clippy::too_many_arguments)]
pub fn typed_fetch_headers(
    method: &str,
    url: &str,
    body: Option<&str>,
    auth: Option<&crate::auth::AuthMaterial>,
    scope: Option<&crate::scope::NetworkScope>,
    timeout: Duration,
    max_body: usize,
    extra_headers: &[(String, String)],
) -> Result<FetchResponse, String> {
    typed_fetch_inner(
        method,
        url,
        body,
        auth,
        scope,
        timeout,
        max_body,
        false,
        extra_headers,
        None,
    )
}

/// Wave E raw-head typed fetch for the smuggling safe-differential
/// profile: the caller (Rust code only) supplies the exact request
/// head; transport still enforces scope rebinding guard, TLS
/// verification, timeouts, and body caps. No body is sent.
pub fn typed_fetch_custom(
    url: &str,
    request_head: &str,
    scope: Option<&crate::scope::NetworkScope>,
    timeout: Duration,
    max_body: usize,
) -> Result<FetchResponse, String> {
    typed_fetch_inner(
        "GET",
        url,
        None,
        None,
        scope,
        timeout,
        max_body,
        false,
        &[],
        Some(request_head),
    )
}

/// `allow_nonpublic` exists only for the crt.sh test-seam base
/// URL (local fixture server); production crt.sh and all target
/// fetches keep the rebinding guard fully on.
#[allow(clippy::too_many_arguments)]
fn typed_fetch_inner(
    method: &str,
    url: &str,
    body: Option<&str>,
    auth: Option<&crate::auth::AuthMaterial>,
    scope: Option<&crate::scope::NetworkScope>,
    timeout: Duration,
    max_body: usize,
    allow_nonpublic: bool,
    extra_headers: &[(String, String)],
    raw_head: Option<&str>,
) -> Result<FetchResponse, String> {
    let parsed = parse_url(url)?;
    let addr = resolve_guarded(&parsed.host, parsed.port, scope, allow_nonpublic)?;
    let tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("cannot connect to {}:{}: {e}", parsed.host, parsed.port))?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let host_header = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let mut head = match raw_head {
        Some(raw) => raw.to_string(),
        None => {
            let mut head = format!(
                "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: rustysec-deep-recon/1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
                parsed.path_query
            );
            if let Some(material) = auth {
                for (name, value) in material.header_pairs() {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
            }
            for (name, value) in extra_headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            if let Some(body) = body {
                head.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
                head.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            head.push_str("\r\n");
            head
        }
    };
    let _ = &mut head;
    let mut request = head.into_bytes();
    if let Some(body) = body {
        request.extend_from_slice(body.as_bytes());
    }
    // Socket writes go through MSG_NOSIGNAL: the CLI restores
    // SIGPIPE to SIG_DFL for Unix-filter behavior, so a plain
    // write to a reset connection would kill the whole process
    // (live-found against crt.sh egress reset, Wave D).
    let raw = if parsed.https {
        let server_name = rustls::pki_types::ServerName::try_from(parsed.host.clone())
            .map_err(|_| format!("invalid TLS server name {}", parsed.host))?;
        let conn = rustls::ClientConnection::new(tls_client_config()?, server_name)
            .map_err(|e| format!("TLS setup: {e}"))?;
        let mut stream = rustls::StreamOwned::new(conn, NoSigpipeStream(tcp));
        stream
            .write_all(&request)
            .map_err(|e| format!("cannot send request: {e}"))?;
        read_capped(&mut stream, max_body + 64 * 1024)?
    } else {
        let mut stream = NoSigpipeStream(tcp);
        stream
            .write_all(&request)
            .map_err(|e| format!("cannot send request: {e}"))?;
        read_capped(&mut stream, max_body + 64 * 1024)?
    };
    parse_fetch_response(&raw, max_body)
}

/// TcpStream wrapper whose writes use `send(MSG_NOSIGNAL)` on
/// Linux so a reset peer yields EPIPE errors, never process death
/// by SIGPIPE (the CLI deliberately restores SIG_DFL).
struct NoSigpipeStream(TcpStream);

impl Read for NoSigpipeStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for NoSigpipeStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            unsafe extern "C" {
                fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
            }
            const MSG_NOSIGNAL: i32 = 0x4000;
            // SAFETY: fd is the live socket; buf/len describe the
            // caller's slice for the duration of the call.
            let sent = unsafe { send(self.0.as_raw_fd(), buf.as_ptr(), buf.len(), MSG_NOSIGNAL) };
            if sent < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(sent as usize)
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.0.write(buf)
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn read_capped(stream: &mut impl Read, cap: usize) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = (cap.saturating_sub(raw.len())).min(n);
                raw.extend_from_slice(&chunk[..take]);
                if raw.len() >= cap {
                    break;
                }
            }
            Err(e) => {
                if raw.is_empty() {
                    return Err(format!("cannot read response: {e}"));
                }
                break;
            }
        }
    }
    Ok(raw)
}

fn parse_fetch_response(raw: &[u8], max_body: usize) -> Result<FetchResponse, String> {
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
                value.trim().chars().take(1024).collect::<String>(),
            ));
        }
    }
    let mut body = raw[split + 4..].to_vec();
    let chunked = headers
        .iter()
        .any(|(n, v)| n == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        body = decode_chunked(&body, max_body + 1);
    }
    let truncated = body.len() > max_body;
    body.truncate(max_body);
    Ok(FetchResponse {
        status,
        headers,
        body,
        truncated,
    })
}

fn decode_chunked(raw: &[u8], cap: usize) -> Vec<u8> {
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
        if out.len() > cap {
            break;
        }
    }
    out
}

/// Request pacer: rate ceiling shared by typed-probe loops.
pub(crate) struct Pacer {
    interval: Duration,
    last: Option<Instant>,
}

impl Pacer {
    pub(crate) fn new(rate_per_second: u64) -> Self {
        Self {
            interval: Duration::from_millis(1000 / rate_per_second.clamp(1, 10)),
            last: None,
        }
    }
    pub(crate) fn wait(&mut self) {
        if let Some(last) = self.last {
            let elapsed = last.elapsed();
            if elapsed < self.interval {
                std::thread::sleep(self.interval - elapsed);
            }
        }
        self.last = Some(Instant::now());
    }
}

/// Strip query values from a shown URL (parameter names only).
pub(crate) fn strip_query_values(url: &str) -> String {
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

fn validate_bare_domain(raw: &str) -> Result<String, ToolError> {
    let domain = validate_target(raw)?;
    if domain.contains("://")
        || domain.contains('/')
        || domain.contains(':')
        || domain.parse::<IpAddr>().is_ok()
        || !domain.contains('.')
    {
        return Err(ToolError::validation(
            "domain must be a bare domain (not a URL, host:port, or IP)",
        ));
    }
    Ok(domain)
}

fn scope_or_error(ctx: &ToolContext) -> Result<&crate::scope::NetworkScope, Box<ToolOutcome>> {
    ctx.scope.as_ref().ok_or_else(|| {
        Box::new(ToolOutcome::error(
            ErrorCode::Scope,
            "network tools require a scope file (--scope); none is loaded",
        ))
    })
}

// ------------------------------------------------------------ archive_urls

/// gau provider allowlist (Appendix A): wayback+commoncrawl by
/// default; otx/urlscan are opt-in and disclosed in the approval
/// prompt because they query additional third parties.
pub const GAU_PROVIDERS: &[&str] = &["wayback", "commoncrawl", "otx", "urlscan"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveArgs {
    domain: String,
    #[serde(default)]
    providers: Vec<String>,
    #[serde(default)]
    include_subdomains: bool,
    #[serde(default)]
    revalidate: bool,
}

pub struct ArchiveUrls(pub(crate) Adapter);
impl Tool for ArchiveUrls {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "archive_urls",
            description: "Historical URLs for a domain from archive providers via gau (passive; bodies never fetched; scope post-filtered).",
            parameters: json!({"type":"object","properties":{
                "domain":{"type":"string"},
                "providers":{"type":"array","items":{"type":"string","enum":["wayback","commoncrawl","otx","urlscan"]}},
                "include_subdomains":{"type":"boolean","default":false},
                "revalidate":{"type":"boolean","default":false}},
                "required":["domain"],"additionalProperties":false}),
            risk_class: RiskClass::NetworkPassive,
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
        let a: ArchiveArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let domain = validate_bare_domain(&a.domain)?;
        let mut providers: Vec<String> = Vec::new();
        for p in &a.providers {
            let p = p.trim().to_ascii_lowercase();
            if !GAU_PROVIDERS.contains(&p.as_str()) {
                return Err(ToolError::validation(format!(
                    "provider '{p}' is not allowlisted (wayback|commoncrawl|otx|urlscan)"
                )));
            }
            if !providers.contains(&p) {
                providers.push(p);
            }
        }
        if providers.is_empty() {
            providers = vec!["wayback".into(), "commoncrawl".into()];
        }
        providers.sort();
        let adapter = self.0.clone();
        let normalized = json!({
            "domain": domain, "providers": providers,
            "include_subdomains": a.include_subdomains,
            "third_party_disclosure": "queries archive providers (wayback/commoncrawl default; otx/urlscan opt-in) with the domain name; archived bodies are never fetched",
            "revalidate": a.revalidate,
        });
        let (subs, revalidate) = (a.include_subdomains, a.revalidate);
        Ok(PreparedCall {
            tool: "archive_urls".into(),
            risk_class: RiskClass::NetworkPassive,
            target: Some(domain.clone()),
            canonical_args: normalized.to_string(),
            normalized_args: normalized.clone(),
            args_redacted: normalized,
            scope_check: ScopeCheck::NetworkDomain(domain.clone()),
            cache_extra: vec![format!("gau@{}", adapter.version())],
            revalidate,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| {
                run_archive(&adapter, &domain, &providers, subs, ctx)
            }),
        })
    }
}

fn run_archive(
    adapter: &Adapter,
    domain: &str,
    providers: &[String],
    include_subdomains: bool,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.domain_query_verdict(domain).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "archive domain is out of scope or excluded",
        );
    }
    let temp = match TempDir::new("gau") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    // Controlled empty config: a stray ~/.gau.toml cannot inject
    // providers/proxy/keys (ambient-config suppression, ffuf rule).
    let config_path = temp.0.join("gau.toml");
    if let Err(e) = std::fs::write(&config_path, "") {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("cannot write controlled gau config: {e}"),
        );
    }
    // Argv allowlist. gau 2.2.4 has no rate flag (verified against
    // the real binary): --threads 1 is the pacing control, plus
    // per-request --timeout and --retries 1. Banned/unreachable:
    // --proxy, --o (file output), --blacklist/--mc/--fc filters
    // (Rust post-filters), --verbose.
    let mut argv: Vec<String> = vec![
        "--json".into(),
        "--providers".into(),
        providers.join(","),
        "--threads".into(),
        "1".into(),
        "--timeout".into(),
        "30".into(),
        "--retries".into(),
        "1".into(),
        "--config".into(),
        config_path.to_string_lossy().to_string(),
    ];
    if include_subdomains {
        argv.push("--subs".into());
    }
    argv.push(domain.to_string());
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
        Err(e) => return timeout_or_failed("gau", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("gau", &out);
    }
    match parse_archive(&out.stdout, scope) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            if let Some(obj) = outcome.data.as_object_mut() {
                obj.insert("providers".into(), json!(providers));
                obj.insert("include_subdomains".into(), json!(include_subdomains));
            }
            outcome.data = cap_data(
                outcome.data,
                1200,
                &["endpoints", "handoff_targets", "hosts"],
            );
            outcome
        }
        Err(e) => parse_failed("gau", e, sanitized_archive_evidence(&out.stdout)),
    }
}

/// Evidence for archive output: query values stripped (archived
/// URLs can carry tokens); raw gau stdout is never persisted.
fn sanitized_archive_evidence(bytes: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = Vec::new();
    for line in text.lines().take(5000) {
        lines.push(strip_query_values(line.trim()));
    }
    lines.join("\n").into_bytes()
}

/// Parse gau `--json` JSONL (`{"url": ...}` records; plain URL
/// lines also accepted defensively). Every URL is scope
/// post-filtered (exclusions win); query values are stripped
/// everywhere; parameterized endpoints surface first.
pub fn parse_archive(
    bytes: &[u8],
    scope: &crate::scope::NetworkScope,
) -> Result<ToolOutcome, String> {
    let text = String::from_utf8_lossy(bytes);
    let mut urls: Vec<String> = Vec::new();
    let mut malformed = 0usize;
    let mut capped = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if urls.len() >= 50_000 {
            capped = true;
            break;
        }
        if line.len() > 8192 {
            malformed += 1;
            continue;
        }
        if line.starts_with('{') {
            match serde_json::from_str::<Value>(line) {
                Ok(v) => match v.get("url").and_then(|u| u.as_str()) {
                    Some(u) => urls.push(u.to_string()),
                    None => malformed += 1,
                },
                Err(_) => malformed += 1,
            }
        } else if line.starts_with("http://") || line.starts_with("https://") {
            urls.push(line.to_string());
        } else {
            malformed += 1;
        }
    }
    if urls.is_empty() && malformed > 0 {
        return Err(format!(
            "no parseable gau records ({malformed} malformed line(s))"
        ));
    }
    let total_found = urls.len() as u64;
    // Dedup by canonical endpoint (query names kept, values gone).
    let mut by_key: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    let mut out_of_scope = 0usize;
    for raw in &urls {
        let Some((endpoint, params)) = obs::endpoint_asset(raw) else {
            out_of_scope += 1;
            continue;
        };
        if !scope.verdict(&endpoint.canonical).allowed() {
            out_of_scope += 1;
            continue;
        }
        by_key
            .entry(endpoint.canonical.clone())
            .or_insert((endpoint.canonical, params));
    }
    let endpoints: Vec<(String, Vec<String>)> = by_key.into_values().collect();
    let mut observations = obs::Observations::default();
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    for (canonical, _params) in &endpoints {
        if let Some(host) = crate::scope::target_host(canonical) {
            hosts.insert(host);
        }
        obs::observe_endpoint(
            &mut observations,
            canonical,
            json!({"source": "archive_urls", "historical": true}),
        );
    }
    let total = endpoints.len() as u64;
    let parameterized = endpoints.iter().filter(|(_, p)| !p.is_empty()).count() as u64;
    // Parameterized first (highest-value surface), then URL.
    let mut shown_eps = endpoints.clone();
    shown_eps.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    let shown: Vec<Value> = shown_eps
        .iter()
        .take(40)
        .map(|(url, params)| json!({"url": url, "params": params}))
        .collect();
    let shown_count = shown.len() as u64;
    let handoff: Vec<String> = shown_eps
        .iter()
        .filter(|(_, p)| !p.is_empty())
        .map(|(url, _)| url.clone())
        .take(50)
        .collect();
    let data = cap_data(
        json!({
            "endpoints": shown,
            "hosts": hosts.iter().take(50).collect::<Vec<_>>(),
            "handoff_targets": handoff,
            "counts_detail": {
                "urls_found": total_found,
                "endpoints_in_scope": total,
                "parameterized_endpoints": parameterized,
                "hosts_in_scope": hosts.len(),
                "out_of_scope_results": out_of_scope,
                "malformed_lines": malformed,
                "records_capped": capped,
            },
            "note": "historical archive URLs (may be dead); query values stripped; bodies never fetched; verify liveness with httpx_probe before testing",
        }),
        1200,
        &["endpoints", "handoff_targets", "hosts"],
    );
    let evidence = serde_json::to_vec(&json!({
        "endpoints": endpoints.iter().take(5000).map(|(url, params)| json!({"url": url, "params": params})).collect::<Vec<_>>(),
        "out_of_scope_results": out_of_scope,
    }))
    .unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!(
            "archive_urls: {total} in-scope historical endpoint(s) ({parameterized} parameterized), {out_of_scope} out-of-scope excluded"
        ),
        data,
        Counts::new(total, shown_count),
        evidence,
    );
    outcome.observations = observations;
    if malformed > 0 {
        outcome
            .warnings
            .push(format!("{malformed} malformed output line(s) skipped"));
    }
    Ok(outcome)
}

// ------------------------------------------------------------ cert_mining

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertArgs {
    domain: String,
    #[serde(default)]
    revalidate: bool,
}

pub struct CertMining(pub(crate) Adapter);
impl Tool for CertMining {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "cert_mining",
            description: "Mine certificate-transparency SANs for a domain via crt.sh (native, passive, one cached query; candidates scope post-filtered).",
            parameters: json!({"type":"object","properties":{
                "domain":{"type":"string"},
                "revalidate":{"type":"boolean","default":false}},
                "required":["domain"],"additionalProperties":false}),
            risk_class: RiskClass::NetworkPassive,
            allowed_modes: &[Mode::Lab, Mode::BugBounty],
            timeout_default: Duration::from_secs(120),
            timeout_max: Duration::from_secs(300),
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
        let a: CertArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let domain = validate_bare_domain(&a.domain)?;
        let adapter = self.0.clone();
        let normalized = json!({
            "domain": domain,
            "source": "crt.sh",
            "third_party_disclosure": "one query to crt.sh with the domain name; results are candidates only, scope post-filtered",
            "revalidate": a.revalidate,
        });
        let revalidate = a.revalidate;
        Ok(PreparedCall {
            tool: "cert_mining".into(),
            risk_class: RiskClass::NetworkPassive,
            target: Some(domain.clone()),
            canonical_args: normalized.to_string(),
            normalized_args: normalized.clone(),
            args_redacted: normalized,
            scope_check: ScopeCheck::NetworkDomain(domain.clone()),
            cache_extra: vec!["crtsh-native@1".into()],
            revalidate,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| run_cert(&adapter, &domain, ctx)),
        })
    }
}

fn run_cert(adapter: &Adapter, domain: &str, ctx: &ToolContext) -> ToolOutcome {
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.domain_query_verdict(domain).allowed() {
        return ToolOutcome::error(ErrorCode::Scope, "cert domain is out of scope or excluded");
    }
    // One query per domain (Appendix A), deduplicated, expired
    // excluded. The host is hardcoded; only the validated domain
    // enters the query. Same-host redirects only, max 2.
    let base = adapter
        .settings
        .crtsh_base_url
        .clone()
        .unwrap_or_else(|| "https://crt.sh".to_string());
    let mut url = format!("{base}/?q=%25.{domain}&output=json&deduplicate=Y&exclude=expired");
    let timeout = ctx.timeout.min(Duration::from_secs(60));
    let mut redirects = 0;
    let response = loop {
        match typed_fetch_inner(
            "GET",
            &url,
            None,
            None,
            None,
            timeout,
            8 * 1024 * 1024,
            adapter.settings.crtsh_base_url.is_some(),
            &[],
            None,
        ) {
            Ok(resp) if matches!(resp.status, 301 | 302 | 307 | 308) && redirects < 2 => {
                let Some(location) = resp.header("location").map(|s| s.to_string()) else {
                    break resp;
                };
                let next = if location.starts_with("http://") || location.starts_with("https://") {
                    location
                } else if location.starts_with('/') {
                    format!("{base}{location}")
                } else {
                    return ToolOutcome::error(
                        ErrorCode::ToolFailed,
                        "crt.sh redirect to unexpected location refused",
                    );
                };
                // Redirect must stay on the crt.sh host (or the
                // test-seam base host).
                let base_host = parse_url(&base).map(|p| p.host).unwrap_or_default();
                if parse_url(&next).map(|p| p.host).unwrap_or_default() != base_host {
                    return ToolOutcome::error(
                        ErrorCode::ToolFailed,
                        "crt.sh redirect off-host refused",
                    );
                }
                url = next;
                redirects += 1;
            }
            Ok(resp) => break resp,
            Err(e) => {
                return ToolOutcome::error(
                    ErrorCode::ToolFailed,
                    format!("crt.sh query failed: {e}"),
                );
            }
        }
    };
    if response.status != 200 {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!(
                "crt.sh returned HTTP {} (rate-limited or unavailable; passive cache TTL is 24h, retry later)",
                response.status
            ),
        );
    }
    match parse_crtsh(&response.body, domain, scope) {
        Ok(mut outcome) => {
            outcome.raw_truncated = response.truncated;
            outcome
        }
        Err(e) => parse_failed("crt.sh", e, Vec::new()),
    }
}

/// Parse crt.sh JSON array. SANs (`name_value`, newline-separated)
/// and `common_name` become subdomain candidates; wildcards are
/// disclosed as wildcard entries, never expanded. Issuer/expiry
/// are signals only. Every candidate is scope post-filtered.
pub fn parse_crtsh(
    bytes: &[u8],
    domain: &str,
    scope: &crate::scope::NetworkScope,
) -> Result<ToolOutcome, String> {
    let records: Vec<Value> = serde_json::from_slice(bytes)
        .map_err(|e| format!("crt.sh response is not a JSON array: {e}"))?;
    let total_certs = records.len() as u64;
    let mut candidates: BTreeMap<String, Value> = BTreeMap::new();
    let mut wildcards: BTreeSet<String> = BTreeSet::new();
    let mut issuers: BTreeSet<String> = BTreeSet::new();
    let mut out_of_scope = 0usize;
    for record in records.iter().take(50_000) {
        let issuer = clean_field(record.get("issuer_name"), 120);
        if !issuer.is_empty() {
            issuers.insert(issuer.clone());
        }
        let not_after = clean_field(record.get("not_after"), 32);
        let mut names: Vec<String> = Vec::new();
        if let Some(sans) = record.get("name_value").and_then(|v| v.as_str()) {
            names.extend(sans.lines().map(|s| s.trim().to_string()));
        }
        if let Some(cn) = record.get("common_name").and_then(|v| v.as_str()) {
            names.push(cn.trim().to_string());
        }
        for name in names {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if name.is_empty() || name.contains(char::is_whitespace) {
                continue;
            }
            if let Some(rest) = name.strip_prefix("*.") {
                if scope.domain_query_verdict(rest).allowed() {
                    wildcards.insert(name);
                } else {
                    out_of_scope += 1;
                }
                continue;
            }
            if !scope.verdict(&name).allowed() {
                out_of_scope += 1;
                continue;
            }
            candidates.entry(name.clone()).or_insert_with(|| {
                json!({
                    "host": name,
                    "issuer": issuer,
                    "not_after": not_after,
                })
            });
        }
    }
    let mut observations = obs::Observations::default();
    for host in candidates.keys() {
        if let Some(asset) = obs::host_asset(host) {
            let parent = obs::parent_domain(&asset);
            observations.asset(
                asset,
                parent,
                json!({"source": "cert_mining", "candidate": true}),
            );
        }
    }
    let total = candidates.len() as u64;
    let shown: Vec<Value> = candidates.values().take(60).cloned().collect();
    let shown_count = shown.len() as u64;
    let handoff: Vec<String> = candidates.keys().take(50).cloned().collect();
    let data = cap_data(
        json!({
            "candidates": shown,
            "wildcards": wildcards.iter().take(20).collect::<Vec<_>>(),
            "issuers": issuers.iter().take(10).collect::<Vec<_>>(),
            "handoff_targets": handoff,
            "counts_detail": {
                "certificates": total_certs,
                "candidates_in_scope": total,
                "wildcards": wildcards.len(),
                "out_of_scope_names": out_of_scope,
            },
            "note": "CT-log candidates only (may be dead or never deployed); resolve with dns_resolve and probe with httpx_probe before testing",
        }),
        1000,
        &["candidates", "handoff_targets", "wildcards", "issuers"],
    );
    let evidence = serde_json::to_vec(&json!({
        "domain": domain,
        "candidates": candidates.values().take(5000).collect::<Vec<_>>(),
        "wildcards": wildcards.iter().collect::<Vec<_>>(),
    }))
    .unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!(
            "cert_mining: {total} in-scope candidate host(s) from {total_certs} certificate(s), {out_of_scope} out-of-scope name(s) excluded"
        ),
        data,
        Counts::new(total, shown_count),
        evidence,
    );
    outcome.observations = observations;
    Ok(outcome)
}

// ------------------------------------------------------------ dns_resolve

/// Deterministic dangling-CNAME fingerprint table (data, not
/// authored skills; plan §7.3). A candidate requires a CNAME into
/// one of these provider suffixes AND no A/AAAA answer. Claiming
/// is a non-goal: candidates are unverified findings only.
pub const TAKEOVER_FINGERPRINTS: &[(&str, &str)] = &[
    ("github.io", "GitHub Pages"),
    ("herokuapp.com", "Heroku"),
    ("herokudns.com", "Heroku"),
    ("s3.amazonaws.com", "AWS S3"),
    ("s3-website", "AWS S3 website"),
    ("azurewebsites.net", "Azure App Service"),
    ("cloudapp.net", "Azure CloudApp"),
    ("cloudapp.azure.com", "Azure CloudApp"),
    ("trafficmanager.net", "Azure Traffic Manager"),
    ("myshopify.com", "Shopify"),
    ("fastly.net", "Fastly"),
    ("pantheonsite.io", "Pantheon"),
    ("wpengine.com", "WP Engine"),
    ("bitbucket.io", "Bitbucket"),
    ("gitlab.io", "GitLab Pages"),
    ("surge.sh", "Surge"),
    ("netlify.app", "Netlify"),
    ("netlify.com", "Netlify"),
    ("vercel.app", "Vercel"),
    ("vercel-dns.com", "Vercel"),
    ("firebaseapp.com", "Firebase"),
    ("web.app", "Firebase"),
    ("ghost.io", "Ghost"),
    ("readthedocs.io", "Read the Docs"),
    ("zendesk.com", "Zendesk"),
    ("helpscoutdocs.com", "Help Scout"),
    ("uservoice.com", "UserVoice"),
    ("campaignmonitor.com", "Campaign Monitor"),
    ("azureedge.net", "Azure CDN"),
    ("azurefd.net", "Azure Front Door"),
    ("blob.core.windows.net", "Azure Blob"),
];

pub fn takeover_provider(cname: &str) -> Option<&'static str> {
    let cname = cname.trim_end_matches('.').to_ascii_lowercase();
    TAKEOVER_FINGERPRINTS.iter().find_map(|(suffix, provider)| {
        if cname == *suffix || cname.ends_with(&format!(".{suffix}")) || cname.contains(suffix) {
            Some(*provider)
        } else {
            None
        }
    })
}

const DNS_RECORD_TYPES: &[&str] = &["a", "aaaa", "cname", "mx", "txt", "ns"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsArgs {
    targets: Vec<String>,
    #[serde(default)]
    record_types: Vec<String>,
    #[serde(default = "default_true")]
    wildcard_filter: bool,
    #[serde(default)]
    revalidate: bool,
}
fn default_true() -> bool {
    true
}

pub struct DnsResolve(pub(crate) Adapter);
impl Tool for DnsResolve {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "dns_resolve",
            description: "Resolve in-scope hosts with dnsx (A/AAAA/CNAME/MX/TXT/NS, wildcard filtering, dangling-CNAME takeover candidates; passive).",
            parameters: json!({"type":"object","properties":{
                "targets":{"type":"array","items":{"type":"string"},"maxItems":256},
                "record_types":{"type":"array","items":{"type":"string","enum":["a","aaaa","cname","mx","txt","ns"]}},
                "wildcard_filter":{"type":"boolean","default":true},
                "revalidate":{"type":"boolean","default":false}},
                "required":["targets"],"additionalProperties":false}),
            risk_class: RiskClass::NetworkPassive,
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
        let a: DnsArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let targets = validate_targets(&a.targets)?;
        for t in &targets {
            if t.contains("://") || t.contains('/') || t.contains(':') {
                return Err(ToolError::validation(
                    "dns targets must be bare hostnames (not URLs or host:port)",
                ));
            }
        }
        let mut types: Vec<String> = Vec::new();
        for t in &a.record_types {
            let t = t.trim().to_ascii_lowercase();
            if !DNS_RECORD_TYPES.contains(&t.as_str()) {
                return Err(ToolError::validation(format!(
                    "record type '{t}' is not allowlisted (a|aaaa|cname|mx|txt|ns; axfr/any/trace are denied)"
                )));
            }
            if !types.contains(&t) {
                types.push(t);
            }
        }
        if types.is_empty() {
            types = vec![
                "a".into(),
                "aaaa".into(),
                "cname".into(),
                "mx".into(),
                "txt".into(),
            ];
        }
        // Takeover detection needs address + CNAME answers.
        for required in ["a", "cname"] {
            if !types.iter().any(|t| t == required) {
                types.push(required.into());
            }
        }
        types.sort();
        let adapter = self.0.clone();
        let normalized = json!({
            "targets": targets, "record_types": types,
            "wildcard_filter": a.wildcard_filter,
            "third_party_disclosure": "DNS queries via system/configured resolvers; no direct target contact",
            "revalidate": a.revalidate,
        });
        let (wildcard, revalidate) = (a.wildcard_filter, a.revalidate);
        Ok(PreparedCall {
            tool: "dns_resolve".into(),
            risk_class: RiskClass::NetworkPassive,
            target: Some(format!("{} host(s)", targets.len())),
            canonical_args: normalized.to_string(),
            normalized_args: normalized.clone(),
            args_redacted: normalized,
            scope_check: ScopeCheck::NetworkMulti(targets.clone()),
            cache_extra: vec![format!("dnsx@{}", adapter.version())],
            revalidate,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| {
                run_dns(&adapter, &targets, &types, wildcard, ctx)
            }),
        })
    }
}

fn run_dns(
    adapter: &Adapter,
    intent: &[String],
    record_types: &[String],
    wildcard_filter: bool,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    let (generated, dropped, truncated) = scope.generate_targets(intent, MAX_TARGETS);
    if generated.is_empty() {
        return ToolOutcome::error(ErrorCode::Scope, "no in-scope hosts after scope filtering");
    }
    let temp = match TempDir::new("dnsx") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let list_file = temp.0.join("hosts.txt");
    if let Err(e) = std::fs::write(&list_file, generated.join("\n") + "\n") {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("cannot write host list: {e}"),
        );
    }
    // Argv allowlist (Appendix A: always -duc, explicit -rl/-t,
    // wildcard filtering). Banned/unreachable: -axfr, -any, -trace,
    // -d/-w bruteforce, -update, -proxy, custom -resolver (operator
    // resolver choice is config, not model input; v1 uses system).
    let rate = adapter.rate_capped_10(ctx).to_string();
    let mut argv: Vec<String> = vec![
        "-l".into(),
        list_file.to_string_lossy().to_string(),
        "-json".into(),
        "-omit-raw".into(),
        "-silent".into(),
        "-duc".into(),
        "-rl".into(),
        rate,
        "-t".into(),
        "5".into(),
        "-retry".into(),
        "1".into(),
        "-timeout".into(),
        "3s".into(),
        "-nc".into(),
    ];
    for t in record_types {
        argv.push(format!("-{t}"));
    }
    if wildcard_filter {
        argv.push("-auto-wildcard".into());
        argv.push("-wt".into());
        argv.push("5".into());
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
        Err(e) => return timeout_or_failed("dnsx", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("dnsx", &out);
    }
    match parse_dnsx(&out.stdout, scope, &generated) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            if dropped > 0 {
                outcome.warnings.push(format!(
                    "{dropped} intent target(s) dropped as out-of-scope/excluded"
                ));
            }
            if truncated {
                outcome
                    .warnings
                    .push(format!("target list capped at {MAX_TARGETS}"));
            }
            outcome
        }
        Err(e) => parse_failed("dnsx", e, Vec::new()),
    }
}

fn dns_string_list(record: &Value, field: &str, cap: usize) -> Vec<String> {
    record
        .get(field)
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .take(32)
                .map(|i| clean_field(Some(i), cap))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Parse dnsx JSONL. Hosts are post-filtered; takeover candidates
/// (provider CNAME + no address answer) become unverified
/// findings + `subdomain-takeover` coverage signals; resolved
/// hosts without a dangling CNAME earn tested-clean signals.
/// Requested hosts with no record at all are disclosed as
/// unresolved (inconclusive, never tested-clean).
pub fn parse_dnsx(
    bytes: &[u8],
    scope: &crate::scope::NetworkScope,
    requested: &[String],
) -> Result<ToolOutcome, String> {
    let (records, malformed, capped) = parse_jsonl(bytes, 50_000);
    if records.is_empty() && malformed > 0 {
        return Err(format!(
            "no parseable dnsx JSON records ({malformed} malformed line(s))"
        ));
    }
    let mut rows: Vec<Value> = Vec::new();
    let mut findings: Vec<Value> = Vec::new();
    let mut observations = obs::Observations::default();
    let mut out_of_scope = 0usize;
    let mut seen_hosts: BTreeSet<String> = BTreeSet::new();
    let mut takeover_candidates = 0u64;
    for record in &records {
        let host = clean_field(record.get("host"), 253).to_ascii_lowercase();
        if host.is_empty() || !scope.verdict(&host).allowed() {
            out_of_scope += 1;
            continue;
        }
        if !seen_hosts.insert(host.clone()) {
            continue;
        }
        let a = dns_string_list(record, "a", 64);
        let aaaa = dns_string_list(record, "aaaa", 64);
        let cname: Vec<String> = dns_string_list(record, "cname", 253)
            .iter()
            .map(|c| c.trim_end_matches('.').to_ascii_lowercase())
            .collect();
        let mx = dns_string_list(record, "mx", 253);
        let txt = dns_string_list(record, "txt", 200);
        let ns = dns_string_list(record, "ns", 253);
        let status_code = clean_field(
            record.get("status_code").or_else(|| record.get("rcode")),
            32,
        );
        let resolved = !a.is_empty() || !aaaa.is_empty();
        let provider = cname.iter().find_map(|c| takeover_provider(c));
        let dangling = provider.is_some() && !resolved;
        if dangling {
            takeover_candidates += 1;
            let mut f = finding(
                &format!(
                    "Possible dangling CNAME takeover candidate: {host} -> {} ({})",
                    cname.join(", "),
                    provider.unwrap_or("provider")
                ),
                "medium",
                &host,
                "low",
                "dnsx CNAME evidence re-validated in scope; provider-side claim state not checked and claiming is a non-goal",
            );
            if let Some(obj) = f.as_object_mut() {
                obj.insert(
                    "validation".into(),
                    json!({"class": "subdomain-takeover", "provider": provider, "cname": cname}),
                );
            }
            findings.push(f);
        }
        if let Some(asset) = obs::host_asset(&host) {
            let parent = obs::parent_domain(&asset);
            observations.asset(
                asset.clone(),
                parent,
                json!({
                    "source": "dns_resolve", "a": a, "aaaa": aaaa,
                    "cname": cname, "resolved": resolved,
                    "takeover_candidate": dangling,
                }),
            );
            for ip in a.iter().chain(aaaa.iter()) {
                if let Some(ip_asset) = obs::host_asset(ip) {
                    observations.asset(ip_asset.clone(), None, json!({"source": "dns_resolve"}));
                    observations.edge(asset.clone(), ip_asset, "resolves-to");
                }
            }
            // Coverage derivation: candidate = finding; resolved
            // without dangling CNAME = tested-clean; unresolved
            // without provider CNAME = inconclusive (no signal).
            if dangling {
                observations.coverage.push(obs::CoverageSignal {
                    asset,
                    vuln_class: "subdomain-takeover".into(),
                    finding: true,
                });
            } else if resolved {
                observations.coverage.push(obs::CoverageSignal {
                    asset,
                    vuln_class: "subdomain-takeover".into(),
                    finding: false,
                });
            }
        }
        rows.push(json!({
            "host": host, "a": a, "aaaa": aaaa, "cname": cname,
            "mx": mx, "txt": txt, "ns": ns,
            "status_code": status_code,
            "resolved": resolved,
            "takeover_candidate": dangling,
            "takeover_provider": provider,
        }));
    }
    let unresolved: Vec<String> = requested
        .iter()
        .filter(|h| !seen_hosts.contains(&h.to_ascii_lowercase()))
        .cloned()
        .collect();
    // Candidates first, then unresolved-signal rows, then host.
    let mut shown_rows = rows.clone();
    shown_rows.sort_by(|x, y| {
        let cx = x["takeover_candidate"].as_bool().unwrap_or(false);
        let cy = y["takeover_candidate"].as_bool().unwrap_or(false);
        cy.cmp(&cx)
            .then_with(|| x["host"].as_str().cmp(&y["host"].as_str()))
    });
    let total = rows.len() as u64;
    let shown: Vec<Value> = shown_rows.into_iter().take(40).collect();
    let shown_count = shown.len() as u64;
    let resolved_count = rows.iter().filter(|r| r["resolved"] == json!(true)).count() as u64;
    let data = cap_data(
        json!({
            "hosts": shown,
            "findings": findings.iter().take(10).collect::<Vec<_>>(),
            "unresolved_hosts": unresolved.iter().take(50).collect::<Vec<_>>(),
            "counts_detail": {
                "hosts_reported": total,
                "resolved": resolved_count,
                "takeover_candidates": takeover_candidates,
                "unresolved_requested": unresolved.len(),
                "out_of_scope_results": out_of_scope,
                "malformed_lines": malformed,
                "records_capped": capped,
            },
            "note": "takeover candidates are unverified (provider claim state unchecked; claiming is a non-goal); unresolved hosts are inconclusive, not tested-clean",
        }),
        1200,
        &["hosts", "findings", "unresolved_hosts"],
    );
    let evidence = serde_json::to_vec(&json!({
        "hosts": rows.iter().take(5000).collect::<Vec<_>>(),
        "unresolved_hosts": unresolved,
    }))
    .unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!(
            "dns_resolve: {resolved_count}/{total} host(s) resolved, {takeover_candidates} takeover candidate(s), {} unresolved",
            unresolved.len()
        ),
        data,
        Counts::new(total, shown_count),
        evidence,
    );
    outcome.observations = observations;
    if malformed > 0 {
        outcome
            .warnings
            .push(format!("{malformed} malformed output line(s) skipped"));
    }
    Ok(outcome)
}

// ------------------------------------------------------------ js_analyze

const JS_MAX_TARGETS: usize = 32;
const JS_MAX_BODY: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsArgs {
    targets: Vec<String>,
    #[serde(default = "default_true")]
    use_jsluice: bool,
    #[serde(default)]
    revalidate: bool,
}

pub struct JsAnalyze(pub(crate) Adapter);
impl Tool for JsAnalyze {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "js_analyze",
            description: "Fetch in-scope JS and analyze locally: endpoints/routes/params/sourcemaps, secret patterns redacted pre-persist (optional offline jsluice).",
            parameters: json!({"type":"object","properties":{
                "targets":{"type":"array","items":{"type":"string"},"maxItems":32},
                "use_jsluice":{"type":"boolean","default":true},
                "revalidate":{"type":"boolean","default":false}},
                "required":["targets"],"additionalProperties":false}),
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
        let a: JsArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if a.targets.len() > JS_MAX_TARGETS {
            return Err(ToolError::validation(format!(
                "js targets capped at {JS_MAX_TARGETS} per call"
            )));
        }
        let targets = validate_targets(&a.targets)?;
        for t in &targets {
            if !t.contains("://") {
                return Err(ToolError::validation(
                    "js targets must be explicit http(s) URLs of JS files",
                ));
            }
        }
        let adapter = self.0.clone();
        let normalized = with_auth_label(
            &adapter,
            json!({
                "targets": targets, "use_jsluice": a.use_jsluice,
                "jsluice": jsluice_status(&adapter.settings),
                "revalidate": a.revalidate,
            }),
        );
        let mut cache_extra = vec!["js-analyze@1".into()];
        cache_extra.extend(adapter.auth_cache_extra());
        let auth = adapter.auth_binding(&targets);
        let (use_jsluice, revalidate) = (a.use_jsluice, a.revalidate);
        Ok(PreparedCall {
            tool: "js_analyze".into(),
            risk_class: RiskClass::NetworkActive,
            target: Some(format!("{} JS file(s)", targets.len())),
            canonical_args: normalized.to_string(),
            normalized_args: normalized.clone(),
            args_redacted: normalized,
            scope_check: ScopeCheck::NetworkMulti(targets.clone()),
            cache_extra,
            revalidate,
            auth,
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| run_js(&adapter, &targets, use_jsluice, ctx)),
        })
    }
}

/// jsluice presence for `tools doctor` / approval disclosure:
/// optional offline AST analysis; absence is typed unavailable,
/// never a hard failure (Rust extractor is primary, DH-12).
pub fn jsluice_status(settings: &ExternalSettings) -> Value {
    let path = settings
        .jsluice_path
        .clone()
        .filter(|p| p.is_file())
        .or_else(|| find_executable("jsluice"));
    match path {
        Some(p) => json!({
            "available": true,
            "path": p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
            "note": "offline analysis of fetched JS only; jsluice never fetches URLs itself",
        }),
        None => json!({
            "available": false,
            "note": "jsluice not installed (optional): Rust extractor only; install from https://github.com/BishopFox/jsluice and set tools.jsluice_path",
        }),
    }
}

fn find_executable(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if std::fs::metadata(&candidate)
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
            {
                return Some(candidate);
            }
        }
        #[cfg(not(unix))]
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// One detected secret: kind + location + value hash prefix only.
/// The value itself never leaves the extractor.
#[derive(Debug, Clone, PartialEq)]
pub struct JsSecret {
    pub kind: String,
    pub severity: String,
    pub line: usize,
    pub value_sha256_prefix: String,
}

#[derive(Debug, Default)]
pub struct JsExtraction {
    /// Absolute candidate URLs (pre-scope-filter).
    pub urls: Vec<String>,
    pub routes: Vec<String>,
    pub param_names: BTreeSet<String>,
    pub secrets: Vec<JsSecret>,
    pub sourcemaps: Vec<String>,
}

fn secret_hash(value: &str) -> String {
    crate::sha256_hex(value.as_bytes())[..12].to_string()
}

fn line_of(text: &str, byte_idx: usize) -> usize {
    text[..byte_idx.min(text.len())].matches('\n').count() + 1
}

/// Deterministic secret-pattern scan. Prefix-shaped tokens plus
/// generic key assignments with placeholder suppression.
pub fn scan_js_secrets(text: &str) -> Vec<JsSecret> {
    let mut out: Vec<JsSecret> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut push =
        |kind: &str, severity: &str, value: &str, idx: usize, out: &mut Vec<JsSecret>| {
            let hash = secret_hash(value);
            if seen.insert((kind.to_string(), hash.clone())) {
                out.push(JsSecret {
                    kind: kind.to_string(),
                    severity: severity.to_string(),
                    line: line_of(text, idx),
                    value_sha256_prefix: hash,
                });
            }
        };
    // Prefix-shaped tokens: (prefix, kind, severity, min suffix)
    const PREFIXES: &[(&str, &str, &str, usize)] = &[
        ("AKIA", "aws-access-key-id", "high", 16),
        ("ASIA", "aws-session-key-id", "high", 16),
        ("AIza", "google-api-key", "medium", 20),
        ("ghp_", "github-token", "high", 20),
        ("gho_", "github-token", "high", 20),
        ("github_pat_", "github-token", "high", 20),
        ("glpat-", "gitlab-token", "high", 15),
        ("xoxb-", "slack-token", "high", 10),
        ("xoxp-", "slack-token", "high", 10),
        ("xoxa-", "slack-token", "high", 10),
        ("sk_live_", "stripe-secret-key", "high", 16),
        ("rk_live_", "stripe-restricted-key", "high", 16),
        ("SG.", "sendgrid-key", "high", 20),
        ("npm_", "npm-token", "high", 20),
        ("-----BEGIN", "private-key-block", "high", 10),
    ];
    for (prefix, kind, severity, min_suffix) in PREFIXES {
        let mut start = 0;
        while let Some(pos) = text[start..].find(prefix) {
            let idx = start + pos;
            let rest = &text[idx + prefix.len()..];
            let take: usize = rest
                .chars()
                .take_while(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '+' | '=')
                })
                .map(|c| c.len_utf8())
                .sum();
            if *prefix == "-----BEGIN" {
                if rest[..rest.len().min(40)].contains("PRIVATE KEY") {
                    push(
                        kind,
                        severity,
                        &text[idx..idx + 40.min(text.len() - idx)],
                        idx,
                        &mut out,
                    );
                }
            } else if take >= *min_suffix {
                push(
                    kind,
                    severity,
                    &text[idx..idx + prefix.len() + take],
                    idx,
                    &mut out,
                );
            }
            start = idx + prefix.len();
        }
    }
    // JWT shape: eyJ....eyJ....signature
    let mut start = 0;
    while let Some(pos) = text[start..].find("eyJ") {
        let idx = start + pos;
        let token: String = text[idx..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() == 3 && parts[1].starts_with("eyJ") && token.len() >= 40 {
            push("jwt", "medium", &token, idx, &mut out);
        }
        start = idx + 3;
    }
    // Generic assignments: key-name (quoted or bare) :/= "value".
    const KEY_NAMES: &[&str] = &[
        "api_key",
        "apikey",
        "api-key",
        "client_secret",
        "access_key",
        "secret_key",
        "private_key",
        "auth_token",
        "access_token",
        "refresh_token",
        "password",
        "passwd",
        "secret",
    ];
    let lower = text.to_ascii_lowercase();
    for key in KEY_NAMES {
        let mut start = 0;
        while let Some(pos) = lower[start..].find(key) {
            let idx = start + pos;
            let after = &text[idx + key.len()..];
            let after_trim = after.trim_start_matches(['"', '\'', ' ', '\t']);
            if let Some(rest) = after_trim
                .strip_prefix(':')
                .or_else(|| after_trim.strip_prefix('='))
            {
                let rest = rest.trim_start();
                if let Some(quote) = rest
                    .chars()
                    .next()
                    .filter(|c| matches!(c, '"' | '\'' | '`'))
                {
                    let inner = &rest[quote.len_utf8()..];
                    if let Some(end) = inner.find(quote) {
                        let value = &inner[..end];
                        if is_plausible_secret_value(value) {
                            push(&format!("generic-{key}"), "medium", value, idx, &mut out);
                        }
                    }
                }
            }
            start = idx + key.len();
        }
    }
    out.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.kind.cmp(&b.kind)));
    out
}

fn is_plausible_secret_value(value: &str) -> bool {
    if value.len() < 12 || value.len() > 512 {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    const PLACEHOLDERS: &[&str] = &[
        "example",
        "placeholder",
        "your-",
        "your_",
        "changeme",
        "xxxx",
        "test",
        "dummy",
        "sample",
        "null",
        "undefined",
        "process.env",
        "${",
        "{{",
        "redacted",
        "insert",
        "todo",
    ];
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
        return false;
    }
    if value.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    // Require some entropy signal: mixed classes or long token.
    let classes = [
        value.chars().any(|c| c.is_ascii_lowercase()),
        value.chars().any(|c| c.is_ascii_uppercase()),
        value.chars().any(|c| c.is_ascii_digit()),
        value.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    classes >= 3 || value.len() >= 24
}

fn quoted_strings(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if matches!(c, '"' | '\'' | '`') {
            let quote = bytes[i];
            let mut j = i + 1;
            let mut value = String::new();
            while j < bytes.len() && j - i <= 4096 {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == quote {
                    break;
                }
                if quote != b'`' && bytes[j] == b'\n' {
                    break;
                }
                value.push(bytes[j] as char);
                j += 1;
            }
            if j < bytes.len() && bytes[j] == quote && value.len() >= 2 {
                // Template literal: keep the static prefix.
                let value = value.split("${").next().unwrap_or("").to_string();
                if value.len() >= 2 {
                    out.push(value);
                }
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    out
}

fn resolve_js_url(candidate: &str, base_url: &str) -> Option<String> {
    let candidate = candidate.trim();
    if candidate.is_empty()
        || candidate.starts_with("data:")
        || candidate.starts_with("blob:")
        || candidate.starts_with("mailto:")
        || candidate.starts_with("javascript:")
        || candidate.starts_with('#')
        || candidate.contains(char::is_whitespace)
        || candidate.contains('\\')
    {
        return None;
    }
    let parsed = parse_url(base_url).ok()?;
    let scheme = if parsed.https { "https" } else { "http" };
    let authority = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    if candidate.starts_with("http://") || candidate.starts_with("https://") {
        Some(candidate.to_string())
    } else if let Some(rest) = candidate.strip_prefix("//") {
        Some(format!("{scheme}://{rest}"))
    } else if candidate.starts_with('/') {
        Some(format!("{scheme}://{authority}{candidate}"))
    } else if candidate.contains('/')
        || candidate.contains('?')
        || candidate.ends_with(".js")
        || candidate.ends_with(".json")
        || candidate.ends_with(".map")
    {
        // Relative to the JS file's directory.
        let base_path = parsed.path_query.split('?').next().unwrap_or("/");
        let dir = base_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let rel = candidate.strip_prefix("./").unwrap_or(candidate);
        if rel.starts_with("../") {
            return None; // ambiguous; never guess upward
        }
        Some(format!("{scheme}://{authority}{dir}/{rel}"))
    } else {
        None
    }
}

const STATIC_ASSET_EXTS: &[&str] = &[
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
    ".mp4", ".webm", ".mp3", ".pdf", ".zip",
];

/// Rust JS extractor (DH-12): endpoints, routes, parameter names,
/// sourcemaps, secrets. Pure function over fetched bytes.
pub fn extract_js(text: &str, base_url: &str) -> JsExtraction {
    let mut extraction = JsExtraction {
        secrets: scan_js_secrets(text),
        ..JsExtraction::default()
    };
    // Sourcemap discovery (never fetched by default).
    for marker in ["sourceMappingURL=", "sourceURL="] {
        let mut start = 0;
        while let Some(pos) = text[start..].find(marker) {
            let idx = start + pos + marker.len();
            let value: String = text[idx..]
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '*' && *c != '"')
                .collect();
            if !value.is_empty() && !value.starts_with("data:") {
                if let Some(resolved) = resolve_js_url(&value, base_url) {
                    extraction.sourcemaps.push(strip_query_values(&resolved));
                }
            }
            start = idx;
        }
    }
    let mut urls: BTreeSet<String> = BTreeSet::new();
    let mut routes: BTreeSet<String> = BTreeSet::new();
    for candidate in quoted_strings(text) {
        let lower = candidate.to_ascii_lowercase();
        let path_part = lower.split('?').next().unwrap_or("");
        if STATIC_ASSET_EXTS.iter().any(|e| path_part.ends_with(e)) {
            continue;
        }
        let looks_like_route =
            candidate.starts_with('/') && (candidate.contains(':') || candidate.contains('{'));
        if looks_like_route && candidate.len() <= 300 {
            routes.insert(candidate.clone());
            continue;
        }
        let looks_like_url = candidate.starts_with("http://")
            || candidate.starts_with("https://")
            || candidate.starts_with("//")
            || candidate.starts_with('/')
            || candidate.starts_with("./")
            || lower.contains("/api/")
            || lower.starts_with("api/");
        if !looks_like_url {
            continue;
        }
        if let Some(resolved) = resolve_js_url(&candidate, base_url) {
            // Parameter names from query strings.
            if let Some((_, query)) = resolved.split_once('?') {
                for pair in query.split('&') {
                    let name = pair.split('=').next().unwrap_or("");
                    if !name.is_empty()
                        && name.len() <= 64
                        && name.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']')
                        })
                    {
                        extraction.param_names.insert(name.to_string());
                    }
                }
            }
            urls.insert(strip_query_values(&resolved));
        }
    }
    extraction.urls = urls.into_iter().collect();
    extraction.routes = routes.into_iter().collect();
    extraction.sourcemaps.sort();
    extraction.sourcemaps.dedup();
    extraction
}

/// Parse jsluice `urls` JSONL defensively (url + param name
/// fields). Query values stripped; scope filter is the caller's.
pub fn parse_jsluice_urls(bytes: &[u8], base_url: &str) -> (Vec<String>, BTreeSet<String>) {
    let (records, _malformed, _capped) = parse_jsonl(bytes, 50_000);
    let mut urls = Vec::new();
    let mut params = BTreeSet::new();
    for record in &records {
        if let Some(raw) = record.get("url").and_then(|v| v.as_str())
            && let Some(resolved) = resolve_js_url(raw, base_url)
        {
            urls.push(strip_query_values(&resolved));
        }
        for field in ["queryParams", "bodyParams", "query_params", "body_params"] {
            if let Some(items) = record.get(field).and_then(|v| v.as_array()) {
                for item in items {
                    if let Some(name) = item.as_str()
                        && !name.is_empty()
                        && name.len() <= 64
                    {
                        params.insert(name.to_string());
                    }
                }
            }
        }
    }
    (urls, params)
}

/// Parse jsluice `secrets` JSONL: kind/severity only, data values
/// hashed. Raw records (data/content) are dropped here and never
/// persisted (DH-12).
pub fn parse_jsluice_secrets(bytes: &[u8]) -> Vec<JsSecret> {
    let (records, _malformed, _capped) = parse_jsonl(bytes, 50_000);
    let mut out = Vec::new();
    for record in &records {
        let kind = clean_field(record.get("kind").or_else(|| record.get("type")), 80);
        if kind.is_empty() {
            continue;
        }
        let severity = clean_field(record.get("severity"), 16);
        let severity = if severity.is_empty() {
            "medium".to_string()
        } else {
            severity.to_ascii_lowercase()
        };
        // Hash the data payload without retaining it.
        let data_text = record
            .get("data")
            .map(|d| d.to_string())
            .unwrap_or_default();
        out.push(JsSecret {
            kind: format!("jsluice-{kind}"),
            severity,
            line: 0,
            value_sha256_prefix: secret_hash(&data_text),
        });
    }
    out
}

fn run_jsluice(
    settings: &ExternalSettings,
    js_bytes: &[u8],
    base_url: &str,
    ctx: &ToolContext,
) -> Option<(Vec<String>, BTreeSet<String>, Vec<JsSecret>)> {
    let binary = settings
        .jsluice_path
        .clone()
        .filter(|p| p.is_file())
        .or_else(|| find_executable("jsluice"))?;
    let temp = TempDir::new("jsluice").ok()?;
    let file = temp.0.join("input.js");
    std::fs::write(&file, js_bytes).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600));
    }
    let file_s = file.to_string_lossy().to_string();
    // Offline only: local file argument, never a URL (jsluice can
    // fetch remote files itself; that path is unreachable here).
    let urls_out = run_argv(
        &binary,
        &["urls", &file_s],
        Some(&temp.0),
        ctx.timeout.min(Duration::from_secs(120)),
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    )
    .ok()?;
    let secrets_out = run_argv(
        &binary,
        &["secrets", &file_s],
        Some(&temp.0),
        ctx.timeout.min(Duration::from_secs(120)),
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    )
    .ok()?;
    let (urls, params) = parse_jsluice_urls(&urls_out.stdout, base_url);
    let secrets = parse_jsluice_secrets(&secrets_out.stdout);
    Some((urls, params, secrets))
}

fn run_js(
    adapter: &Adapter,
    targets: &[String],
    use_jsluice: bool,
    ctx: &ToolContext,
) -> ToolOutcome {
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    let (generated, dropped, _truncated) = scope.generate_targets(targets, JS_MAX_TARGETS);
    if generated.is_empty() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "no in-scope JS targets after scope filtering",
        );
    }
    let rate = adapter.rate_capped_10(ctx);
    let mut pacer = Pacer::new(rate);
    let auth = adapter.settings.auth.as_deref();
    let mut files: Vec<Value> = Vec::new();
    let mut findings: Vec<Value> = Vec::new();
    let mut observations = obs::Observations::default();
    let mut total_endpoints = 0u64;
    let mut total_secrets = 0u64;
    let mut out_of_scope_endpoints = 0usize;
    let mut jsluice_used = false;
    let mut session_lost = false;
    for target in &generated {
        if ctx.cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return ToolOutcome::error(ErrorCode::Timeout, "js_analyze cancelled");
        }
        pacer.wait();
        let response = match typed_fetch(
            "GET",
            target,
            None,
            auth,
            Some(scope),
            ctx.timeout.min(Duration::from_secs(30)),
            JS_MAX_BODY,
        ) {
            Ok(r) => r,
            Err(e) => {
                files.push(json!({"url": strip_query_values(target), "error": clean_field(Some(&Value::String(e)), 200)}));
                continue;
            }
        };
        if auth.is_some()
            && crate::auth::session_lost_heuristic(
                response.status,
                response.header("location").unwrap_or(""),
                "",
                target,
            )
        {
            session_lost = true;
        }
        if response.status != 200 {
            let redirect = response
                .header("location")
                .filter(|loc| scope.verdict(loc).allowed())
                .map(strip_query_values)
                .unwrap_or_default();
            files.push(json!({
                "url": strip_query_values(target), "status": response.status,
                "redirect_target": redirect,
                "note": "redirects are not followed; re-run against the in-scope target URL",
            }));
            continue;
        }
        if response.body.contains(&0) {
            files.push(json!({
                "url": strip_query_values(target), "status": response.status,
                "note": "binary body skipped (not JavaScript text)",
            }));
            continue;
        }
        let text = String::from_utf8_lossy(&response.body).to_string();
        let mut extraction = extract_js(&text, target);
        if use_jsluice
            && let Some((urls, params, secrets)) =
                run_jsluice(&adapter.settings, &response.body, target, ctx)
        {
            jsluice_used = true;
            for url in urls {
                if !extraction.urls.contains(&url) {
                    extraction.urls.push(url);
                }
            }
            extraction.param_names.extend(params);
            for secret in secrets {
                if !extraction
                    .secrets
                    .iter()
                    .any(|s| s.value_sha256_prefix == secret.value_sha256_prefix)
                {
                    extraction.secrets.push(secret);
                }
            }
        }
        // Scope post-filter discovered endpoints (exclusions win).
        let mut kept_endpoints: Vec<String> = Vec::new();
        for url in &extraction.urls {
            if scope.verdict(url).allowed() {
                kept_endpoints.push(url.clone());
            } else {
                out_of_scope_endpoints += 1;
            }
        }
        kept_endpoints.sort();
        kept_endpoints.dedup();
        total_endpoints += kept_endpoints.len() as u64;
        total_secrets += extraction.secrets.len() as u64;
        // Graph: JS file endpoint + discovered endpoints/params +
        // secrets coverage signal (precise class for this tool).
        if let Some(js_asset) = obs::observe_endpoint(
            &mut observations,
            target,
            json!({"source": "js_analyze", "status": response.status, "bytes": response.body.len()}),
        ) {
            observations.coverage.push(obs::CoverageSignal {
                asset: js_asset,
                vuln_class: "secrets".into(),
                finding: !extraction.secrets.is_empty(),
            });
        }
        for url in &kept_endpoints {
            obs::observe_endpoint(
                &mut observations,
                url,
                json!({"source": "js_analyze", "discovered_in": strip_query_values(target)}),
            );
        }
        // Findings aggregated by kind per file; values never shown.
        let mut by_kind: BTreeMap<String, (String, u64, Vec<usize>, Vec<String>)> = BTreeMap::new();
        for secret in &extraction.secrets {
            let entry = by_kind.entry(secret.kind.clone()).or_insert((
                secret.severity.clone(),
                0,
                Vec::new(),
                Vec::new(),
            ));
            entry.1 += 1;
            if secret.line > 0 {
                entry.2.push(secret.line);
            }
            entry.3.push(secret.value_sha256_prefix.clone());
        }
        for (kind, (severity, count, lines, hashes)) in &by_kind {
            let mut f = finding(
                &format!(
                    "Possible secret in client-side JS ({kind} x{count}): {}",
                    strip_query_values(target)
                ),
                severity,
                &strip_query_values(target),
                "low",
                "JS secret pattern matched locally; value redacted pre-persist (hash only), validity not checked",
            );
            if let Some(obj) = f.as_object_mut() {
                obj.insert(
                    "validation".into(),
                    json!({"class": "secrets", "kind": kind, "count": count, "lines": lines, "value_sha256_prefixes": hashes}),
                );
            }
            findings.push(f);
        }
        files.push(json!({
            "url": strip_query_values(target),
            "status": response.status,
            "bytes": response.body.len(),
            "truncated": response.truncated,
            "endpoints": kept_endpoints.iter().take(40).collect::<Vec<_>>(),
            "endpoint_count": kept_endpoints.len(),
            "routes": extraction.routes.iter().take(20).collect::<Vec<_>>(),
            "param_names": extraction.param_names.iter().take(40).collect::<Vec<_>>(),
            "sourcemaps": extraction.sourcemaps.iter().take(10).collect::<Vec<_>>(),
            "pattern_matches": extraction.secrets.iter().take(20).map(|s| json!({
                "kind": s.kind, "severity": s.severity, "line": s.line,
                "value_sha256_prefix": s.value_sha256_prefix,
            })).collect::<Vec<_>>(),
            "secret_count": extraction.secrets.len(),
        }));
    }
    let total_files = files.len() as u64;
    let handoff: Vec<String> = files
        .iter()
        .flat_map(|f| {
            f["endpoints"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|u| u.as_str().map(|s| s.to_string()))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        })
        .take(50)
        .collect();
    let data = cap_data(
        json!({
            "files": files,
            "findings": findings.iter().take(10).collect::<Vec<_>>(),
            "handoff_targets": handoff,
            "jsluice": if jsluice_used { json!({"used": true}) } else { jsluice_status(&adapter.settings) },
            "counts_detail": {
                "files": total_files,
                "endpoints_in_scope": total_endpoints,
                "pattern_matches": total_secrets,
                "out_of_scope_endpoints": out_of_scope_endpoints,
                "dropped_targets": dropped,
            },
            "note": "secret values are hashed, never stored or shown; sourcemaps discovered, not fetched; endpoints are static-analysis candidates",
        }),
        1200,
        &["files", "findings", "handoff_targets"],
    );
    // Evidence = sanitized extraction summary (same shape as the
    // envelope data); fetched JS bodies are never persisted.
    let evidence = serde_json::to_vec(&data).unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!(
            "js_analyze: {total_files} file(s), {total_endpoints} in-scope endpoint(s), {total_secrets} secret pattern(s) (redacted)"
        ),
        data,
        Counts::new(total_endpoints + total_files, total_files),
        evidence,
    );
    outcome.observations = observations;
    outcome.contains_secret_patterns = total_secrets > 0;
    if adapter.settings.auth.is_some() {
        add_auth_disclosure(&mut outcome, adapter, Some(session_lost));
    }
    outcome
}

// ------------------------------------------------------------ param_discover

/// Built-in candidate parameter names (deterministic data table,
/// DH-13). Credential-naming candidates are excluded at probe
/// time; an operator wordlist (`tools.param_wordlist`) replaces
/// this table. Never downloaded.
pub const PARAM_CANDIDATES: &[&str] = &[
    "id",
    "user_id",
    "uid",
    "account",
    "account_id",
    "customer_id",
    "order_id",
    "product_id",
    "item_id",
    "page",
    "p",
    "limit",
    "offset",
    "per_page",
    "size",
    "count",
    "sort",
    "order",
    "orderby",
    "filter",
    "search",
    "q",
    "query",
    "keyword",
    "term",
    "name",
    "username",
    "user",
    "email",
    "type",
    "category",
    "cat",
    "tag",
    "status",
    "state",
    "action",
    "mode",
    "view",
    "format",
    "output",
    "lang",
    "locale",
    "currency",
    "country",
    "region",
    "city",
    "date",
    "from",
    "to",
    "start",
    "end",
    "year",
    "month",
    "day",
    "version",
    "v",
    "api_version",
    "debug",
    "test",
    "admin",
    "role",
    "group",
    "level",
    "permission",
    "redirect",
    "redirect_uri",
    "return",
    "return_url",
    "next",
    "url",
    "uri",
    "link",
    "href",
    "callback",
    "jsonp",
    "file",
    "filename",
    "path",
    "dir",
    "directory",
    "folder",
    "template",
    "theme",
    "layout",
    "include",
    "page_id",
    "post_id",
    "article_id",
    "doc_id",
    "document_id",
    "invoice_id",
    "ticket_id",
    "project_id",
    "team_id",
    "org_id",
    "company_id",
    "store_id",
    "shop_id",
    "cart_id",
    "session_id",
    "ref",
    "referrer",
    "source",
    "campaign",
    "medium",
    "channel",
    "code",
    "key",
    "hash",
    "signature",
    "nonce",
    "timestamp",
    "price",
    "amount",
    "total",
    "quantity",
    "qty",
    "discount",
    "coupon",
    "promo",
    "address",
    "zip",
    "phone",
    "title",
    "description",
    "content",
    "body",
    "message",
    "comment",
    "text",
    "value",
    "data",
    "input",
    "field",
    "option",
    "setting",
    "config",
    "enabled",
    "active",
    "visible",
    "public",
    "private",
    "internal",
    "preview",
    "draft",
    "published",
    "archived",
    "deleted",
    "all",
    "full",
    "detail",
    "details",
    "expand",
    "fields",
    "include_fields",
    "embed",
    "width",
    "height",
    "quality",
    "resize",
    "crop",
    "download",
    "export",
    "import",
    "upload",
    "print",
    "pdf",
    "tab",
    "section",
    "step",
    "stage",
    "phase",
    "method",
    "event",
    "object",
    "resource",
    "entity",
    "model",
    "controller",
    "module",
    "service",
    "endpoint",
    "route",
    "slug",
    "permalink",
    "alias",
];

const PARAM_BATCH: usize = 16;
const PARAM_MAX_REQUESTS: u64 = 250;
const PARAM_MAX_CANDIDATES: usize = 1024;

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

fn valid_param_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']'))
}

/// Volume estimate shown in the approval prompt (DH-13): exact
/// baseline+batch count, bisect worst case disclosed, hard cap.
pub fn param_volume_estimate(candidates: usize, rate_cap: u64) -> Value {
    let batches = candidates.div_ceil(PARAM_BATCH) as u64;
    let baseline = 3u64;
    let bisect_worst = batches * 5;
    json!({
        "candidates": candidates,
        "batch_size": PARAM_BATCH,
        "baseline_requests": baseline,
        "batch_requests": batches,
        "bisect_worst_case_requests": bisect_worst,
        "estimated_requests_typical": baseline + batches,
        "hard_request_cap": PARAM_MAX_REQUESTS,
        "rate_cap_per_second": rate_cap.clamp(1, 10),
        "note": "bisect runs only for batches whose response differs from baseline; execution stops at the hard cap with partial results disclosed",
    })
}

fn load_param_candidates(settings: &ExternalSettings) -> Result<(Vec<String>, Value), ToolError> {
    match &settings.param_wordlist {
        None => {
            let candidates: Vec<String> = PARAM_CANDIDATES
                .iter()
                .map(|s| s.to_string())
                .filter(|n| !credential_param(n))
                .collect();
            Ok((candidates, json!({"source": "built-in candidate table"})))
        }
        Some(path) => {
            let bytes = std::fs::read(path).map_err(|e| {
                ToolError::validation(format!(
                    "cannot read tools.param_wordlist {}: {e}",
                    path.display()
                ))
            })?;
            if bytes.len() > 1024 * 1024 {
                return Err(ToolError::validation("param wordlist capped at 1 MiB"));
            }
            let text = String::from_utf8_lossy(&bytes);
            let mut candidates: Vec<String> = Vec::new();
            for line in text.lines() {
                let name = line.trim().to_string();
                if name.is_empty() || name.starts_with('#') {
                    continue;
                }
                if !valid_param_name(&name) {
                    return Err(ToolError::validation(format!(
                        "param wordlist entry '{}' is not a valid parameter name",
                        crate::compact_summary(&name)
                    )));
                }
                if credential_param(&name) {
                    continue;
                }
                if !candidates.contains(&name) {
                    candidates.push(name);
                }
                if candidates.len() > PARAM_MAX_CANDIDATES {
                    return Err(ToolError::validation(format!(
                        "param candidates capped at {PARAM_MAX_CANDIDATES}"
                    )));
                }
            }
            if candidates.is_empty() {
                return Err(ToolError::validation(
                    "param wordlist has no usable entries",
                ));
            }
            let disclosure = json!({
                "source": "operator wordlist",
                "name": path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                "entries": candidates.len(),
                "sha256": crate::sha256_hex(&bytes),
            });
            Ok((candidates, disclosure))
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ParamArgs {
    target: String,
    #[serde(default = "get_method")]
    method: String,
    #[serde(default)]
    revalidate: bool,
}
fn get_method() -> String {
    "GET".into()
}

pub struct ParamDiscover(pub(crate) Adapter);
impl Tool for ParamDiscover {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "param_discover",
            description: "Hidden parameter discovery via typed differential probe (GET network-active; POST intrusive; volume estimate in approval).",
            parameters: json!({"type":"object","properties":{
                "target":{"type":"string"},
                "method":{"type":"string","enum":["GET","POST"],"default":"GET"},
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
        let a: ParamArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let method = a.method.to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST") {
            return Err(ToolError::validation(
                "method must be GET (network-active) or POST (intrusive profile)",
            ));
        }
        let target = validate_target(&a.target)?;
        if !target.contains("://") {
            return Err(ToolError::validation(
                "param target must be an explicit http(s) URL",
            ));
        }
        let adapter = self.0.clone();
        // Operator wordlist read at prepare (bounded) so the volume
        // estimate is part of what the operator approves.
        let (candidates, wordlist_disclosure) = load_param_candidates(&adapter.settings)?;
        let rate_cap = adapter.settings.rate_per_second.clamp(1, 10);
        let volume = param_volume_estimate(candidates.len(), rate_cap);
        let risk = if method == "POST" {
            RiskClass::Intrusive
        } else {
            RiskClass::NetworkActive
        };
        let normalized = with_auth_label(
            &adapter,
            json!({
                "target": strip_query_values(&target),
                "method": method,
                "wordlist": wordlist_disclosure,
                "volume_estimate": volume,
                "revalidate": a.revalidate,
            }),
        );
        let mut cache_extra = vec!["param-discover@1".into()];
        cache_extra.extend(adapter.auth_cache_extra());
        let auth = adapter.auth_binding(std::slice::from_ref(&target));
        let revalidate = a.revalidate;
        Ok(PreparedCall {
            tool: "param_discover".into(),
            risk_class: risk,
            target: Some(format!(
                "{} {method} param discovery ({} candidates)",
                strip_query_values(&target),
                candidates.len()
            )),
            canonical_args: normalized.to_string(),
            normalized_args: normalized.clone(),
            args_redacted: normalized,
            scope_check: ScopeCheck::Network(target.clone()),
            cache_extra,
            revalidate,
            auth,
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| {
                run_param(&adapter, &target, &method, &candidates, ctx)
            }),
        })
    }
}

#[derive(Clone, PartialEq)]
struct Signature {
    status: u64,
    len: usize,
    words: usize,
    reflected: bool,
}

fn signature(resp: &FetchResponse, marker: &str) -> Signature {
    let text = String::from_utf8_lossy(&resp.body);
    Signature {
        status: resp.status,
        len: resp.body.len(),
        words: text.split_whitespace().count(),
        reflected: !marker.is_empty() && text.contains(marker),
    }
}

fn signature_differs(a: &Signature, b: &Signature, dynamic: bool) -> bool {
    if a.status != b.status || a.reflected != b.reflected {
        return true;
    }
    let len_threshold = if dynamic { (b.len / 5).max(256) } else { 32 };
    a.len.abs_diff(b.len) > len_threshold || (!dynamic && a.words.abs_diff(b.words) > 4)
}

struct ParamProbe<'a> {
    adapter: &'a Adapter,
    scope: &'a crate::scope::NetworkScope,
    target: String,
    method: String,
    pacer: Pacer,
    requests: u64,
    cap_hit: bool,
    session_lost: bool,
    deadline: Instant,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ParamProbe<'_> {
    fn request(&mut self, params: &[String], marker: &str) -> Result<Signature, String> {
        if self.requests >= PARAM_MAX_REQUESTS {
            self.cap_hit = true;
            return Err("request cap reached".into());
        }
        if self.cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("cancelled".into());
        }
        if Instant::now() > self.deadline {
            return Err("timeout".into());
        }
        self.pacer.wait();
        self.requests += 1;
        let pairs: Vec<String> = params.iter().map(|p| format!("{p}={marker}")).collect();
        let (url, body) = if self.method == "POST" {
            (self.target.clone(), Some(pairs.join("&")))
        } else if pairs.is_empty() {
            (self.target.clone(), None)
        } else {
            let sep = if self.target.contains('?') { "&" } else { "?" };
            (format!("{}{sep}{}", self.target, pairs.join("&")), None)
        };
        let resp = typed_fetch(
            &self.method,
            &url,
            body.as_deref(),
            self.adapter.settings.auth.as_deref(),
            Some(self.scope),
            Duration::from_secs(15),
            512 * 1024,
        )?;
        if self.adapter.settings.auth.is_some()
            && crate::auth::session_lost_heuristic(
                resp.status,
                resp.header("location").unwrap_or(""),
                "",
                &self.target,
            )
        {
            self.session_lost = true;
        }
        Ok(signature(&resp, marker))
    }

    /// Bisect a differing batch down to individual parameters.
    fn isolate(
        &mut self,
        batch: &[String],
        baseline: &Signature,
        dynamic: bool,
        marker: &str,
        found: &mut Vec<(String, Signature)>,
    ) {
        if batch.len() == 1 {
            // Confirm with a fresh marker value.
            let confirm_marker = format!("{marker}c");
            if let Ok(sig) = self.request(batch, &confirm_marker)
                && signature_differs(&sig, baseline, dynamic)
            {
                found.push((batch[0].clone(), sig));
            }
            return;
        }
        let mid = batch.len() / 2;
        for half in [&batch[..mid], &batch[mid..]] {
            match self.request(half, marker) {
                Ok(sig) if signature_differs(&sig, baseline, dynamic) => {
                    self.isolate(half, baseline, dynamic, marker, found);
                }
                Ok(_) => {}
                Err(_) => return,
            }
        }
    }
}

fn run_param(
    adapter: &Adapter,
    target: &str,
    method: &str,
    candidates: &[String],
    ctx: &ToolContext,
) -> ToolOutcome {
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(target).allowed() {
        return ToolOutcome::error(ErrorCode::Scope, "param target is out of scope or excluded");
    }
    let rate = adapter.rate_capped_10(ctx);
    let mut probe = ParamProbe {
        adapter,
        scope,
        target: target.to_string(),
        method: method.to_string(),
        pacer: Pacer::new(rate),
        requests: 0,
        cap_hit: false,
        session_lost: false,
        deadline: Instant::now() + ctx.timeout,
        cancel: ctx.cancel.clone(),
    };
    // Calibration: two baselines + one random-name control
    // (soft-404 / catch-all calibration, DH-13).
    let baseline1 = match probe.request(&[], "") {
        Ok(s) => s,
        Err(e) => {
            return ToolOutcome::error(
                ErrorCode::ToolFailed,
                format!("param baseline request failed: {e}"),
            );
        }
    };
    let baseline2 = match probe.request(&[], "") {
        Ok(s) => s,
        Err(e) => {
            return ToolOutcome::error(
                ErrorCode::ToolFailed,
                format!("param baseline request failed: {e}"),
            );
        }
    };
    let control_marker = "rsx9zcontrol";
    let control = probe
        .request(&["rsxnonexistentparam".to_string()], control_marker)
        .unwrap_or_else(|_| baseline1.clone());
    let dynamic = baseline1.status != baseline2.status
        || baseline1.len.abs_diff(baseline2.len) > (baseline1.len / 10).max(64);
    // If the random control already differs, the endpoint reacts to
    // any parameter: use the control as baseline (catch-all).
    let baseline = if signature_differs(&control, &baseline1, dynamic) && !control.reflected {
        control.clone()
    } else {
        baseline1.clone()
    };
    let mut found: Vec<(String, Signature)> = Vec::new();
    let mut batches_tested = 0u64;
    for (idx, batch) in candidates.chunks(PARAM_BATCH).enumerate() {
        if probe.cap_hit {
            break;
        }
        let marker = format!("rsx9z{idx}");
        batches_tested += 1;
        match probe.request(batch, &marker) {
            Ok(sig) if signature_differs(&sig, &baseline, dynamic) => {
                probe.isolate(batch, &baseline, dynamic, &marker, &mut found);
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found.dedup_by(|a, b| a.0 == b.0);
    let mut observations = obs::Observations::default();
    let base_url = strip_query_values(target);
    if let Some(endpoint) = obs::observe_endpoint(
        &mut observations,
        target,
        json!({"source": "param_discover", "method": method}),
    ) {
        for (name, sig) in &found {
            let param = obs::parameter_asset(&endpoint, name);
            observations.asset(
                param.clone(),
                Some(endpoint.clone()),
                json!({
                    "name": name, "discovered": true, "method": method,
                    "reflected": sig.reflected, "status": sig.status,
                }),
            );
            observations.edge(endpoint.clone(), param, "has-parameter");
        }
    }
    let discovered: Vec<Value> = found
        .iter()
        .map(|(name, sig)| {
            json!({
                "name": name,
                "status": sig.status,
                "length": sig.len,
                "baseline_length": baseline.len,
                "reflected": sig.reflected,
                "confidence": if sig.reflected { "high (marker reflected)" } else { "medium (response differential)" },
            })
        })
        .collect();
    let total = discovered.len() as u64;
    let handoff = if found.is_empty() {
        Vec::new()
    } else {
        let sep = if base_url.contains('?') { "&" } else { "?" };
        vec![format!(
            "{base_url}{sep}{}",
            found
                .iter()
                .map(|(n, _)| format!("{n}=test"))
                .collect::<Vec<_>>()
                .join("&")
        )]
    };
    let data = cap_data(
        json!({
            "target": base_url,
            "method": method,
            "discovered_params": discovered,
            "handoff_targets": handoff,
            "volume_estimate": param_volume_estimate(candidates.len(), rate),
            "counts_detail": {
                "candidates": candidates.len(),
                "batches_tested": batches_tested,
                "requests_sent": probe.requests,
                "request_cap_hit": probe.cap_hit,
                "dynamic_baseline": dynamic,
                "baseline_status": baseline.status,
                "baseline_length": baseline.len,
            },
            "note": "differential discovery only (canary values, no payloads); reflected params are XSS surface candidates, not findings; credential-naming candidates are never probed",
        }),
        850,
        &["discovered_params", "handoff_targets"],
    );
    let evidence = serde_json::to_vec(&data).unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!(
            "param_discover: {total} hidden parameter(s) on {} ({method}, {} requests{})",
            base_url,
            probe.requests,
            if probe.cap_hit {
                ", cap hit: partial"
            } else {
                ""
            }
        ),
        data,
        Counts::new(total, total),
        evidence,
    );
    outcome.observations = observations;
    if probe.cap_hit {
        outcome.warnings.push(format!(
            "param discovery hit the {PARAM_MAX_REQUESTS}-request hard cap; results are partial"
        ));
    }
    if dynamic {
        outcome.warnings.push(
            "dynamic baseline detected; differential threshold widened, confidence reduced".into(),
        );
    }
    if adapter.settings.auth.is_some() {
        add_auth_disclosure(&mut outcome, adapter, Some(probe.session_lost));
    }
    outcome
}

/// Register Wave D deep-recon adapters.
pub fn register_deep_recon(registry: &mut crate::Registry, settings: &ExternalSettings) {
    registry.register(Box::new(ArchiveUrls(Adapter::new(
        "archive_urls",
        settings,
    ))));
    registry.register(Box::new(CertMining(Adapter::new("cert_mining", settings))));
    registry.register(Box::new(DnsResolve(Adapter::new("dns_resolve", settings))));
    registry.register(Box::new(JsAnalyze(Adapter::new("js_analyze", settings))));
    registry.register(Box::new(ParamDiscover(Adapter::new(
        "param_discover",
        settings,
    ))));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ApprovalDecision, ApprovalHandler, GateConfig, MemoryAuditSink};
    use crate::scope::NetworkScope;
    use crate::{PolicyGate, Registry};
    use std::path::Path;

    fn scope() -> NetworkScope {
        NetworkScope::parse(
            "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\",\"127.0.0.1:8080\"]\nexclusions=[\"admin.example.com\"]\nrate_limit_per_target_per_minute=600\n",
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
    fn archive_parser_golden_post_filter_and_secrecy() {
        let out = parse_archive(&fixture("gau", "urls.jsonl"), &scope()).unwrap();
        // search (deduped by param names: lang+q, page+q = 2),
        // api users, about = 4; admin excluded, evil out.
        assert_eq!(out.counts.total, 4, "{}", out.data);
        assert_eq!(out.data["counts_detail"]["parameterized_endpoints"], 3);
        assert_eq!(out.data["counts_detail"]["out_of_scope_results"], 2);
        let data = out.data.to_string();
        let raw = String::from_utf8_lossy(&out.raw).to_string();
        for secret in [
            "synthetic-query-value",
            "synthetic-token-value",
            "admin.example.com",
            "evil.other.com",
        ] {
            assert!(!data.contains(secret), "envelope leaks {secret}");
            assert!(!raw.contains(secret), "evidence leaks {secret}");
        }
        assert!(data.len() <= 1200 * 4 + 512, "{}", data.len());
        // Pre-cap observations: 150 endpoints observed, envelope capped.
        let mut big = String::new();
        for i in 0..150 {
            big.push_str(&format!(
                "{{\"url\":\"https://www.example.com/p{i}?id={i}\"}}\n"
            ));
        }
        let out = parse_archive(big.as_bytes(), &scope()).unwrap();
        let observed_endpoints = out
            .observations
            .assets
            .iter()
            .filter(|a| a.asset.kind == "endpoint")
            .count();
        assert_eq!(observed_endpoints, 150, "pre-cap graph observations");
        assert!(out.data.to_string().len() <= 1200 * 4 + 512);
        // Malformed-only input parse-fails, never fabricates.
        assert!(parse_archive(b"garbage\nmore garbage\n", &scope()).is_err());
    }

    #[test]
    fn cert_parser_golden_wildcard_and_exclusions() {
        let out = parse_crtsh(&fixture("crtsh", "certs.json"), "example.com", &scope()).unwrap();
        // www, api, dev kept; admin excluded, evil out, wildcard disclosed.
        assert_eq!(out.counts.total, 3, "{}", out.data);
        assert_eq!(out.data["counts_detail"]["wildcards"], 1);
        assert_eq!(out.data["counts_detail"]["out_of_scope_names"], 2);
        let data = out.data.to_string();
        assert!(data.contains("*.example.com"), "{data}");
        assert!(!data.contains("admin.example.com"), "{data}");
        assert!(parse_crtsh(b"not json", "example.com", &scope()).is_err());
    }

    #[test]
    fn dns_parser_takeover_candidates_and_coverage() {
        let requested: Vec<String> = [
            "www.example.com",
            "old.example.com",
            "cdn.example.com",
            "gone.example.com",
            "missing.example.com",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let out = parse_dnsx(&fixture("dnsx", "records.jsonl"), &scope(), &requested).unwrap();
        // www, old, cdn, gone kept; admin excluded, evil out.
        assert_eq!(out.counts.total, 4, "{}", out.data);
        assert_eq!(out.data["counts_detail"]["takeover_candidates"], 1);
        assert_eq!(out.data["counts_detail"]["unresolved_requested"], 1);
        let data = out.data.to_string();
        assert!(data.contains("old.example.com"), "{data}");
        assert!(data.contains("Heroku"), "{data}");
        assert!(!data.contains("admin.example.com"), "{data}");
        // Coverage: old = finding, www/cdn = tested-clean, gone = none.
        let signals: Vec<(&str, bool)> = out
            .observations
            .coverage
            .iter()
            .map(|c| (c.asset.canonical.as_str(), c.finding))
            .collect();
        assert!(signals.contains(&("old.example.com", true)), "{signals:?}");
        assert!(signals.contains(&("www.example.com", false)), "{signals:?}");
        assert!(!signals.iter().any(|(h, _)| *h == "gone.example.com"));
        assert!(
            out.data["findings"]
                .as_array()
                .is_some_and(|f| f.len() == 1)
        );
        // Fingerprint table sanity.
        assert_eq!(takeover_provider("x.github.io"), Some("GitHub Pages"));
        assert_eq!(takeover_provider("example.com"), None);
    }

    #[test]
    fn js_extractor_endpoints_secrets_redacted() {
        let js = r#"
            const api = "/api/v1/users?id=1&debug=true";
            fetch(`https://api.example.com/v2/orders/${id}`);
            const route = "/users/:id/settings";
            const img = "/static/logo.png";
            const key = "AKIAIOSFODNN7EXAMPLE";
            const cfg = { api_key: "syntheticApiKeyValue123456", mode: "prod" };
            const placeholder = { secret: "your-secret-here-example" };
            //# sourceMappingURL=app.js.map
        "#;
        let extraction = extract_js(js, "https://www.example.com/static/app.js");
        assert!(
            extraction
                .urls
                .iter()
                .any(|u| u == "https://www.example.com/api/v1/users?debug&id"),
            "{:?}",
            extraction.urls
        );
        assert!(extraction.routes.iter().any(|r| r.contains(":id")));
        assert!(extraction.param_names.contains("id"));
        assert_eq!(extraction.sourcemaps.len(), 1);
        let kinds: Vec<&str> = extraction.secrets.iter().map(|s| s.kind.as_str()).collect();
        assert!(kinds.contains(&"aws-access-key-id"), "{kinds:?}");
        assert!(kinds.contains(&"generic-api_key"), "{kinds:?}");
        // Placeholder suppressed; values never in the extraction.
        let debug = format!("{:?}", extraction.secrets);
        assert!(!debug.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!debug.contains("syntheticApiKeyValue123456"));
        assert!(!debug.contains("your-secret"));
    }

    #[test]
    fn jsluice_parsers_drop_secret_values() {
        let (urls, params) = parse_jsluice_urls(
            &fixture("jsluice", "urls.jsonl"),
            "https://www.example.com/app.js",
        );
        assert!(
            urls.iter().any(|u| u.contains("/api/v2/orders?order_id")),
            "{urls:?}"
        );
        assert!(params.contains("coupon"));
        assert!(
            !urls.iter().any(|u| u.contains("99")),
            "query values stripped"
        );
        let secrets = parse_jsluice_secrets(&fixture("jsluice", "secrets.jsonl"));
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].kind, "jsluice-aws");
        let debug = format!("{secrets:?}");
        assert!(!debug.contains("synthetic-secret-value-0001"));
        assert!(!debug.contains("AKIA"));
    }

    #[test]
    fn param_volume_and_credential_exclusion() {
        let volume = param_volume_estimate(180, 10);
        assert_eq!(volume["batch_requests"], 12);
        assert_eq!(volume["estimated_requests_typical"], 15);
        assert!(credential_param("password"));
        assert!(credential_param("api_key"));
        assert!(!credential_param("debug"));
        let (candidates, _) = load_param_candidates(&ExternalSettings::default()).unwrap();
        assert!(candidates.len() > 100);
        assert!(!candidates.iter().any(|c| credential_param(c)));
    }

    #[test]
    fn ffuf_vhost_parser_baseline_and_exclusions() {
        let mut lines = String::new();
        // 6 identical wildcard-baseline answers + 1 real vhost +
        // 1 excluded candidate.
        for label in ["a1", "a2", "a3", "a4", "a5", "a6"] {
            lines.push_str(&format!(
                "{{\"input\":{{\"FUZZ\":\"{label}\"}},\"status\":200,\"length\":100,\"words\":10,\"lines\":5,\"url\":\"http://127.0.0.1:8080/\"}}\n"
            ));
        }
        lines.push_str("{\"input\":{\"FUZZ\":\"dev\"},\"status\":200,\"length\":999,\"words\":50,\"lines\":20,\"url\":\"http://127.0.0.1:8080/\"}\n");
        lines.push_str("{\"input\":{\"FUZZ\":\"admin\"},\"status\":200,\"length\":999,\"words\":50,\"lines\":20,\"url\":\"http://127.0.0.1:8080/\"}\n");
        let out =
            crate::wave_b::parse_ffuf_vhost(lines.as_bytes(), &scope(), "example.com").unwrap();
        assert_eq!(out.counts.total, 7, "{}", out.data);
        assert_eq!(out.data["counts_detail"]["wildcard_baseline_suspects"], 6);
        assert_eq!(out.data["counts_detail"]["out_of_scope_results"], 1);
        let data = out.data.to_string();
        assert!(data.contains("dev.example.com"), "{data}");
        assert!(!data.contains("admin.example.com"), "{data}");
        // Handoff excludes baseline suspects.
        assert_eq!(out.data["handoff_targets"], json!(["dev.example.com"]));
    }

    #[test]
    fn katana_jsluice_endpoints_extracted_and_filtered() {
        let lab = NetworkScope::parse("name=\"dvwa\"\nallowlist=[\"127.0.0.1:8080\"]\n").unwrap();
        let record = "{\"endpoint\":\"http://127.0.0.1:8080/app.js\",\"status_code\":200,\"jsluice\":[{\"url\":\"/api/hidden?x=synthetic\",\"secret\":\"synthetic-secret-value\"},{\"url\":\"https://evil.other.com/x\"}]}\n";
        let out = crate::wave_a::parse_katana(record.as_bytes(), &lab).unwrap();
        assert_eq!(out.counts.total, 2, "{}", out.data);
        let data = out.data.to_string();
        assert!(data.contains("/api/hidden"), "{data}");
        assert!(!data.contains("synthetic"), "{data}");
        assert!(!data.contains("evil.other.com"), "{data}");
    }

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

    fn gate_with(settings: &ExternalSettings, root: &Path) -> PolicyGate {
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
                scope: Some(scope()),
                require_scope_for_network_active: true,
                default_timeout: Duration::from_secs(120),
                max_timeout: Duration::from_secs(900),
                capture_cap_bytes: 16 * 1024 * 1024,
                rate_limit_per_target_per_minute: 6000,
                rate_limit_global_per_minute: 60000,
                session_id: "sess_test".into(),
                preapproved_classes: vec![],
            },
            Box::new(MemoryAuditSink::default()),
            Box::new(MemoryAuditSink::default()),
        )
    }

    #[cfg(unix)]
    fn fake_binary(dir: &Path, name: &str, version: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ] || [ \"$1\" = \"-version\" ] || [ \"$1\" = \"-V\" ]; then echo \"{name} version {version}\"; exit 0; fi\necho \"$@\" >> \"{}/argv.log\"\n{body}\n",
            dir.display()
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn fake_gau_dnsx_argv_policy_and_gate_flow() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = ExternalSettings::default();
        let gau_fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gau/urls.jsonl");
        let path = fake_binary(
            dir.path(),
            "gau",
            "2.2.4",
            &format!("cat \"{}\"", gau_fixture.display()),
        );
        settings.binary_paths.insert("archive_urls".into(), path);
        let dnsx_fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dnsx/records.jsonl");
        let path = fake_binary(
            dir.path(),
            "dnsx",
            "1.3.1",
            &format!("cat \"{}\"", dnsx_fixture.display()),
        );
        settings.binary_paths.insert("dns_resolve".into(), path);

        let registry = crate::registry::phase5_registry(&settings);
        for tool in [
            "archive_urls",
            "cert_mining",
            "dns_resolve",
            "js_analyze",
            "param_discover",
        ] {
            assert!(
                registry.available_names().contains(&tool),
                "{tool} available"
            );
        }

        let mut gate = gate_with(&settings, dir.path());
        // Approval denied => blocked, zero execution.
        let out = gate.process("archive_urls", r#"{"domain":"example.com"}"#, &mut Deny, 0);
        assert_eq!(out.envelope.error_code, Some(ErrorCode::ApprovalDenied));
        // Excluded domain blocked by scope before execution.
        let out = gate.process(
            "archive_urls",
            r#"{"domain":"admin.example.com"}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Scope));
        // Provider allowlist + record-type allowlist validation.
        for (tool, args) in [
            (
                "archive_urls",
                r#"{"domain":"example.com","providers":["evil"]}"#,
            ),
            ("archive_urls", r#"{"domain":"https://example.com"}"#),
            (
                "dns_resolve",
                r#"{"targets":["www.example.com"],"record_types":["axfr"]}"#,
            ),
            ("dns_resolve", r#"{"targets":["-axfr"]}"#),
            (
                "param_discover",
                r#"{"target":"https://www.example.com/","method":"DELETE"}"#,
            ),
            ("js_analyze", r#"{"targets":["www.example.com/app.js"]}"#),
        ] {
            let out = gate.process(tool, args, &mut ApproveOnce, 0);
            assert_eq!(
                out.envelope.error_code,
                Some(ErrorCode::Validation),
                "{tool} {args}: {}",
                out.envelope.summary
            );
        }
        // Happy paths.
        let out = gate.process(
            "archive_urls",
            r#"{"domain":"example.com","include_subdomains":true}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::envelope::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.counts.total, 4);
        let out = gate.process(
            "dns_resolve",
            r#"{"targets":["www.example.com","old.example.com"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::envelope::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["counts_detail"]["takeover_candidates"], 1);

        let argv_log = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        for flag in [
            "--json",
            "--providers commoncrawl,wayback",
            "--threads 1",
            "--timeout 30",
            "--retries 1",
            "--subs",
            "-omit-raw",
            "-duc",
            "-rl 10",
            "-t 5",
            "-retry 1",
            "-auto-wildcard",
            "-a",
            "-cname",
        ] {
            assert!(argv_log.contains(flag), "missing {flag}: {argv_log}");
        }
        for banned in ["--proxy", "-axfr", "-any", "-trace", "-update", "--verbose"] {
            assert!(!argv_log.contains(banned), "banned {banned}: {argv_log}");
        }
    }

    #[test]
    fn missing_gau_is_typed_unavailable_builtins_available() {
        let mut settings = ExternalSettings::default();
        settings
            .binary_paths
            .insert("archive_urls".into(), PathBuf::from("/nonexistent/gau"));
        let descriptors = crate::external::descriptors(&settings);
        let gau = descriptors
            .iter()
            .find(|d| d.tool == "archive_urls")
            .unwrap();
        assert!(!gau.availability.is_available());
        for tool in ["cert_mining", "js_analyze", "param_discover"] {
            let d = descriptors.iter().find(|d| d.tool == tool).unwrap();
            assert!(d.availability.is_available(), "{tool} built-in");
            assert_eq!(d.availability.label(), "built-in");
        }
        // Disabled built-in is honored.
        settings.disabled = vec!["cert_mining".into()];
        let descriptors = crate::external::descriptors(&settings);
        let cert = descriptors
            .iter()
            .find(|d| d.tool == "cert_mining")
            .unwrap();
        assert!(!cert.availability.is_available());
    }

    /// Local fixture HTTP server: routes by path, records requests.
    fn fixture_server(
        handler: impl Fn(&str) -> (u64, String) + Send + 'static,
    ) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                recorded.lock().unwrap().push(request);
                let (status, body) = handler(&path);
                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (port, requests)
    }

    #[test]
    fn local_js_param_and_cert_end_to_end() {
        // JS + param fixture on one server; scope covers the lab
        // service port dynamically via a dedicated scope.
        let (port, _requests) = fixture_server(|path| {
            if path.starts_with("/app.js") {
                (
                    200,
                    "fetch('/api/users?id=1'); const k='AKIAIOSFODNN7EXAMPLE';".to_string(),
                )
            } else if path.contains("?debug=rsx")
                || path.contains("&debug=rsx")
                || path.contains("?ref=rsx")
                || path.contains("&ref=rsx")
            {
                // Hidden params react + reflect the marker.
                let marker = path
                    .split("debug=")
                    .nth(1)
                    .or_else(|| path.split("ref=").nth(1))
                    .unwrap_or("")
                    .split('&')
                    .next()
                    .unwrap_or("");
                (
                    200,
                    format!("debug view enabled for {marker} with extra content here"),
                )
            } else {
                (200, "hello world".to_string())
            }
        });
        let lab_scope = NetworkScope::parse(&format!(
            "name=\"lab\"\nallowlist=[\"127.0.0.1:{port}\",\"example.com\",\"*.example.com\"]\nexclusions=[\"admin.example.com\"]\n"
        ))
        .unwrap();
        let settings = ExternalSettings::default();
        let registry = crate::registry::phase5_registry(&settings);
        let mut permissions = BTreeMap::new();
        for class in ["network-passive", "network-active", "intrusive"] {
            permissions.insert(class.to_string(), "approval".to_string());
        }
        let dir = tempfile::tempdir().unwrap();
        let mut gate = PolicyGate::new(
            registry,
            GateConfig {
                mode: Mode::Lab,
                autonomy: rustysec_core::Autonomy::Assisted,
                permissions,
                roots: vec![dir.path().to_path_buf()],
                scope: Some(lab_scope),
                require_scope_for_network_active: true,
                default_timeout: Duration::from_secs(120),
                max_timeout: Duration::from_secs(900),
                capture_cap_bytes: 16 * 1024 * 1024,
                rate_limit_per_target_per_minute: 60000,
                rate_limit_global_per_minute: 600000,
                session_id: "sess_test".into(),
                preapproved_classes: vec![],
            },
            Box::new(MemoryAuditSink::default()),
            Box::new(MemoryAuditSink::default()),
        );
        let out = gate.process(
            "js_analyze",
            &format!(r#"{{"targets":["http://127.0.0.1:{port}/app.js"],"use_jsluice":false}}"#),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::envelope::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["counts_detail"]["pattern_matches"], 1);
        assert!(
            !out.envelope
                .data
                .to_string()
                .contains("AKIAIOSFODNN7EXAMPLE"),
            "secret value leaked"
        );
        let out = gate.process(
            "param_discover",
            &format!(r#"{{"target":"http://127.0.0.1:{port}/search","method":"GET"}}"#),
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::envelope::Status::Ok,
            "{}",
            out.envelope.summary
        );
        let discovered = out.envelope.data["discovered_params"].to_string();
        assert!(discovered.contains("\"debug\""), "{discovered}");
        assert!(discovered.contains("\"ref\""), "{discovered}");
        let requests = out.envelope.data["counts_detail"]["requests_sent"]
            .as_u64()
            .unwrap();
        assert!(requests < 40, "batched discovery stays cheap: {requests}");

        // crt.sh native via test-seam base URL.
        let cert_body = String::from_utf8(fixture("crtsh", "certs.json")).unwrap();
        let (cert_port, cert_requests) = fixture_server(move |_path| (200, cert_body.clone()));
        let settings = ExternalSettings {
            crtsh_base_url: Some(format!("http://127.0.0.1:{cert_port}")),
            ..ExternalSettings::default()
        };
        let mut gate = gate_with(&settings, dir.path());
        let out = gate.process(
            "cert_mining",
            r#"{"domain":"example.com"}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::envelope::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.counts.total, 3);
        let recorded = cert_requests.lock().unwrap();
        assert_eq!(recorded.len(), 1, "one query per domain");
        assert!(
            recorded[0].contains("q=%25.example.com")
                && recorded[0].contains("deduplicate=Y")
                && recorded[0].contains("exclude=expired"),
            "{}",
            recorded[0]
        );
    }

    #[test]
    fn param_post_is_intrusive_and_vhost_validation() {
        let settings = ExternalSettings::default();
        let registry = crate::registry::phase5_registry(&settings);
        let tool = registry.get("param_discover").unwrap();
        let prepared = tool
            .prepare(&json!({"target": "https://www.example.com/x", "method": "POST"}))
            .unwrap();
        assert_eq!(prepared.risk_class, RiskClass::Intrusive);
        let prepared = tool
            .prepare(&json!({"target": "https://www.example.com/x", "method": "GET"}))
            .unwrap();
        assert_eq!(prepared.risk_class, RiskClass::NetworkActive);
        // ffuf vhost: intrusive, domain required, label wordlist.
        let ffuf = registry.get("ffuf_discover").unwrap();
        assert!(
            ffuf.prepare(&json!({"target": "http://127.0.0.1:8080/", "mode": "vhost"}))
                .is_err(),
            "vhost without domain/wordlist refused"
        );
    }
}
