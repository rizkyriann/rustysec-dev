//! Phase 11 Wave C CLI (deep-hunting plan §6): recording proxy
//! (`proxy ca init|run|captures`), proof binding (`proof bind|list`),
//! and the retester (`findings retest`). Zero LLM calls. The proxy
//! is opt-in per engagement, loopback-only, scope-bound; the CA is
//! operator-generated, key 0600, never auto-installed (DH-8/DH-9).

use crate::phase6_cli::{open_store, storage_err};
use crate::phase10_cli::resolve_scope;
use crate::{Cli, CliError, CliResult};
use clap::Subcommand;
use rustysec_storage::{AuditEventRow, GraphIngest, IngestAsset, IngestEdge, NewCapture, Store};
use rustysec_tools::auth::AuthVault;
use rustysec_tools::proxy::{
    CaptureRecord, CaptureSink, ProxyCa, ProxyConfig, bind_loopback, diff_responses, generate_ca,
    parse_ca_bundle, parse_recorded_request, redact_url, replay, serve,
};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Subcommand, Debug)]
pub enum ProxyAction {
    /// Operator CA for HTTPS interception (never auto-installed)
    Ca {
        #[command(subcommand)]
        action: CaAction,
    },
    /// Run the scope-bound recording proxy (loopback only)
    Run {
        /// Engagement id/name (scope hash must match --scope)
        #[arg(long)]
        engagement: String,
        /// Listen address, loopback only
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        /// CA directory from `proxy ca init` (enables HTTPS MITM;
        /// without it CONNECT is refused typed)
        #[arg(long = "ca-dir")]
        ca_dir: Option<PathBuf>,
        /// Extra upstream CA bundle PEM (lab self-signed upstream;
        /// system roots always apply, no insecure mode)
        #[arg(long = "upstream-ca")]
        upstream_ca: Option<PathBuf>,
        /// Stop after N recorded requests (default: Ctrl-C)
        #[arg(long = "max-requests")]
        max_requests: Option<u64>,
        /// Stop after N seconds (default: Ctrl-C)
        #[arg(long = "max-seconds")]
        max_seconds: Option<u64>,
        /// Approve this proxy run (network-active, single run);
        /// interactive prompt otherwise, non-interactive fails closed
        #[arg(long)]
        yes: bool,
    },
    /// List recorded captures for an engagement (offline)
    Captures {
        #[arg(long)]
        engagement: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u64,
    },
}

#[derive(Subcommand, Debug)]
pub enum CaAction {
    /// Generate the operator CA (cert 0644, key 0600; refuses to
    /// overwrite without --force; never installs into trust stores)
    Init {
        /// CA directory (default: <data_dir>/proxy-ca)
        #[arg(long = "out-dir")]
        out_dir: Option<PathBuf>,
        /// Replace an existing CA (old leaves stop verifying)
        #[arg(long)]
        force: bool,
    },
    /// Show CA fingerprint/paths (offline; key never printed)
    Show {
        #[arg(long = "ca-dir")]
        ca_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ProofAction {
    /// Bind a finding to a recorded capture; the quote must occur
    /// verbatim in the recorded response (deterministic check)
    Bind {
        #[arg(long)]
        finding: String,
        #[arg(long)]
        capture: String,
        /// Verbatim quote from the recorded response (non-secret)
        #[arg(long)]
        quote: String,
    },
    /// List proof rows for a finding (offline)
    List {
        #[arg(long)]
        finding: String,
    },
}

fn print_json(value: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into())
    );
}

fn audit(store: &Store, event_type: &str, detail: serde_json::Value) -> CliResult<()> {
    store
        .insert_audit_event(&AuditEventRow {
            id: rustysec_core::new_id("aud"),
            session_id: None,
            task_id: None,
            event_type: event_type.to_string(),
            detail_redacted_json: detail.to_string(),
            created_at: rustysec_core::now_rfc3339(),
        })
        .map_err(storage_err)
}

fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

fn default_ca_dir(loaded: &crate::config_load::Loaded) -> PathBuf {
    loaded.paths.data_dir.join("proxy-ca")
}

pub fn proxy_command(cli: &Cli, action: &ProxyAction) -> CliResult<u8> {
    match action {
        ProxyAction::Ca { action } => ca_command(cli, action),
        ProxyAction::Run {
            engagement,
            listen,
            ca_dir,
            upstream_ca,
            max_requests,
            max_seconds,
            yes,
        } => proxy_run(
            cli,
            engagement,
            listen,
            ca_dir.as_deref(),
            upstream_ca.as_deref(),
            *max_requests,
            *max_seconds,
            *yes,
        ),
        ProxyAction::Captures { engagement, limit } => {
            let (_loaded, store) = open_store(cli)?;
            let engagement_id = match engagement {
                Some(e) => Some(store.get_engagement(e).map_err(storage_err)?.id),
                None => None,
            };
            let captures = store
                .list_captures(engagement_id.as_deref(), *limit)
                .map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({
                    "schema_version": "capture-list/v1",
                    "captures": captures,
                }));
            } else if captures.is_empty() {
                println!("no captures recorded");
            } else {
                for c in &captures {
                    println!(
                        "{} {} {} -> {} [{}]{} {}",
                        c.id,
                        c.method,
                        c.url,
                        c.status
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| "-".into()),
                        c.outcome,
                        if c.tls_intercepted { " tls" } else { "" },
                        c.captured_at
                    );
                    if let Some(reason) = &c.block_reason {
                        println!("  blocked: {reason}");
                    }
                }
            }
            Ok(0)
        }
    }
}

fn ca_command(cli: &Cli, action: &CaAction) -> CliResult<u8> {
    let (loaded, store) = open_store(cli)?;
    match action {
        CaAction::Init { out_dir, force } => {
            let dir = out_dir.clone().unwrap_or_else(|| default_ca_dir(&loaded));
            let cert_path = dir.join("ca.pem");
            let key_path = dir.join("ca-key.pem");
            if (cert_path.exists() || key_path.exists()) && !force {
                return Err(CliError::new(
                    2,
                    format!(
                        "CA already exists in {} (refusing to overwrite; pass --force to replace it — tools trusting the old CA will stop verifying)",
                        dir.display()
                    ),
                ));
            }
            std::fs::create_dir_all(&dir).map_err(|e| {
                CliError::new(1, format!("cannot create CA dir {}: {e}", dir.display()))
            })?;
            set_mode(&dir, 0o700);
            let files = generate_ca().map_err(|e| CliError::new(1, e))?;
            std::fs::write(&cert_path, &files.cert_pem).map_err(|e| {
                CliError::new(1, format!("cannot write {}: {e}", cert_path.display()))
            })?;
            set_mode(&cert_path, 0o644);
            std::fs::write(&key_path, &files.key_pem).map_err(|e| {
                CliError::new(1, format!("cannot write {}: {e}", key_path.display()))
            })?;
            set_mode(&key_path, 0o600);
            audit(
                &store,
                "proxy_ca_generated",
                serde_json::json!({
                    "ca_dir": dir.display().to_string(),
                    "fingerprint_sha256": files.fingerprint_sha256,
                    "forced": force,
                }),
            )?;
            if cli.json {
                print_json(&serde_json::json!({
                    "schema_version": "proxy-ca/v1",
                    "ca_dir": dir.display().to_string(),
                    "cert_path": cert_path.display().to_string(),
                    "key_path": key_path.display().to_string(),
                    "key_mode": "0600",
                    "fingerprint_sha256": files.fingerprint_sha256,
                    "installed_in_trust_store": false,
                }));
            } else {
                println!("operator CA generated in {}", dir.display());
                println!("  cert: {} (0644)", cert_path.display());
                println!(
                    "  key:  {} (0600, never printed or installed)",
                    key_path.display()
                );
                println!("  SHA-256 fingerprint: {}", files.fingerprint_sha256);
                println!("  RustySec never installs this CA into system/browser trust.");
                println!("  Point tools at it per-tool, e.g.:");
                println!(
                    "    curl --proxy http://127.0.0.1:8080 --cacert {}",
                    cert_path.display()
                );
                println!(
                    "    httpx -proxy http://127.0.0.1:8080 (CA via SSL_CERT_FILE={})",
                    cert_path.display()
                );
            }
            Ok(0)
        }
        CaAction::Show { ca_dir } => {
            let dir = ca_dir.clone().unwrap_or_else(|| default_ca_dir(&loaded));
            let cert_path = dir.join("ca.pem");
            let key_path = dir.join("ca-key.pem");
            let cert_pem = std::fs::read_to_string(&cert_path).map_err(|e| {
                CliError::new(
                    2,
                    format!(
                        "cannot read CA cert {}: {e} (run `rustysec proxy ca init` first)",
                        cert_path.display()
                    ),
                )
            })?;
            let key_pem = std::fs::read_to_string(&key_path).map_err(|e| {
                CliError::new(2, format!("cannot read CA key {}: {e}", key_path.display()))
            })?;
            let ca = ProxyCa::load(&cert_pem, &key_pem).map_err(|e| CliError::new(2, e))?;
            if cli.json {
                print_json(&serde_json::json!({
                    "schema_version": "proxy-ca/v1",
                    "ca_dir": dir.display().to_string(),
                    "cert_path": cert_path.display().to_string(),
                    "fingerprint_sha256": ca.fingerprint_sha256,
                    "installed_in_trust_store": false,
                }));
            } else {
                println!("operator CA in {}", dir.display());
                println!("  cert: {}", cert_path.display());
                println!("  SHA-256 fingerprint: {}", ca.fingerprint_sha256);
            }
            Ok(0)
        }
    }
}

/// Capture sink over the shared store: evidence files (0600,
/// redacted bytes only) + captures row + endpoint graph ingest.
struct StoreCaptureSink {
    store: Arc<Mutex<Store>>,
    session_id: String,
    engagement_id: Option<String>,
}

impl CaptureSink for StoreCaptureSink {
    fn record(&self, record: &CaptureRecord) -> Result<String, String> {
        let mut store = self.store.lock().unwrap();
        let request_evidence_id = if record.request_redacted.is_empty() {
            None
        } else {
            let id = rustysec_core::new_id("ev");
            store
                .write_evidence_kind(
                    &self.session_id,
                    None,
                    &id,
                    &record.request_redacted,
                    &rustysec_tools::sha256_hex(&record.request_redacted),
                    record.request_truncated,
                    false,
                    "proxy-request",
                )
                .map_err(|e| e.to_string())?;
            Some(id)
        };
        let response_evidence_id = if record.response_redacted.is_empty() {
            None
        } else {
            let id = rustysec_core::new_id("ev");
            store
                .write_evidence_kind(
                    &self.session_id,
                    None,
                    &id,
                    &record.response_redacted,
                    &rustysec_tools::sha256_hex(&record.response_redacted),
                    record.response_truncated,
                    false,
                    "proxy-response",
                )
                .map_err(|e| e.to_string())?;
            Some(id)
        };
        let capture = store
            .insert_capture(&NewCapture {
                engagement_id: self.engagement_id.clone(),
                session_id: Some(self.session_id.clone()),
                method: record.method.clone(),
                url: record.url.clone(),
                scheme: record.scheme.clone(),
                host: record.host.clone(),
                port: record.port,
                status: record.status,
                outcome: record.outcome.clone(),
                block_reason: record.block_reason.clone(),
                request_evidence_id: request_evidence_id.clone(),
                response_evidence_id: response_evidence_id.clone(),
                request_body_bytes: record.request_body_bytes,
                response_body_bytes: record.response_body_bytes,
                request_truncated: record.request_truncated,
                response_truncated: record.response_truncated,
                content_type: record.content_type.clone(),
                duration_ms: record.duration_ms,
                tls_intercepted: record.tls_intercepted,
            })
            .map_err(|e| e.to_string())?;
        // Graph anchor: forwarded traffic upserts endpoint/parameter
        // assets + an exploration row (deterministic, pre-LLM).
        if let (Some(engagement_id), "forwarded") = (&self.engagement_id, record.outcome.as_str()) {
            let mut obs = rustysec_tools::observations::Observations::default();
            rustysec_tools::observations::observe_endpoint(
                &mut obs,
                &record.url,
                serde_json::json!({"source": "recording-proxy", "capture_id": capture.id}),
            );
            let ingest = GraphIngest {
                tool: "recording_proxy".into(),
                target: Some(record.url.clone()),
                status: record
                    .status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "forwarded".into()),
                evidence_id: response_evidence_id.clone(),
                execution_id: capture.id.clone(),
                auth_state: "unauthenticated".into(),
                intent_id: None,
                assets: obs
                    .assets
                    .iter()
                    .map(|a| IngestAsset {
                        kind: a.asset.kind.clone(),
                        canonical: a.asset.canonical.clone(),
                        parent: a
                            .parent
                            .as_ref()
                            .map(|p| (p.kind.clone(), p.canonical.clone())),
                        attrs: a.attrs.clone(),
                    })
                    .collect(),
                edges: obs
                    .edges
                    .iter()
                    .map(|e| IngestEdge {
                        src: (e.src.kind.clone(), e.src.canonical.clone()),
                        dst: (e.dst.kind.clone(), e.dst.canonical.clone()),
                        kind: e.kind.clone(),
                    })
                    .collect(),
                coverage: Vec::new(),
            };
            if let Err(e) = store.ingest_graph(engagement_id, &ingest) {
                eprintln!(
                    "rustysec proxy: graph ingest failed for capture {}: {e}",
                    capture.id
                );
            }
        }
        Ok(capture.id)
    }
}

#[allow(clippy::too_many_arguments)]
fn proxy_run(
    cli: &Cli,
    engagement_ref: &str,
    listen: &str,
    ca_dir: Option<&Path>,
    upstream_ca: Option<&Path>,
    max_requests: Option<u64>,
    max_seconds: Option<u64>,
    yes: bool,
) -> CliResult<u8> {
    let (loaded, store) = open_store(cli)?;
    let scope = resolve_scope(cli, &loaded)?.ok_or_else(|| {
        CliError::new(
            3,
            "proxy run requires a network scope file (--scope scope.toml); the recording proxy is scope-bound and forwards nothing without one. Scope is enforcement, not legal permission.",
        )
    })?;
    if !scope.risk_class_allowed(rustysec_core::RiskClass::NetworkActive) {
        return Err(CliError::new(
            3,
            "scope file allowed_risk_classes does not include network-active; proxy forwarding is blocked",
        ));
    }
    let engagement = store.get_engagement(engagement_ref).map_err(storage_err)?;
    if engagement.status != "active" {
        return Err(CliError::new(
            3,
            format!(
                "engagement '{}' is {}; proxy requires an active engagement",
                engagement.name, engagement.status
            ),
        ));
    }
    if scope.hash != engagement.scope_hash {
        return Err(CliError::new(
            3,
            format!(
                "engagement '{}' is bound to scope hash {}… but the supplied scope hash is {}…; zero requests forwarded",
                engagement.name,
                &engagement.scope_hash[..12.min(engagement.scope_hash.len())],
                &scope.hash[..12.min(scope.hash.len())]
            ),
        ));
    }
    let listener = bind_loopback(listen).map_err(|e| CliError::new(2, e))?;
    let bound = listener
        .local_addr()
        .map_err(|e| CliError::new(1, e.to_string()))?;

    let ca = match ca_dir {
        Some(dir) => {
            let cert_pem = std::fs::read_to_string(dir.join("ca.pem")).map_err(|e| {
                CliError::new(2, format!("cannot read CA cert in {}: {e}", dir.display()))
            })?;
            let key_path = dir.join("ca-key.pem");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(&key_path) {
                    if meta.permissions().mode() & 0o077 != 0 {
                        return Err(CliError::new(
                            3,
                            format!(
                                "CA key {} is group/world-accessible; chmod 600 it before use (DH-9)",
                                key_path.display()
                            ),
                        ));
                    }
                }
            }
            let key_pem = std::fs::read_to_string(&key_path).map_err(|e| {
                CliError::new(2, format!("cannot read CA key {}: {e}", key_path.display()))
            })?;
            Some(Arc::new(
                ProxyCa::load(&cert_pem, &key_pem).map_err(|e| CliError::new(2, e))?,
            ))
        }
        None => None,
    };
    let upstream_roots = match upstream_ca {
        Some(path) => {
            let pem = std::fs::read_to_string(path).map_err(|e| {
                CliError::new(
                    2,
                    format!("cannot read upstream CA {}: {e}", path.display()),
                )
            })?;
            parse_ca_bundle(&pem).map_err(|e| CliError::new(2, e))?
        }
        None => Vec::new(),
    };
    let rate = scope
        .effective_rate_per_second(loaded.config.tools.external_rate_per_second)
        .clamp(1, 10);

    // Approval: operator-initiated capture is network-active;
    // --yes approves this single run, interactive prompt otherwise,
    // non-interactive fails closed with zero requests forwarded.
    let approved = if yes {
        true
    } else if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
        eprint!(
            "rustysec: start recording proxy on {bound} for engagement '{}' (scope-bound, <= {rate} req/s/host, recordings redacted)? [y/N] ",
            engagement.name
        );
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).is_ok()
            && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    } else {
        false
    };
    if !approved {
        audit(
            &store,
            "proxy_run_denied",
            serde_json::json!({"engagement_id": engagement.id, "listen": bound.to_string()}),
        )?;
        return Err(CliError::new(
            3,
            "proxy run not approved (network-active, single run); zero requests forwarded. Re-run interactively or pass --yes.",
        ));
    }

    let session_id = rustysec_core::new_id("sess");
    store
        .create_session(
            &session_id,
            &loaded.config.agent.mode,
            &loaded.config.agent.autonomy,
        )
        .map_err(storage_err)?;
    let _ = store.set_session_engagement(&session_id, &engagement.id);
    audit(
        &store,
        "proxy_started",
        serde_json::json!({
            "engagement_id": engagement.id,
            "session_id": session_id,
            "listen": bound.to_string(),
            "scope_hash_prefix": &scope.hash[..12.min(scope.hash.len())],
            "rate_per_second": rate,
            "https_interception": ca.is_some(),
            "ca_fingerprint_sha256": ca.as_ref().map(|c| c.fingerprint_sha256.clone()),
            "max_requests": max_requests,
            "max_seconds": max_seconds,
            "approval": if yes { "explicit --yes (single run)" } else { "interactive" },
        }),
    )?;
    eprintln!(
        "rustysec: recording proxy on http://{bound} engagement={} scope-bound (out-of-scope blocked+logged), <= {rate} req/s/host, recordings redacted{}",
        engagement.name,
        if ca.is_some() {
            ", HTTPS MITM with operator CA (per-tool CA flags only)"
        } else {
            ", HTTPS CONNECT refused (no --ca-dir)"
        }
    );
    eprintln!(
        "rustysec: point tools at it, e.g. curl --proxy http://{bound} <in-scope-url>; Ctrl-C stops"
    );

    let mut config = ProxyConfig::new(scope);
    config.ca = ca;
    config.upstream_extra_roots = upstream_roots;
    config.rate_per_second = rate;
    config.max_requests = max_requests;
    let sink = Arc::new(StoreCaptureSink {
        store: Arc::new(Mutex::new(store)),
        session_id: session_id.clone(),
        engagement_id: Some(engagement.id.clone()),
    });
    let store_ref = sink.store.clone();
    let stop = Arc::new(AtomicBool::new(false));
    if let Some(seconds) = max_seconds {
        let stop = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(seconds));
            stop.store(true, Ordering::SeqCst);
        });
    }
    // Ctrl-C stops gracefully (same signal pattern as hunt): the
    // handler only sets a flag; serve() returns and the summary +
    // audit below still run. Captures persist per request either way.
    install_sigint();
    {
        let stop = stop.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if INTERRUPTED.load(Ordering::SeqCst) {
                    stop.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        });
    }
    let stats = serve(listener, config, sink, stop).map_err(|e| CliError::new(1, e))?;
    let store = store_ref.lock().unwrap();
    let _ = store.finish_session(&session_id, "completed");
    audit(
        &store,
        "proxy_stopped",
        serde_json::json!({
            "engagement_id": engagement.id,
            "session_id": session_id,
            "forwarded": stats.forwarded,
            "blocked": stats.blocked,
            "errors": stats.errors,
            "tls_intercepted": stats.tls_intercepted,
        }),
    )?;
    if cli.json {
        print_json(&serde_json::json!({
            "schema_version": "proxy-summary/v1",
            "engagement_id": engagement.id,
            "session_id": session_id,
            "listen": bound.to_string(),
            "forwarded": stats.forwarded,
            "blocked": stats.blocked,
            "errors": stats.errors,
            "tls_intercepted": stats.tls_intercepted,
            "llm_calls": 0,
        }));
    } else {
        println!(
            "proxy stopped: forwarded={} blocked={} errors={} tls_intercepted={} (captures: `rustysec proxy captures --engagement {}`)",
            stats.forwarded, stats.blocked, stats.errors, stats.tls_intercepted, engagement.name
        );
    }
    Ok(0)
}

pub fn proof_command(cli: &Cli, action: &ProofAction) -> CliResult<u8> {
    let (_loaded, mut store) = open_store(cli)?;
    match action {
        ProofAction::Bind {
            finding,
            capture,
            quote,
        } => {
            let proof = store
                .bind_proof_checked(finding, capture, quote)
                .map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({
                    "schema_version": "proof/v1",
                    "proof": proof,
                }));
            } else {
                println!(
                    "proof {} bound: finding={} capture={} source={} quote verified verbatim in recorded response",
                    proof.id,
                    proof.finding_id,
                    proof.capture_id.as_deref().unwrap_or("-"),
                    proof.source
                );
                println!(
                    "  promotion now allowed: `rustysec findings status {} validated`",
                    proof.finding_id
                );
            }
            Ok(0)
        }
        ProofAction::List { finding } => {
            let row = store.get_finding(finding).map_err(storage_err)?;
            let proofs = store.list_proof(&row.id).map_err(storage_err)?;
            let retests = store.list_retests(&row.id).map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({
                    "schema_version": "proof-list/v1",
                    "finding_id": row.id,
                    "proofs": proofs,
                    "retests": retests,
                }));
            } else if proofs.is_empty() {
                println!(
                    "finding {} has no proof (status={}); bind recorded proof or run findings validate",
                    row.id, row.status
                );
            } else {
                for p in &proofs {
                    println!(
                        "{} source={} capture={} quote={:?} captured={}",
                        p.id,
                        p.source,
                        p.capture_id.as_deref().unwrap_or("-"),
                        p.verbatim_quote.as_deref().unwrap_or("-"),
                        p.captured_at
                    );
                }
                for r in &retests {
                    println!("retest {} verdict={} at {}", r.id, r.verdict, r.created_at);
                }
            }
            Ok(0)
        }
    }
}

/// `findings retest <id>`: replay the recorded proof request
/// (intrusive approve-each, scope + auth re-checked) and diff
/// deterministically. Never auto-changes finding status: a
/// still-vulnerable verdict on a resolved finding flags regression
/// via the recorded retest for operator review.
#[allow(clippy::too_many_arguments)]
pub fn findings_retest(
    cli: &Cli,
    id: &str,
    proof_ref: Option<&str>,
    auth_label: Option<&str>,
    upstream_ca: Option<&Path>,
    yes: bool,
    dry_run: bool,
) -> CliResult<u8> {
    let (loaded, store) = open_store(cli)?;
    let finding = store.get_finding(id).map_err(storage_err)?;
    let proofs = store.list_proof(&finding.id).map_err(storage_err)?;
    let proof = match proof_ref {
        Some(r) => store.get_proof(r).map_err(storage_err)?,
        None => proofs
            .iter()
            .rev()
            .find(|p| p.capture_id.is_some() && p.verbatim_quote.is_some())
            .cloned()
            .ok_or_else(|| {
                CliError::new(
                    2,
                    format!(
                        "finding {} has no proxy proof with a verbatim quote to retest; bind one with `rustysec proof bind` first (validation-engine proof has no recorded request to replay)",
                        finding.id
                    ),
                )
            })?,
    };
    if proof.finding_id != finding.id {
        return Err(CliError::new(
            2,
            format!(
                "proof {} belongs to finding {}, not {}",
                proof.id, proof.finding_id, finding.id
            ),
        ));
    }
    let capture_id = proof.capture_id.clone().ok_or_else(|| {
        CliError::new(
            2,
            format!("proof {} has no recorded capture to replay", proof.id),
        )
    })?;
    let capture = store.get_capture(&capture_id).map_err(storage_err)?;
    let request_evidence_id = capture.request_evidence_id.clone().ok_or_else(|| {
        CliError::new(2, format!("capture {} has no request evidence", capture.id))
    })?;
    let response_evidence_id = capture.response_evidence_id.clone().ok_or_else(|| {
        CliError::new(
            2,
            format!("capture {} has no response evidence", capture.id),
        )
    })?;
    let (_, request_bytes) = store
        .read_evidence(&request_evidence_id)
        .map_err(storage_err)?
        .ok_or_else(|| CliError::new(2, "recorded request evidence missing (pruned?)"))?;
    let (_, response_bytes) = store
        .read_evidence(&response_evidence_id)
        .map_err(storage_err)?
        .ok_or_else(|| CliError::new(2, "recorded response evidence missing (pruned?)"))?;
    let replay_req = parse_recorded_request(&request_bytes).map_err(|e| CliError::new(2, e))?;

    let scope = resolve_scope(cli, &loaded)?.ok_or_else(|| {
        CliError::new(
            3,
            "findings retest requires a network scope file (--scope scope.toml); replay is intrusive and scope-bound. Scope is enforcement, not legal permission.",
        )
    })?;
    if !scope.risk_class_allowed(rustysec_core::RiskClass::Intrusive) {
        return Err(CliError::new(
            3,
            "scope file allowed_risk_classes does not include intrusive; retest replay is blocked",
        ));
    }
    if !scope.verdict(&replay_req.url).allowed() {
        return Err(CliError::new(
            3,
            format!(
                "recorded request target {} is not in the configured scope (or excluded); zero requests sent",
                redact_url(&replay_req.url)
            ),
        ));
    }
    if let Some(engagement_id) = &capture.engagement_id {
        let engagement = store.get_engagement(engagement_id).map_err(storage_err)?;
        if scope.hash != engagement.scope_hash {
            return Err(CliError::new(
                3,
                "supplied scope hash does not match the capture engagement scope hash; zero requests sent",
            ));
        }
    }
    let auth = match auth_label {
        Some(label) => {
            let vault = AuthVault::new(&loaded.paths.data_dir);
            let material = vault.load(label).map_err(|e| CliError::new(2, e))?;
            material
                .validate_binding(
                    &scope.hash,
                    std::slice::from_ref(&replay_req.url),
                    rustysec_tools::cache::now_epoch_seconds(),
                )
                .map_err(|e| CliError::new(3, e))?;
            Some(material)
        }
        None => None,
    };
    let upstream_roots = match upstream_ca {
        Some(path) => {
            let pem = std::fs::read_to_string(path).map_err(|e| {
                CliError::new(
                    2,
                    format!("cannot read upstream CA {}: {e}", path.display()),
                )
            })?;
            parse_ca_bundle(&pem).map_err(|e| CliError::new(2, e))?
        }
        None => Vec::new(),
    };

    if cli.json {
        print_json(&serde_json::json!({
            "schema_version": "retest-plan/v1",
            "finding_id": finding.id,
            "proof_id": proof.id,
            "capture_id": capture.id,
            "method": replay_req.method,
            "url": redact_url(&replay_req.url),
            "quote": proof.verbatim_quote,
            "auth_profile": auth.as_ref().map(|m| m.label().to_string()),
            "dry_run": dry_run,
        }));
    } else {
        eprintln!(
            "rustysec: retest plan finding={} proof={} replay {} {} (1 request, intrusive approve-each, auth={})",
            finding.id,
            proof.id,
            replay_req.method,
            redact_url(&replay_req.url),
            auth.as_ref()
                .map(|m| m.label())
                .unwrap_or("none (recorded credentials were redacted; pass --auth to re-supply)")
        );
    }
    audit(
        &store,
        "finding_retest_planned",
        serde_json::json!({
            "finding_id": finding.id,
            "proof_id": proof.id,
            "capture_id": capture.id,
            "method": replay_req.method,
            "url": redact_url(&replay_req.url),
            "auth_profile": auth.as_ref().map(|m| m.label().to_string()),
            "dry_run": dry_run,
        }),
    )?;
    if dry_run {
        if !cli.json {
            println!(
                "dry-run: no requests sent; finding {} remains {}",
                finding.id, finding.status
            );
        }
        return Ok(0);
    }
    let approved = if yes {
        true
    } else if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
        eprint!(
            "rustysec: approve retest replay (intrusive, 1 {} request to {})? [y/N] ",
            replay_req.method,
            redact_url(&replay_req.url)
        );
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).is_ok()
            && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    } else {
        false
    };
    if !approved {
        audit(
            &store,
            "finding_retest_denied",
            serde_json::json!({"finding_id": finding.id, "proof_id": proof.id}),
        )?;
        return Err(CliError::new(
            3,
            "retest replay not approved (intrusive, approve-each); zero requests sent. Re-run interactively or pass --yes to approve this single run.",
        ));
    }
    audit(
        &store,
        "finding_retest_approved",
        serde_json::json!({
            "finding_id": finding.id,
            "proof_id": proof.id,
            "approval": if yes { "explicit --yes (single run)" } else { "interactive" },
        }),
    )?;

    let outcome = replay(
        &scope,
        &replay_req,
        auth.as_ref(),
        upstream_roots,
        rustysec_tools::proxy::DEFAULT_RECORD_CAP,
    )
    .map_err(|e| CliError::new(6, format!("retest replay failed: {e}")))?;
    let diff = diff_responses(
        capture.status,
        &response_bytes,
        proof.verbatim_quote.as_deref(),
        outcome.status,
        &outcome.body,
    );

    // Persist the replay as a new capture under a retest session.
    let session_id = rustysec_core::new_id("sess");
    store
        .create_session(
            &session_id,
            &loaded.config.agent.mode,
            &loaded.config.agent.autonomy,
        )
        .map_err(storage_err)?;
    if let Some(engagement_id) = &capture.engagement_id {
        let _ = store.set_session_engagement(&session_id, engagement_id);
    }
    let sink = StoreCaptureSink {
        store: Arc::new(Mutex::new(store)),
        session_id: session_id.clone(),
        engagement_id: capture.engagement_id.clone(),
    };
    let new_capture_id = sink
        .record(&outcome.capture)
        .map_err(|e| CliError::new(1, format!("cannot persist retest capture: {e}")))?;
    let store = sink.store.lock().unwrap();
    let _ = store.finish_session(&session_id, "completed");
    let diff_json = serde_json::json!({
        "schema_version": "retest-diff/v1",
        "original_status": diff.original_status,
        "new_status": diff.new_status,
        "original_body_bytes": diff.original_body_bytes,
        "new_body_bytes": diff.new_body_bytes,
        "quote_present_original": diff.quote_present_original,
        "quote_present_new": diff.quote_present_new,
        "reason": diff.reason,
        "auth_profile": auth.as_ref().map(|m| m.label().to_string()),
    });
    let retest = store
        .record_retest(
            &finding.id,
            &proof.id,
            Some(&new_capture_id),
            diff.verdict.as_str(),
            &diff_json,
        )
        .map_err(storage_err)?;
    if cli.json {
        print_json(&serde_json::json!({
            "schema_version": "retest-result/v1",
            "retest_id": retest.id,
            "finding_id": finding.id,
            "proof_id": proof.id,
            "capture_id": new_capture_id,
            "verdict": diff.verdict.as_str(),
            "diff": diff_json,
            "finding_status": finding.status,
            "status_changed": false,
            "llm_calls": 0,
        }));
    } else {
        println!(
            "finding {} retest {}: {}",
            finding.id,
            diff.verdict.as_str(),
            diff.reason
        );
        println!(
            "  status {} -> {} · quote {} -> {} · replay capture {} · finding status unchanged ({}) — operator decides next status",
            diff.original_status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".into()),
            diff.new_status,
            diff.quote_present_original,
            diff.quote_present_new,
            new_capture_id,
            finding.status
        );
    }
    Ok(0)
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn on_sigint(_sig: i32) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_sigint() {
    unsafe extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }
    // SAFETY: handler only sets an AtomicBool.
    unsafe {
        signal(2, on_sigint as *const () as usize);
    }
}

#[cfg(not(unix))]
fn install_sigint() {}
