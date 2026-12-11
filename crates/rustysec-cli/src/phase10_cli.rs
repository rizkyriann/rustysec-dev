//! Phase 10 Wave A CLI: `rustysec auth add|list|show|forget`
//! (expansion plan §5.1, DX-12). Offline; header material is read
//! from stdin or `--from-file` only — never from a CLI argument
//! (shell history, `ps`), never from chat/model. Output and audit
//! events carry label/kind/hosts/expiry/hash-prefix only.

use crate::config_load;
use crate::{Cli, CliError, CliResult, load_config, require_valid};
use clap::Subcommand;
use rustysec_storage::{AuditEventRow, Store};
use rustysec_tools::auth::{AuthProfileMeta, AuthVault, expiry_phrase};
use rustysec_tools::cache::now_epoch_seconds;
use rustysec_tools::scope::NetworkScope;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;

#[derive(Subcommand, Debug)]
pub enum AuthAction {
    /// Add a profile: cookie/header material from stdin or
    /// --from-file (never an argument), bound to --scope + hosts
    Add {
        /// Profile label, e.g. dvwa-lab
        label: String,
        /// File containing cookie/header lines (0600 recommended);
        /// omit to read from stdin
        #[arg(long = "from-file")]
        from_file: Option<PathBuf>,
        /// Allowlisted host (repeatable; default: scope allowlist hosts)
        #[arg(long = "host")]
        hosts: Vec<String>,
        /// Expiry in hours (mandatory, 1..=168)
        #[arg(long = "ttl-hours", default_value_t = 12)]
        ttl_hours: u64,
        /// Overwrite an existing profile with this label
        #[arg(long)]
        replace: bool,
    },
    /// List profiles (label/kind/hosts/expiry only)
    List,
    /// Show one profile's metadata (never header names/values)
    Show { label: String },
    /// Delete a profile's material
    Forget {
        label: String,
        /// Confirm deletion (required when stdin is not a terminal)
        #[arg(long)]
        yes: bool,
    },
}

fn meta_json(meta: &AuthProfileMeta, now: u64) -> serde_json::Value {
    serde_json::json!({
        "label": meta.label,
        "kind": meta.kind.as_str(),
        "hosts": meta.hosts,
        "scope_hash_prefix": &meta.scope_hash[..12.min(meta.scope_hash.len())],
        "hash_prefix": meta.hash_prefix,
        "header_count": meta.header_count,
        "created_at": rustysec_tools::cache::format_rfc3339(meta.created_at_epoch),
        "expires_at": rustysec_tools::cache::format_rfc3339(meta.expires_at_epoch),
        "expiry": expiry_phrase(meta.expires_at_epoch, now),
        "expired": meta.expired(now),
    })
}

fn print_meta(meta: &AuthProfileMeta, now: u64) {
    println!(
        "{:<20} kind={:<13} hosts={} {} (hash {}…, scope {}…)",
        meta.label,
        meta.kind.as_str(),
        meta.hosts.join(","),
        expiry_phrase(meta.expires_at_epoch, now),
        meta.hash_prefix,
        &meta.scope_hash[..12.min(meta.scope_hash.len())],
    );
}

/// Audit an auth-vault event (label/hash only). Failure is an error:
/// credential handling is consequential (SEC-8).
fn audit_auth(
    loaded: &config_load::Loaded,
    event_type: &str,
    meta: &AuthProfileMeta,
) -> CliResult<()> {
    let store = Store::open(&loaded.paths.db_path)
        .map_err(|e| CliError::new(1, format!("cannot open database for audit: {e}")))?;
    store
        .insert_audit_event(&AuditEventRow {
            id: rustysec_core::new_id("aud"),
            session_id: None,
            task_id: None,
            event_type: event_type.to_string(),
            detail_redacted_json: serde_json::json!({
                "auth_profile": meta.label,
                "auth_kind": meta.kind.as_str(),
                "auth_hash_prefix": meta.hash_prefix,
                "hosts": meta.hosts,
                "expires_at_epoch": meta.expires_at_epoch,
            })
            .to_string(),
            created_at: rustysec_core::now_rfc3339(),
        })
        .map_err(|e| CliError::new(1, format!("cannot audit auth event: {e}")))?;
    Ok(())
}

/// Resolve the scope for `auth add`: --scope > [scope] scope_file >
/// security.default_scope_path (same precedence as scan/chat).
pub(crate) fn resolve_scope(
    cli: &Cli,
    loaded: &config_load::Loaded,
) -> CliResult<Option<NetworkScope>> {
    let cfg = &loaded.config;
    let scope_path = cli
        .scope
        .clone()
        .or_else(|| {
            cfg.scope
                .scope_file
                .as_ref()
                .map(|p| config_load::expand_home(p))
        })
        .or_else(|| {
            cfg.security
                .default_scope_path
                .as_ref()
                .map(|p| config_load::expand_home(p))
        });
    match scope_path {
        Some(path) => {
            let text = std::fs::read_to_string(&path).map_err(|e| {
                CliError::new(2, format!("cannot read scope file {}: {e}", path.display()))
            })?;
            Ok(Some(NetworkScope::parse(&text).map_err(|e| {
                CliError::new(2, format!("invalid scope file {}: {e}", path.display()))
            })?))
        }
        None => Ok(None),
    }
}

/// Host allowlist derived from scope allowlist entries: exact hosts
/// and wildcards; CIDR/URL-path entries contribute their host when
/// concrete. Empty result means the operator must pass --host.
fn hosts_from_scope(scope: &NetworkScope) -> Vec<String> {
    let mut hosts = Vec::new();
    for entry in scope.allowlist_raw() {
        let candidate = if let Some(rest) = entry.strip_prefix("*.") {
            let host = rest.split(':').next().unwrap_or("");
            format!("*.{host}")
        } else if entry.contains('/') && !entry.contains("://") {
            continue; // CIDR or path prefix: no concrete host binding
        } else {
            match rustysec_tools::scope::target_host(entry) {
                Some(host) => host,
                None => continue,
            }
        };
        if rustysec_tools::auth::validate_host_entry(&candidate).is_ok()
            && !hosts.contains(&candidate)
        {
            hosts.push(candidate);
        }
    }
    hosts
}

pub fn auth_command(cli: &Cli, action: &AuthAction) -> CliResult<u8> {
    let loaded = load_config(cli)?;
    require_valid(&loaded)?;
    let vault = AuthVault::new(&loaded.paths.data_dir);
    let now = now_epoch_seconds();
    match action {
        AuthAction::Add {
            label,
            from_file,
            hosts,
            ttl_hours,
            replace,
        } => {
            let scope = resolve_scope(cli, &loaded)?.ok_or_else(|| {
                CliError::new(
                    3,
                    "auth add requires a scope file (--scope scope.toml): profiles are bound to a scope hash",
                )
            })?;
            let hosts = if hosts.is_empty() {
                let derived = hosts_from_scope(&scope);
                if derived.is_empty() {
                    return Err(CliError::new(
                        2,
                        "scope allowlist has no concrete hosts to bind; pass --host <host> (repeatable)",
                    ));
                }
                derived
            } else {
                hosts.clone()
            };
            // Material from file or stdin only — never argv.
            let material = match from_file {
                Some(path) => std::fs::read_to_string(path).map_err(|e| {
                    CliError::new(2, format!("cannot read {}: {e}", path.display()))
                })?,
                None => {
                    if std::io::stdin().is_terminal() {
                        eprintln!(
                            "rustysec: paste cookie/header lines for profile '{label}', then Ctrl-D (input is not echoed to logs or stored outside the 0600 vault file)"
                        );
                    }
                    let mut buf = String::new();
                    std::io::stdin()
                        .read_to_string(&mut buf)
                        .map_err(|e| CliError::new(1, format!("cannot read stdin: {e}")))?;
                    buf
                }
            };
            let meta = vault
                .add(
                    label,
                    &material,
                    &scope.hash,
                    &hosts,
                    *ttl_hours,
                    *replace,
                    now,
                )
                .map_err(|e| CliError::new(2, e))?;
            if let Err(e) = audit_auth(&loaded, "auth_profile_added", &meta) {
                // Fail closed: no unaudited credential storage.
                let _ = vault.forget(label);
                return Err(e);
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&meta_json(&meta, now)).unwrap()
                );
            } else {
                print_meta(&meta, now);
                eprintln!(
                    "rustysec: stored in {} (0600); use with scan/chat --auth {}",
                    vault.dir().join(format!("{label}.toml")).display(),
                    label
                );
            }
            Ok(0)
        }
        AuthAction::List => {
            let metas = vault.list().map_err(|e| CliError::new(2, e))?;
            if cli.json {
                let items: Vec<_> = metas.iter().map(|m| meta_json(m, now)).collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({"auth_profiles": items}))
                        .unwrap()
                );
            } else if metas.is_empty() {
                println!(
                    "no auth profiles (add one with `rustysec --scope scope.toml auth add <label>`)"
                );
            } else {
                for meta in &metas {
                    print_meta(meta, now);
                }
            }
            Ok(0)
        }
        AuthAction::Show { label } => {
            let meta = vault.meta(label).map_err(|e| CliError::new(2, e))?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&meta_json(&meta, now)).unwrap()
                );
            } else {
                print_meta(&meta, now);
                println!(
                    "created {} · expires {} · {} header(s), values never shown",
                    rustysec_tools::cache::format_rfc3339(meta.created_at_epoch),
                    rustysec_tools::cache::format_rfc3339(meta.expires_at_epoch),
                    meta.header_count
                );
            }
            Ok(0)
        }
        AuthAction::Forget { label, yes } => {
            let meta = vault.meta(label).map_err(|e| CliError::new(2, e))?;
            if !yes {
                if !std::io::stdin().is_terminal() {
                    return Err(CliError::new(
                        2,
                        format!(
                            "forgetting auth profile '{label}' deletes its material; pass --yes to confirm"
                        ),
                    ));
                }
                eprint!("rustysec: delete auth profile '{label}' material? [y/N] ");
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
                if !matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                    eprintln!("rustysec: cancelled");
                    return Ok(0);
                }
            }
            vault.forget(label).map_err(|e| CliError::new(1, e))?;
            audit_auth(&loaded, "auth_profile_forgotten", &meta)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({"forgotten": label, "hash_prefix": meta.hash_prefix})
                );
            } else {
                println!("forgotten auth profile '{label}' (material deleted)");
            }
            Ok(0)
        }
    }
}

// ---------------------------------------------------- findings validate
// Phase 10 Wave C validation engine CLI (plan §7.2, DX-14):
// `rustysec findings validate <id>` runs one safe deterministic
// re-probe playbook under intrusive approve-each. Promotion
// unverified -> validated happens only on positive probe
// evidence; negative/inconclusive never auto-false-positives.
// Zero LLM calls, no cache, scope + auth binding re-checked.

/// CLI entry: prints captured lines (stdout for results, stderr
/// for plan/prompts is not distinguished after capture; plan lines
/// carry their own prefix).
#[allow(clippy::too_many_arguments)]
pub fn findings_validate(
    cli: &Cli,
    loaded: &config_load::Loaded,
    store: &Store,
    id: &str,
    class_override: Option<&str>,
    url: Option<&str>,
    param: Option<&str>,
    method: Option<&str>,
    data: Option<&str>,
    auth_label: Option<&str>,
    ssrf_listener: Option<&str>,
    header: Option<&str>,
    yes: bool,
    dry_run: bool,
) -> CliResult<u8> {
    let mut lines = Vec::new();
    let result = findings_validate_impl(
        cli,
        loaded,
        store,
        id,
        class_override,
        url,
        param,
        method,
        data,
        auth_label,
        ssrf_listener,
        header,
        yes,
        dry_run,
        &mut lines,
    );
    for line in &lines {
        if line.starts_with("rustysec:") {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }
    result
}

/// TUI entry (Wave D 10.9): same validation path, output captured
/// as a notice instead of printed over the terminal. `yes` must
/// come from the TUI confirm modal (armed, default-deny).
pub(crate) fn findings_validate_capture(
    cli: &Cli,
    loaded: &config_load::Loaded,
    store: &Store,
    id: &str,
) -> CliResult<String> {
    let mut lines = Vec::new();
    let code = findings_validate_impl(
        cli, loaded, store, id, None, None, None, None, None, None, None, None, true, false,
        &mut lines,
    )?;
    let summary = lines
        .iter()
        .find(|l| l.contains("validation"))
        .cloned()
        .unwrap_or_else(|| format!("validation finished (exit {code})"));
    Ok(summary)
}

#[allow(clippy::too_many_arguments)] // mirrors findings_validate + capture sink
fn findings_validate_impl(
    cli: &Cli,
    loaded: &config_load::Loaded,
    store: &Store,
    id: &str,
    class_override: Option<&str>,
    url: Option<&str>,
    param: Option<&str>,
    method: Option<&str>,
    data: Option<&str>,
    auth_label: Option<&str>,
    ssrf_listener: Option<&str>,
    header: Option<&str>,
    yes: bool,
    dry_run: bool,
    lines: &mut Vec<String>,
) -> CliResult<u8> {
    macro_rules! outln { ($($t:tt)*) => { lines.push(format!($($t)*)) } }
    use rustysec_tools::validation::{
        FindingRef, HttpTransport, ValidationClass, ValidationOptions, Verdict, build_plan,
        classify_finding, execute_plan,
    };
    let row = store
        .get_finding(id)
        .map_err(crate::phase6_cli::storage_err)?;
    if row.status == "rejected-false-positive" {
        return Err(CliError::new(
            3,
            format!(
                "finding {} is rejected-false-positive; validation will not overturn an operator false-positive decision — change status first if that decision is being revisited",
                row.id
            ),
        ));
    }
    let detail: serde_json::Value =
        serde_json::from_str(&row.detail_json).unwrap_or_else(|_| serde_json::json!({}));
    let finding = FindingRef {
        source_class: row.source_class.clone(),
        rule_id: row.rule_id.clone(),
        title: row.title.clone(),
        asset: row.asset.clone(),
        detail,
    };
    let class = match class_override {
        Some(raw) => ValidationClass::parse(raw).ok_or_else(|| {
            CliError::new(
                2,
                format!(
                    "unknown validation class '{raw}' (xss-reflected|sqli|ssti|ssrf|exposed-file|header-tls)"
                ),
            )
        })?,
        None => classify_finding(&finding).ok_or_else(|| {
            CliError::new(
                2,
                format!(
                    "no safe validation playbook classifies finding {} (source={}, title={:?}); pass --class xss-reflected|sqli|ssti|ssrf|exposed-file|header-tls if a playbook applies, or validate manually — model opinion never promotes",
                    row.id, row.source_class, row.title
                ),
            )
        })?,
    };
    if class == ValidationClass::SecretNever {
        return Err(CliError::new(
            3,
            "secret findings are never validated by probing: validity is not tested against the target or any third party (plan §7.2); rotate the secret and set status manually with notes",
        ));
    }
    // Scope is mandatory for every validation probe (intrusive).
    let scope = resolve_scope(cli, loaded)?.ok_or_else(|| {
        CliError::new(
            3,
            "findings validate requires a network scope file (--scope scope.toml); validation probes are intrusive and scope-bound. Scope is enforcement, not legal permission.",
        )
    })?;
    if !scope.risk_class_allowed(rustysec_core::RiskClass::Intrusive) {
        return Err(CliError::new(
            3,
            "scope file allowed_risk_classes does not include intrusive; validation probes are blocked",
        ));
    }
    let options = ValidationOptions {
        url: url.map(|s| s.to_string()),
        param: param.map(|s| s.to_string()),
        method: method.map(|s| s.to_string()),
        data: data.map(|s| s.to_string()),
        ssrf_listener: ssrf_listener.map(|s| s.to_string()),
        header: header.map(|s| s.to_string()),
    };
    let plan = build_plan(class, &finding, &options, &rustysec_core::new_id("marker"))
        .map_err(|e| CliError::new(2, e))?;
    if plan.target_url.starts_with("https://") {
        return Err(CliError::new(
            6,
            "validation transport is HTTP-only in v1 (std-only, no new dependency): HTTPS targets fail typed rather than downgrading; re-check with dalfox_xss/nuclei_scan/httpx_probe or validate the HTTP lab endpoint",
        ));
    }
    if !scope.verdict(&plan.target_url).allowed() {
        return Err(CliError::new(
            3,
            format!(
                "validation target {} is not in the configured scope allowlist (or is excluded); probe not sent",
                plan.target_display()
            ),
        ));
    }
    // Auth binding re-checked before approval (DX-12).
    let auth = match auth_label {
        Some(label) => {
            let vault = AuthVault::new(&loaded.paths.data_dir);
            let material = vault.load(label).map_err(|e| CliError::new(2, e))?;
            material
                .validate_binding(
                    &scope.hash,
                    std::slice::from_ref(&plan.target_url),
                    now_epoch_seconds(),
                )
                .map_err(|e| CliError::new(3, e))?;
            Some(std::sync::Arc::new(material))
        }
        None => None,
    };
    let rate_cap = scope
        .effective_rate_per_second(loaded.config.tools.external_rate_per_second)
        .clamp(1, 10);
    let disclosure = plan.disclosure(rate_cap);
    let audit_event = |event_type: &str, detail: serde_json::Value| -> CliResult<()> {
        store
            .insert_audit_event(&AuditEventRow {
                id: rustysec_core::new_id("aud"),
                session_id: None,
                task_id: None,
                event_type: event_type.to_string(),
                detail_redacted_json: detail.to_string(),
                created_at: rustysec_core::now_rfc3339(),
            })
            .map_err(|e| CliError::new(1, format!("cannot audit validation event: {e}")))
    };
    if cli.json {
        outln!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "validation-plan/v1",
                "finding_id": row.id,
                "status": row.status,
                "plan": disclosure,
                "auth_profile": auth.as_ref().map(|m| m.label().to_string()),
                "dry_run": dry_run,
            }))
            .unwrap()
        );
    } else {
        outln!(
            "rustysec: validation plan for finding {} (status={}): class={} target={} param={}",
            row.id,
            row.status,
            class.as_str(),
            plan.target_display(),
            plan.param.as_deref().unwrap_or("-")
        );
        outln!("rustysec: {}", plan.description);
        for request in &plan.requests {
            outln!(
                "rustysec:   probe {} {} {}",
                request.purpose,
                request.method,
                request.display_url()
            );
        }
        outln!(
            "rustysec: {} request(s) at <= {} req/s, intrusive approve-each, no cache, zero LLM calls{}",
            plan.requests.len(),
            rate_cap,
            auth.as_ref()
                .map(|m| format!(", auth profile '{}' (values never shown)", m.label()))
                .unwrap_or_default()
        );
    }
    audit_event(
        "finding_validation_planned",
        serde_json::json!({
            "finding_id": row.id,
            "class": class.as_str(),
            "target": plan.target_display(),
            "param": plan.param,
            "request_volume": plan.requests.len(),
            "rate_cap_per_second": rate_cap,
            "auth_profile": auth.as_ref().map(|m| m.label().to_string()),
            "dry_run": dry_run,
        }),
    )?;
    if dry_run {
        if !cli.json {
            outln!(
                "dry-run: no requests sent; finding {} remains {}",
                row.id,
                row.status
            );
        }
        return Ok(0);
    }
    // Intrusive approve-each: explicit --yes for this run, or an
    // interactive prompt. Non-interactive without --yes denies
    // with zero requests (fail-closed).
    let approved = if yes {
        true
    } else if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
        eprint!(
            "rustysec: approve validation probe (intrusive, {} request(s) to {})? [y/N] ",
            plan.requests.len(),
            plan.target_display()
        );
        use std::io::Write;
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).is_ok()
            && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    } else {
        false
    };
    if !approved {
        audit_event(
            "finding_validation_denied",
            serde_json::json!({"finding_id": row.id, "class": class.as_str()}),
        )?;
        return Err(CliError::new(
            3,
            "validation probe not approved (intrusive, approve-each); zero requests sent. Re-run interactively or pass --yes to approve this single run.",
        ));
    }
    audit_event(
        "finding_validation_approved",
        serde_json::json!({
            "finding_id": row.id,
            "class": class.as_str(),
            "approval": if yes { "explicit --yes (single run)" } else { "interactive" },
        }),
    )?;
    let mut transport = HttpTransport::new(rate_cap);
    let outcome = execute_plan(&plan, &scope, &mut transport, auth.as_deref(), rate_cap);
    // Persist probe evidence under a dedicated validation session
    // (evidence FK), then record the attempt + promotion rule.
    let session_id = rustysec_core::new_id("sess");
    store
        .create_session(
            &session_id,
            &loaded.config.agent.mode,
            &loaded.config.agent.autonomy,
        )
        .map_err(crate::phase6_cli::storage_err)?;
    let evidence_id = rustysec_core::new_id("ev");
    let evidence_bytes = serde_json::to_vec_pretty(&outcome.evidence).unwrap_or_default();
    let evidence_sha = rustysec_tools::sha256_hex(&evidence_bytes);
    store
        .write_evidence(
            &session_id,
            None,
            &evidence_id,
            &evidence_bytes,
            &evidence_sha,
            false,
            false,
        )
        .map_err(crate::phase6_cli::storage_err)?;
    let _ = store.finish_session(&session_id, "completed");
    let promote = outcome.verdict == Verdict::Positive;
    let attempt = serde_json::json!({
        "class": class.as_str(),
        "verdict": outcome.verdict.as_str(),
        "summary": outcome.summary,
        "requests_sent": outcome.requests_sent,
        "session_lost": outcome.session_lost,
        "auth_profile": auth.as_ref().map(|m| m.label().to_string()),
    });
    let updated = store
        .record_validation(&row.id, &evidence_id, &attempt, promote)
        .map_err(crate::phase6_cli::storage_err)?;
    audit_event(
        "finding_validation_executed",
        serde_json::json!({
            "finding_id": row.id,
            "class": class.as_str(),
            "verdict": outcome.verdict.as_str(),
            "requests_sent": outcome.requests_sent,
            "evidence_id": evidence_id,
            "status_from": row.status,
            "status_to": updated.status,
        }),
    )?;
    if cli.json {
        outln!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "validation-result/v1",
                "finding_id": updated.id,
                "class": class.as_str(),
                "verdict": outcome.verdict.as_str(),
                "summary": outcome.summary,
                "status_from": row.status,
                "status": updated.status,
                "evidence_id": evidence_id,
                "requests_sent": outcome.requests_sent,
                "session_lost": outcome.session_lost,
                "llm_calls": 0,
            }))
            .unwrap()
        );
    } else {
        outln!(
            "finding {} validation {}: {}",
            updated.id,
            outcome.verdict.as_str(),
            outcome.summary
        );
        outln!(
            "  status {} -> {} · evidence {} · {} request(s) · zero LLM calls",
            row.status,
            updated.status,
            evidence_id,
            outcome.requests_sent
        );
        if outcome.verdict == Verdict::Negative {
            outln!(
                "  negative probe does not auto-reject as false-positive; status unchanged (operator notes rule stands)"
            );
        }
    }
    Ok(match outcome.verdict {
        Verdict::Positive | Verdict::Negative => 0,
        Verdict::Inconclusive => 6,
    })
}
