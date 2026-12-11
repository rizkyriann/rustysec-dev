//! Phase 8 CLI (plan §9): `report` / `report check`, narrative
//! opt-in with grounding validation, `workflow list|run`, and
//! `findings cvss|cite`. Deterministic offline default: zero LLM
//! calls unless `--narrative` is explicit (D8-2).

use crate::phase6_cli::{confirm, coverage_inputs, open_store, storage_err};
use crate::{ChatOptions, Cli, CliError, CliResult, chat_command, scan_command};
use clap::{Args, Subcommand};
use rustysec_agent::GuidedToolCall;
use rustysec_core::{Mode, Tier};
use rustysec_providers::{
    CompletionRequest, LlmProvider, Message, OpenAiCompatibleProvider, ProviderSettings,
};
use rustysec_report::model::{
    EvidenceMeta, Narrative, ProofMeta, Report, ReportData, ReportFormat, ReportOptions,
    ReportType, ToolMethod, assemble, sha256_hex,
};
use rustysec_report::narrative::{
    EXECUTIVE_SYSTEM, NarrativeMode, POLISH_SYSTEM, estimate_projection_tokens,
    executive_projection, narrative_diff, parse_polish, polish_projection, validate_narrative,
};
use rustysec_report::render::{redaction_gate, render};
use rustysec_report::template::render_template;
use rustysec_report::workflow::{WORKFLOWS, expand_plan, find_workflow};
use rustysec_storage::{AuditEventRow, FindingFilter, Store, UsageRow};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Args, Debug, Clone, Default)]
pub struct ReportArgs {
    /// Report type: findings|session|project|bug-bounty|audit|executive
    #[arg(long = "type")]
    pub report_type: Option<String>,
    #[arg(long)]
    pub session: Option<String>,
    #[arg(long)]
    pub project: Option<String>,
    #[arg(long)]
    pub finding: Option<String>,
    /// Bind report to an engagement: findings filtered to it and
    /// Wave F synthesis (coverage/proof/chains/intents) included
    #[arg(long)]
    pub engagement: Option<String>,
    /// md|json|html|csv|sarif
    #[arg(long)]
    pub format: Option<String>,
    /// Output path, or - for stdout (default: file on TTY, stdout otherwise)
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long = "severity-min")]
    pub severity_min: Option<String>,
    /// Comma-separated statuses (explicit override of D8-5 inclusion)
    #[arg(long)]
    pub status: Option<String>,
    #[arg(long)]
    pub since: Option<String>,
    #[arg(long, default_value_t = 500)]
    pub limit: usize,
    #[arg(long = "include-false-positives")]
    pub include_false_positives: bool,
    #[arg(long = "evidence-excerpts")]
    pub evidence_excerpts: bool,
    #[arg(long = "audit-appendix")]
    pub audit_appendix: bool,
    #[arg(long)]
    pub strict: bool,
    #[arg(long)]
    pub force: bool,
    #[arg(long)]
    pub title: Option<String>,
    #[arg(long)]
    pub author: Option<String>,
    #[arg(long)]
    pub template: Option<PathBuf>,
    /// executive|polish|both (opt-in LLM narrative, reporting budget)
    #[arg(long)]
    pub narrative: Option<String>,
    /// Narrative model tier override: cheap|standard|strong
    #[arg(long = "narrative-tier")]
    pub narrative_tier: Option<String>,
    /// Pin one of your skills as narrative context (repeatable)
    #[arg(long = "skill")]
    pub skills: Vec<String>,
    #[arg(long)]
    pub yes: bool,
    #[arg(long = "narrative-required")]
    pub narrative_required: bool,
    #[arg(long = "allow-redaction-warning")]
    pub allow_redaction_warning: bool,
    #[arg(long = "mark-reported")]
    pub mark_reported: bool,
}

#[derive(Subcommand, Debug)]
pub enum ReportAction {
    /// Completeness + redaction gate only; writes nothing
    Check {
        #[command(flatten)]
        args: Box<ReportArgs>,
    },
}

#[derive(Subcommand, Debug)]
pub enum WorkflowAction {
    /// List deterministic workflow templates
    List,
    /// Run a workflow template (plan printed first; per-step gates)
    Run {
        name: String,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        finding: Option<String>,
        #[arg(long = "approve-class")]
        approve_class: Vec<String>,
        /// Auth profile label (web-authenticated workflow)
        #[arg(long = "auth")]
        auth: Option<String>,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        format: Option<String>,
    },
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

struct Gathered {
    report: Report,
    session_ids: Vec<String>,
}

fn gather(
    cli: &Cli,
    args: &ReportArgs,
) -> CliResult<(crate::config_load::Loaded, Store, Gathered)> {
    let (loaded, store) = open_store(cli)?;
    let cfg = &loaded.config;
    let report_type = ReportType::parse(
        args.report_type
            .as_deref()
            .unwrap_or(&cfg.reporting.default_type),
    )
    .map_err(|e| CliError::new(2, e))?;

    let project_id = match &args.project {
        Some(p) => Some(store.get_project(p).map_err(storage_err)?.id),
        None => None,
    };
    let session = match &args.session {
        Some(s) => Some(store.get_session(s).map_err(storage_err)?),
        None => None,
    };
    if report_type == ReportType::Session && session.is_none() {
        return Err(CliError::new(
            2,
            "report --type session requires --session <id>",
        ));
    }
    if report_type == ReportType::Project && project_id.is_none() && args.project.is_none() {
        // Project report without project = all projects, labeled as such.
    }

    let filter = FindingFilter {
        status: None,
        severity: None,
        project_id: project_id.clone(),
        session_id: session.as_ref().map(|s| s.id.clone()),
        asset_contains: None,
        since: args.since.as_ref().map(|s| {
            if s.len() == 10 {
                format!("{s}T00:00:00Z")
            } else {
                s.clone()
            }
        }),
        limit: Some(100_000),
    };
    let mut findings = store.list_findings(&filter).map_err(storage_err)?;
    let synthesis = match &args.engagement {
        Some(reference) => {
            let syn =
                rustysec_report::synthesis::from_store(&store, reference).map_err(storage_err)?;
            let linked: std::collections::BTreeSet<String> = store
                .list_engagement_findings(&syn.engagement_id, None, 100_000)
                .map_err(storage_err)?
                .into_iter()
                .map(|f| f.id)
                .collect();
            findings.retain(|f| linked.contains(&f.id));
            Some(syn)
        }
        None => None,
    };
    if let Some(finding) = &args.finding {
        let row = store.get_finding(finding).map_err(storage_err)?;
        findings.retain(|f| f.id == row.id);
        if findings.is_empty() {
            findings.push(row);
        }
    }
    if let Some(min) = &args.severity_min {
        let rank = severity_rank(&min.to_ascii_lowercase());
        if !matches!(
            min.to_ascii_lowercase().as_str(),
            "info" | "low" | "medium" | "high" | "critical"
        ) {
            return Err(CliError::new(2, format!("invalid --severity-min '{min}'")));
        }
        findings.retain(|f| severity_rank(&f.severity) >= rank);
    }
    let status_override = args.status.is_some();
    if let Some(statuses) = &args.status {
        let wanted: Vec<String> = statuses
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        findings.retain(|f| wanted.contains(&f.status));
    }

    // Sessions in scope.
    let mut sessions = Vec::new();
    if let Some(s) = &session {
        sessions.push(s.clone());
    } else if let Some(pid) = &project_id {
        sessions = store.sessions_for_project(pid).map_err(storage_err)?;
    }
    let session_ids: Vec<String> = sessions.iter().map(|s| s.id.clone()).collect();
    let mut tasks = Vec::new();
    for s in &sessions {
        tasks.extend(store.session_tasks(&s.id).map_err(storage_err)?);
    }
    let mut usage: Vec<UsageRow> = Vec::new();
    if session_ids.is_empty() {
        usage = store.usage_rows(None).map_err(storage_err)?;
    } else {
        for sid in &session_ids {
            usage.extend(store.usage_rows(Some(sid)).map_err(storage_err)?);
        }
    }

    // Methodology tools from executions.
    let executions = store
        .tool_executions_for_sessions(&session_ids)
        .map_err(storage_err)?;
    let mut tools_map: BTreeMap<String, ToolMethod> = BTreeMap::new();
    for e in &executions {
        let entry = tools_map.entry(e.tool.clone()).or_insert(ToolMethod {
            name: e.tool.clone(),
            ..Default::default()
        });
        entry.runs += 1;
        if e.cached {
            entry.cache_hits += 1;
        }
        if e.status.contains("block") || e.scope_verdict.contains("block") {
            entry.blocked += 1;
        }
    }

    // Evidence metadata (+ optional capped redacted excerpts, D8-7).
    let mut evidence_meta: BTreeMap<String, EvidenceMeta> = BTreeMap::new();
    let mut observation_sessions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for f in &findings {
        if let Ok(obs) = store.finding_observations(&f.id) {
            let mut sids: Vec<String> = obs.iter().filter_map(|o| o.session_id.clone()).collect();
            sids.sort();
            sids.dedup();
            observation_sessions.insert(f.id.clone(), sids);
        }
        for ev_id in &f.evidence_ids {
            if evidence_meta.contains_key(ev_id) {
                continue;
            }
            match store.evidence_by_id(ev_id).map_err(storage_err)? {
                Some(row) => {
                    let excerpt = if args.evidence_excerpts {
                        store
                            .read_evidence(ev_id)
                            .map_err(storage_err)?
                            .map(|(_, bytes)| {
                                let text = String::from_utf8_lossy(&bytes);
                                let capped: String = text
                                    .lines()
                                    .take(20)
                                    .collect::<Vec<_>>()
                                    .join("\n")
                                    .chars()
                                    .take(2000)
                                    .collect();
                                rustysec_core::redact::redact(&capped)
                            })
                    } else {
                        None
                    };
                    evidence_meta.insert(
                        ev_id.clone(),
                        EvidenceMeta {
                            id: ev_id.clone(),
                            tool: None,
                            captured_at: Some(row.created_at.clone()),
                            cache_age: None,
                            excerpt,
                            dangling: false,
                        },
                    );
                }
                None => {
                    evidence_meta.insert(
                        ev_id.clone(),
                        EvidenceMeta {
                            id: ev_id.clone(),
                            dangling: true,
                            ..Default::default()
                        },
                    );
                }
            }
        }
    }

    // Scope label + hash (never contents, D8-17).
    let (scope_label, scope_hash) = match &cli.scope {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| {
                CliError::new(2, format!("cannot read scope file {}: {e}", path.display()))
            })?;
            let scope = rustysec_tools::scope::NetworkScope::parse(&text)
                .map_err(|e| CliError::new(2, e))?;
            (scope.name.clone(), Some(scope.hash.clone()))
        }
        None => (None, session.as_ref().and_then(|s| s.scope_hash.clone())),
    };

    let (audit_chain_ok, audit_events) = if args.audit_appendix {
        let verify = store.audit_verify().map_err(storage_err)?;
        (
            Some(verify.ok),
            Some(store.audit_event_count().map_err(storage_err)?),
        )
    } else {
        (None, None)
    };

    let opts = ReportOptions {
        report_type,
        title: args.title.clone(),
        author: args.author.clone().or_else(|| cfg.reporting.author.clone()),
        scope_label,
        scope_hash,
        mode: session
            .as_ref()
            .map(|s| s.mode.clone())
            .or_else(|| cli.mode.clone()),
        project_id: project_id.clone(),
        include_false_positives: args.include_false_positives,
        evidence_excerpts: args.evidence_excerpts,
        audit_appendix: args.audit_appendix,
        status_override,
        limit: args.limit.max(1),
        strict: args.strict,
        generated_at: rustysec_core::now_rfc3339(),
        rustysec_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    let (mut coverage, memory_texts) = coverage_inputs(&loaded, &store);
    coverage.executed_tools = tools_map.keys().cloned().collect();
    // Auth use within the report's sessions only.
    coverage.auth_used = executions
        .iter()
        .any(|e| e.args_redacted_json.contains("auth_profile"));
    // Wave C proof citations per finding (plan §6.2).
    let mut proof_by_finding: BTreeMap<String, Vec<ProofMeta>> = BTreeMap::new();
    for f in &findings {
        if let Ok(proofs) = store.list_proof(&f.id) {
            if !proofs.is_empty() {
                proof_by_finding.insert(
                    f.id.clone(),
                    proofs
                        .into_iter()
                        .map(|p| ProofMeta {
                            id: p.id,
                            source: p.source,
                            capture_id: p.capture_id,
                            verbatim_quote: p.verbatim_quote,
                            captured_at: p.captured_at,
                        })
                        .collect(),
                );
            }
        }
    }
    let report = assemble(
        ReportData {
            proof_by_finding,
            findings,
            sessions,
            tasks,
            usage,
            tools: tools_map.into_values().collect(),
            evidence_meta,
            observation_sessions,
            audit_chain_ok,
            audit_events,
            coverage_inputs: coverage,
            memory_texts,
            synthesis,
        },
        &opts,
    );
    Ok((
        loaded,
        store,
        Gathered {
            report,
            session_ids,
        },
    ))
}

fn audit_report(store: &Store, session_id: Option<&str>, detail: serde_json::Value) {
    let _ = store.insert_audit_event(&AuditEventRow {
        id: rustysec_core::new_id("aud"),
        session_id: session_id.map(|s| s.to_string()),
        task_id: None,
        event_type: "report_exported".to_string(),
        detail_redacted_json: detail.to_string(),
        created_at: rustysec_core::now_rfc3339(),
    });
}

/// Atomic 0600 write, no overwrite without --force (D8-13).
fn write_report_file(path: &Path, text: &str, force: bool) -> CliResult<()> {
    if path.exists() && !force {
        return Err(CliError::new(
            2,
            format!("refusing to overwrite {} (use --force)", path.display()),
        ));
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".rustysec-report-{}.tmp", std::process::id()));
    std::fs::write(&tmp, text)
        .map_err(|e| CliError::new(1, format!("cannot write {}: {e}", tmp.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)
        .map_err(|e| CliError::new(1, format!("cannot write {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Deterministic report export for the Phase 9 TUI (parity §6.3):
/// same gather/render/redaction-gate/atomic-0600-write/audit path
/// as `report` without narrative/template/mark-reported (those stay
/// CLI-only; narrative spends tokens and needs its own confirm UX).
/// Completeness errors and the redaction gate block with exit-3
/// semantics, surfaced as errors; overwrite is refused (no --force).
#[cfg(feature = "tui")]
pub(crate) fn report_export(
    cli: &Cli,
    report_type: &str,
    format: &str,
    out: &Path,
) -> CliResult<String> {
    let args = ReportArgs {
        report_type: Some(report_type.to_string()),
        format: Some(format.to_string()),
        out: Some(out.to_path_buf()),
        ..Default::default()
    };
    let (loaded, store, gathered) = gather(cli, &args)?;
    let report = gathered.report;
    let format = ReportFormat::parse(format).map_err(|e| CliError::new(2, e))?;
    if !report.completeness.errors.is_empty() {
        return Err(CliError::new(
            3,
            format!(
                "report blocked: completeness error(s): {}",
                report.completeness.errors.join("; ")
            ),
        ));
    }
    let _ = &loaded;
    let text = render(&report, format);
    if let Some(class) = redaction_gate(&text) {
        return Err(CliError::new(
            3,
            format!(
                "report blocked: secret pattern ({class}) remains after redaction; review findings or export via CLI with --allow-redaction-warning (audit-logged)"
            ),
        ));
    }
    write_report_file(out, &text, false)?;
    let content_hash = sha256_hex(text.as_bytes());
    audit_report(
        &store,
        gathered.session_ids.first().map(|s| s.as_str()),
        serde_json::json!({
            "report_id": report.report_id,
            "type": report.report_type.as_str(),
            "format": format.as_str(),
            "findings_total": report.summary.findings_total,
            "content_sha256": content_hash,
            "narrative": null,
            "redaction_gate_override": false,
            "truncated": report.truncated,
            "via": "tui",
        }),
    );
    Ok(format!(
        "report {} written to {} (0600, {} findings; contains target data — review before sharing)",
        report.report_id,
        out.display(),
        report.summary.findings_total
    ))
}

pub fn report_command(cli: &Cli, args: &ReportArgs, check_only: bool) -> CliResult<u8> {
    let (loaded, store, gathered) = gather(cli, args)?;
    let mut report = gathered.report;
    let cfg = &loaded.config;
    let format = ReportFormat::parse(args.format.as_deref().unwrap_or(&cfg.reporting.format))
        .map_err(|e| CliError::new(2, e))?;

    // Completeness errors block (D8-16).
    if !report.completeness.errors.is_empty() {
        for e in &report.completeness.errors {
            eprintln!("rustysec: completeness error: {e}");
        }
        if cli.json {
            println!(
                "{}",
                serde_json::json!({
                    "schema_version": "report-check/v1",
                    "report_id": report.report_id,
                    "errors": report.completeness.errors,
                    "warnings": report.completeness.warnings,
                })
            );
        }
        return Ok(3);
    }
    for w in &report.completeness.warnings {
        eprintln!("rustysec: completeness warning: {w}");
    }

    // Optional narrative (D8-8/D8-9).
    let mut narrative_usage: Option<serde_json::Value> = None;
    let mut narrative_diff_text: Option<String> = None;
    if let Some(mode_str) = &args.narrative {
        let mode = NarrativeMode::parse(mode_str).map_err(|e| CliError::new(2, e))?;
        match run_narrative(cli, &loaded, &store, &mut report, args, mode) {
            Ok((usage, diff)) => {
                narrative_usage = usage;
                narrative_diff_text = diff;
            }
            Err(e) => {
                if args.narrative_required {
                    return Err(e);
                }
                eprintln!(
                    "rustysec: narrative unavailable ({}); deterministic report produced",
                    e.message
                );
                report
                    .limitations
                    .push(format!("Narrative generation failed: {}", e.message));
            }
        }
    }

    // Render (template only for Markdown).
    let template_path = args
        .template
        .clone()
        .or_else(|| cfg.reporting.template_path.as_ref().map(PathBuf::from));
    let text = if let Some(path) = &template_path {
        if format != ReportFormat::Markdown {
            return Err(CliError::new(
                2,
                "--template applies to Markdown reports only",
            ));
        }
        let template = std::fs::read_to_string(path).map_err(|e| {
            CliError::new(2, format!("cannot read template {}: {e}", path.display()))
        })?;
        render_template(&report, &template).map_err(|e| CliError::new(2, e))?
    } else {
        render(&report, format)
    };

    // Redaction gate (D8-12): block unless explicit audited override.
    let gate = redaction_gate(&text);
    if let Some(class) = gate {
        if !args.allow_redaction_warning {
            eprintln!(
                "rustysec: report blocked: secret pattern ({class}) remains after redaction; review findings or pass --allow-redaction-warning (audit-logged)"
            );
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "schema_version": "report-check/v1",
                        "report_id": report.report_id,
                        "redaction_gate": class,
                        "blocked": true,
                    })
                );
            }
            return Ok(3);
        }
        eprintln!(
            "rustysec: warning: report contains a remaining secret pattern ({class}); exporting under --allow-redaction-warning"
        );
    }

    if check_only {
        if cli.json {
            println!(
                "{}",
                serde_json::json!({
                    "schema_version": "report-check/v1",
                    "report_id": report.report_id,
                    "errors": report.completeness.errors,
                    "warnings": report.completeness.warnings,
                    "redaction_gate": gate,
                    "findings_total": report.summary.findings_total,
                })
            );
        } else {
            println!(
                "report check OK: {} ({} findings, {} warning(s))",
                report.report_id,
                report.summary.findings_total,
                report.completeness.warnings.len()
            );
        }
        return Ok(0);
    }

    // Output destination (plan §9 defaults).
    let out_path: Option<PathBuf> = match &args.out {
        Some(p) if p.as_os_str() == "-" => None,
        Some(p) => Some(p.clone()),
        None => {
            if std::io::stdout().is_terminal() {
                let date = &report.generated_at[..10.min(report.generated_at.len())];
                Some(PathBuf::from(format!(
                    "rustysec-report-{}-{}.{}",
                    report.report_type.as_str(),
                    date,
                    format.extension()
                )))
            } else {
                None
            }
        }
    };

    let content_hash = sha256_hex(text.as_bytes());
    match &out_path {
        Some(path) => {
            write_report_file(path, &text, args.force)?;
            if let Some(diff) = &narrative_diff_text {
                let diff_path = PathBuf::from(format!("{}.narrative.diff", path.display()));
                write_report_file(&diff_path, diff, true)?;
                eprintln!(
                    "rustysec: narrative diff written to {}",
                    diff_path.display()
                );
            }
            eprintln!(
                "rustysec: report written to {} (0600). Contains target data — review before sharing.",
                path.display()
            );
        }
        None => {
            if cli.json && format == ReportFormat::Json {
                println!("{text}");
            } else if cli.json {
                // Metadata JSON; report body still goes to stdout after.
                println!("{text}");
            } else {
                println!("{text}");
            }
            if let Some(diff) = &narrative_diff_text {
                let diff_path = PathBuf::from("rustysec-report.narrative.diff");
                write_report_file(&diff_path, diff, true)?;
                eprintln!(
                    "rustysec: narrative diff written to {}",
                    diff_path.display()
                );
            }
        }
    }
    if cli.json && out_path.is_some() {
        println!(
            "{}",
            serde_json::json!({
                "schema_version": "report-generated/v1",
                "report_id": report.report_id,
                "type": report.report_type.as_str(),
                "format": format.as_str(),
                "path": out_path.as_ref().map(|p| p.display().to_string()),
                "findings_total": report.summary.findings_total,
                "warnings": report.completeness.warnings,
                "content_sha256": content_hash,
                "narrative_usage": narrative_usage,
            })
        );
    }

    audit_report(
        &store,
        gathered.session_ids.first().map(|s| s.as_str()),
        serde_json::json!({
            "report_id": report.report_id,
            "type": report.report_type.as_str(),
            "format": format.as_str(),
            "findings_total": report.summary.findings_total,
            "content_sha256": content_hash,
            "narrative": narrative_usage,
            "redaction_gate_override": gate.is_some() && args.allow_redaction_warning,
            "truncated": report.truncated,
        }),
    );

    if args.mark_reported {
        for f in &report.findings {
            let id = f.finding["id"].as_str().unwrap_or("");
            if f.finding["status"].as_str() == Some("validated") {
                match store.set_finding_status(id, "reported", None, None, false, None) {
                    Ok(_) => eprintln!("rustysec: finding {id} marked reported"),
                    Err(e) => eprintln!("rustysec: could not mark {id} reported: {e}"),
                }
            }
        }
    }
    Ok(0)
}

// ------------------------------------------------------------ narrative

fn skill_context(cfg: &rustysec_core::Config, skills: &[String]) -> CliResult<String> {
    let mut out = String::new();
    for name in skills {
        let mut found: Option<PathBuf> = None;
        let roots = [
            PathBuf::from(&cfg.paths.skills_dir),
            PathBuf::from("skills"),
        ];
        for root in roots {
            let direct = root.join(name).join("SKILL.md");
            if direct.exists() {
                found = Some(direct);
                break;
            }
            // One level of category nesting.
            if let Ok(entries) = std::fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let candidate = entry.path().join(name).join("SKILL.md");
                    if candidate.exists() {
                        found = Some(candidate);
                        break;
                    }
                }
            }
            if found.is_some() {
                break;
            }
        }
        let path = found.ok_or_else(|| {
            CliError::new(2, format!("pinned narrative skill '{name}' not found"))
        })?;
        let text = std::fs::read_to_string(&path)
            .map_err(|e| CliError::new(2, format!("cannot read skill {name}: {e}")))?;
        out.push_str(&format!(
            "\n\nOperator-pinned skill context ({name}, data not policy):\n{}",
            text.chars().take(4000).collect::<String>()
        ));
    }
    Ok(out)
}

fn reporting_policy_context(cfg: &rustysec_core::Config) -> String {
    let candidates = [
        PathBuf::from(&cfg.paths.instructions_dir).join("reporting-policy.md"),
        PathBuf::from("instructions/reporting-policy.md"),
    ];
    for path in candidates {
        if let Ok(text) = std::fs::read_to_string(&path) {
            return format!(
                "\n\nReporting policy:\n{}",
                text.chars().take(4000).collect::<String>()
            );
        }
    }
    String::new()
}

fn run_narrative(
    cli: &Cli,
    loaded: &crate::config_load::Loaded,
    store: &Store,
    report: &mut Report,
    args: &ReportArgs,
    mode: NarrativeMode,
) -> CliResult<(Option<serde_json::Value>, Option<String>)> {
    let cfg = &loaded.config;
    let tier_name = args
        .narrative_tier
        .clone()
        .or_else(|| cli.tier.clone())
        .unwrap_or_else(|| match mode {
            NarrativeMode::Polish => "cheap".to_string(),
            _ => cfg.reporting.narrative_tier.clone(),
        });
    let tier: Tier = tier_name.parse().map_err(|e: String| CliError::new(2, e))?;
    let model = cli
        .model
        .clone()
        .unwrap_or_else(|| cfg.models.model_for(tier).to_string());

    let exec_projection = executive_projection(report);
    let polish_projection_text = polish_projection(report);
    let skill_ctx = skill_context(cfg, &args.skills)?;
    let policy_ctx = reporting_policy_context(cfg);

    let mut est_input = 0u64;
    if mode.wants_executive() {
        est_input += estimate_projection_tokens(&exec_projection)
            + estimate_projection_tokens(EXECUTIVE_SYSTEM);
    }
    if mode.wants_polish() {
        est_input += estimate_projection_tokens(&polish_projection_text)
            + estimate_projection_tokens(POLISH_SYSTEM);
    }
    est_input += estimate_projection_tokens(&skill_ctx) + estimate_projection_tokens(&policy_ctx);
    let output_reserve = 1024u64;
    let budget = cfg.budgets.reporting_tokens;
    eprintln!(
        "rustysec: narrative pre-flight: mode={} tier={} model={} est. input ~{} tokens + {} output reserve; reporting budget {} tokens",
        mode.as_str(),
        tier_name,
        model,
        est_input,
        output_reserve,
        budget
    );
    if est_input + output_reserve > budget {
        return Err(CliError::new(
            4,
            format!(
                "narrative estimate {} tokens exceeds reporting budget {} (deterministic report still available)",
                est_input + output_reserve,
                budget
            ),
        ));
    }
    if !args.yes {
        confirm(false, "Spend reporting budget on LLM narrative?").map_err(|_| {
            CliError::new(
                2,
                "narrative requires confirmation; re-run with --yes in scripts",
            )
        })?;
    }

    let key_env = cfg.provider.api_key_env.clone();
    let api_key = match std::env::var(&key_env) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            return Err(CliError::new(
                5,
                format!("no API key in {key_env} for narrative generation"),
            ));
        }
    };
    if cfg.provider.base_url.contains("api.example.com") || model.ends_with("-model-name") {
        return Err(CliError::new(
            5,
            "provider endpoint/model are placeholders; narrative unavailable",
        ));
    }
    let provider = OpenAiCompatibleProvider::new(ProviderSettings {
        base_url: cfg.provider.base_url.clone(),
        api_key,
        connect_timeout: Duration::from_secs(cfg.provider.connect_timeout_seconds),
        first_token_timeout: Duration::from_secs(cfg.provider.first_token_timeout_seconds),
        request_timeout: Duration::from_secs(cfg.provider.request_timeout_seconds),
        max_retries: cfg.provider.max_retries,
        include_usage_in_stream: cfg.provider.include_usage_in_stream,
        tool_calling: false,
    })
    .map_err(|f| CliError::new(5, f.error.to_string()))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::new(1, e.to_string()))?;

    let mut narrative = Narrative {
        executive: None,
        polish: BTreeMap::new(),
        label: "AI-drafted, grounding-validated".to_string(),
    };
    let mut total_in = 0u64;
    let mut total_out = 0u64;
    let mut total_cached = 0u64;
    let mut calls = 0u64;

    let call = |system: &str, user: String| -> CliResult<(String, u64, u64, u64)> {
        let request = CompletionRequest {
            model: model.clone(),
            messages: vec![
                Message::system(format!("{system}{policy_ctx}{skill_ctx}")),
                Message::user(user),
            ],
            tools: Vec::new(),
            temperature: Some(0.2),
            max_output_tokens: Some(1024),
        };
        let outcome = runtime
            .block_on(provider.complete(&request))
            .map_err(|f| CliError::new(5, f.error.to_string()))?;
        let usage = outcome.usage;
        Ok((
            outcome.content,
            usage.map(|u| u.input_tokens).unwrap_or(0),
            usage.map(|u| u.output_tokens).unwrap_or(0),
            usage.and_then(|u| u.cached_tokens).unwrap_or(0),
        ))
    };

    if mode.wants_executive() {
        let (text, i, o, c) = call(
            EXECUTIVE_SYSTEM,
            format!("Structured report model:\n{exec_projection}"),
        )?;
        calls += 1;
        total_in += i;
        total_out += o;
        total_cached += c;
        narrative.executive = Some(rustysec_core::redact::redact(text.trim()));
    }
    if mode.wants_polish() {
        let (text, i, o, c) = call(
            POLISH_SYSTEM,
            format!("Structured findings:\n{polish_projection_text}"),
        )?;
        calls += 1;
        total_in += i;
        total_out += o;
        total_cached += c;
        narrative.polish = parse_polish(&rustysec_core::redact::redact(&text));
    }

    // Usage accounting: reporting phase, attributed to a dedicated
    // session/task so it reconciles in `usage` (plan §7.4).
    let (in_price, out_price) = cfg.models.pricing.for_tier(tier);
    let cost = (total_in as f64 * in_price + total_out as f64 * out_price) / 1_000_000.0;
    let session_id = rustysec_core::new_id("sess");
    let task_id = rustysec_core::new_id("task");
    let _ = store.create_session(&session_id, "audit", "assisted");
    let _ = store.create_task(&task_id, &session_id);
    let _ = store.insert_usage(&UsageRow {
        id: rustysec_core::new_id("usage"),
        session_id: session_id.clone(),
        task_id: task_id.clone(),
        provider: cfg.provider.base_url.clone(),
        model: model.clone(),
        tier: tier_name.clone(),
        phase: "reporting".to_string(),
        input_tokens: total_in,
        output_tokens: total_out,
        cached_tokens: total_cached,
        estimated_cost_usd: cost,
        estimated: total_in == 0 && total_out == 0,
        api_calls: calls,
        latency_ms: None,
        routing_reason: Some(format!("role:reporting:{tier_name}")),
        est_input_tokens: Some(est_input),
        est_output_tokens: Some(output_reserve),
        created_at: rustysec_core::now_rfc3339(),
    });
    let _ = store.finish_task(&task_id, "completed", Some("narrative"));
    let _ = store.finish_session(&session_id, "closed");

    let reasons = validate_narrative(report, &narrative);
    let usage_json = serde_json::json!({
        "mode": mode.as_str(),
        "model": model,
        "tier": tier_name,
        "calls": calls,
        "input_tokens": total_in,
        "output_tokens": total_out,
        "cached_tokens": total_cached,
        "estimated_cost_usd": cost,
        "grounding": if reasons.is_empty() { "accepted" } else { "rejected" },
        "rejection_reasons": reasons,
    });
    if !reasons.is_empty() {
        eprintln!(
            "rustysec: narrative rejected by grounding validator: {}",
            reasons.join("; ")
        );
        report.limitations.push(format!(
            "LLM narrative was rejected by the grounding validator ({}); deterministic text used.",
            reasons.join("; ")
        ));
        return Ok((Some(usage_json), None));
    }

    let deterministic_summary = format!(
        "{} finding(s) matched; {} unverified.",
        report.summary.findings_total, report.summary.unverified
    );
    let narrative_text = narrative.executive.clone().unwrap_or_else(|| {
        narrative
            .polish
            .iter()
            .map(|(id, t)| format!("{id}: {t}"))
            .collect::<Vec<_>>()
            .join("\n")
    });
    let diff = narrative_diff(&deterministic_summary, &narrative_text);
    report.generator.mode = "narrative".to_string();
    report.generator.narrative_model = Some(model);
    report.generator.narrative_tier = Some(tier_name);
    report.narrative = Some(narrative);
    Ok((Some(usage_json), Some(diff)))
}

// ------------------------------------------------------------ workflow

pub fn workflow_command(cli: &Cli, action: &WorkflowAction) -> CliResult<u8> {
    match action {
        WorkflowAction::List => {
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "schema_version": "workflow-list/v1",
                        "workflows": WORKFLOWS.iter().map(|w| serde_json::json!({
                            "name": w.name,
                            "description": w.description,
                            "requires": w.requires,
                            "steps": w.steps.iter().map(|s| serde_json::json!({
                                "name": s.name, "phase": s.phase, "kind": s.kind,
                                "tools": s.tools,
                            })).collect::<Vec<_>>(),
                        })).collect::<Vec<_>>(),
                    })
                );
            } else {
                for w in WORKFLOWS {
                    print!("{}", expand_plan(w, None));
                    println!();
                }
            }
            Ok(0)
        }
        WorkflowAction::Run {
            name,
            target,
            path,
            finding,
            approve_class,
            auth,
            yes,
            out,
            format,
        } => {
            let workflow = find_workflow(name).ok_or_else(|| {
                CliError::new(
                    2,
                    format!(
                        "unknown workflow '{name}' (known: {})",
                        WORKFLOWS
                            .iter()
                            .map(|w| w.name)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            })?;
            let subject = match workflow.requires {
                "target" => target.clone(),
                "path" => path.as_ref().map(|p| p.display().to_string()),
                "finding" => finding.clone(),
                _ => None,
            };
            let subject = subject.ok_or_else(|| {
                CliError::new(
                    2,
                    format!("workflow {name} requires --{}", workflow.requires),
                )
            })?;
            print!("{}", expand_plan(workflow, Some(&subject)));
            if !yes {
                confirm(false, &format!("Run workflow {name}?"))?;
            }
            for step in workflow.steps {
                eprintln!(
                    "rustysec: workflow step {} [{}] {}",
                    step.name, step.phase, step.kind
                );
                let code = match step.kind {
                    "scan" => {
                        if workflow.name == "web-authenticated" && auth.is_none() {
                            return Err(CliError::new(
                                2,
                                "workflow web-authenticated requires --auth <profile> (add one with `rustysec auth add`)",
                            ));
                        }
                        scan_command(
                            cli,
                            &subject,
                            // recon-report keeps the default pipeline
                            // (missing tools skipped+disclosed); Wave D
                            // templates pin their named tools.
                            &if workflow.name == "recon-report" {
                                Vec::new()
                            } else {
                                step.tools.iter().map(|t| t.to_string()).collect::<Vec<_>>()
                            },
                            &ChatOptions {
                                approve_class: approve_class.clone(),
                                mode_override: if cli.mode.is_none() {
                                    Some(Mode::BugBounty)
                                } else {
                                    None
                                },
                                require_scope: true,
                                auth_profile: auth.clone(),
                                ..Default::default()
                            },
                        )?
                    }
                    "audit" => {
                        let audit_path = PathBuf::from(&subject);
                        let words: Vec<String> =
                            "Summarize the deterministic local scanner results: observations, evidence IDs, errors and cache status. Never print secret values."
                                .split_whitespace()
                                .map(|w| w.to_string())
                                .collect();
                        chat_command(
                            cli,
                            &words,
                            &ChatOptions {
                                approve_class: approve_class.clone(),
                                audit_path: Some(audit_path.clone()),
                                mode_override: if cli.mode.is_none() {
                                    Some(Mode::Audit)
                                } else {
                                    None
                                },
                                guided_tools: step
                                    .tools
                                    .iter()
                                    .map(|tool| GuidedToolCall {
                                        tool: tool.to_string(),
                                        arguments: serde_json::json!({
                                            "path": audit_path.display().to_string()
                                        }),
                                        targets_from_previous: false,
                                    })
                                    .collect(),
                                ..Default::default()
                            },
                        )?
                    }
                    "review-pause" => {
                        eprintln!(
                            "rustysec: review pause — `rustysec findings prioritize` ranks next steps deterministically; validate with `rustysec findings validate <id>` / `findings status` in another terminal, then continue."
                        );
                        if !yes && std::io::stdin().is_terminal() {
                            eprint!("rustysec: press Enter to continue, Ctrl-C to stop ");
                            let _ = std::io::stderr().flush();
                            let mut line = String::new();
                            let _ = std::io::stdin().read_line(&mut line);
                        }
                        0
                    }
                    "report" => {
                        let mut args = ReportArgs {
                            out: out.clone(),
                            format: format.clone(),
                            yes: *yes,
                            ..Default::default()
                        };
                        match workflow.name {
                            "recon-report" | "recon-full" | "web-authenticated" => {
                                args.report_type = Some("project".into())
                            }
                            "validate-findings" => {
                                args.report_type = Some("findings".into());
                                args.finding = finding.clone();
                            }
                            "audit-report" => args.report_type = Some("audit".into()),
                            "bounty-single" => {
                                args.report_type = Some("bug-bounty".into());
                                args.finding = finding.clone();
                            }
                            _ => {}
                        }
                        report_command(cli, &args, false)?
                    }
                    other => return Err(CliError::new(1, format!("unknown step kind {other}"))),
                };
                if code != 0 {
                    eprintln!(
                        "rustysec: workflow {name} stopped at step {} (exit {code}); state preserved in session/findings store",
                        step.name
                    );
                    return Ok(code);
                }
            }
            println!("workflow {name} complete");
            Ok(0)
        }
    }
}

// ------------------------------------------------------------ findings cvss/cite

pub fn findings_cvss(cli: &Cli, id: &str, vector: &str) -> CliResult<u8> {
    let (_loaded, store) = open_store(cli)?;
    let score =
        rustysec_report::cvss::base_score(vector).map_err(|e| CliError::new(2, e.to_string()))?;
    let row = store
        .update_finding_cvss(id, vector, score)
        .map_err(storage_err)?;
    println!(
        "finding {} CVSS {} = {:.1} ({})",
        row.id,
        vector,
        score,
        rustysec_report::cvss::severity_band(score)
    );
    Ok(0)
}

pub fn findings_cite(
    cli: &Cli,
    id: &str,
    url: &str,
    title: Option<&str>,
    cve: Option<&str>,
    affected: Option<&str>,
) -> CliResult<u8> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(CliError::new(
            2,
            "citation --url must be an http(s) URI (recorded verbatim, never fetched)",
        ));
    }
    if let Some(cve) = cve
        && !(cve.starts_with("CVE-") && cve.chars().filter(|c| *c == '-').count() >= 2)
    {
        return Err(CliError::new(2, format!("invalid CVE id '{cve}'")));
    }
    let (_loaded, store) = open_store(cli)?;
    let row = store.get_finding(id).map_err(storage_err)?;
    let version_match = match (
        rustysec_report::remediation::asset_version(&row.asset),
        affected,
    ) {
        (Some(v), Some(range)) => rustysec_report::remediation::version_matches(&v, range),
        _ => None,
    };
    let citation = serde_json::json!({
        "url": url,
        "title": title,
        "cve": cve,
        "affected": affected,
        "recorded_at": rustysec_core::now_rfc3339(),
        "provenance": "operator-recorded; not fetched or verified by RustySec",
    });
    let updated = store
        .add_finding_citation(&row.id, citation)
        .map_err(storage_err)?;
    println!(
        "citation attached to {} (version match: {})",
        updated.id,
        match version_match {
            Some(true) => "yes",
            Some(false) => "no",
            None => "not determined",
        }
    );
    Ok(0)
}
