//! Phase 11 Wave A CLI (deep-hunting plan §4.3): engagement
//! new/list/show/archive/export, graph assets/edges/coverage/gaps/
//! exploration, intent list/show/approve/skip/propose. All offline;
//! no provider call, no tool execution. The graph sink below wires
//! gated executions into the engagement graph when chat/scan/audit
//! run with `--engagement`.

use crate::phase6_cli::{open_store, storage_err};
use crate::{Cli, CliError, CliResult};
use clap::Subcommand;
use rustysec_storage::{
    GraphIngest, IngestAsset, IngestCoverage, IngestEdge, IntentProposal, Store,
};
use rustysec_tools::observations::{GraphSink, GraphWrite, GraphWriteReport};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Subcommand, Debug)]
pub enum EngagementAction {
    /// Create an engagement bound to a scope file hash (offline)
    New {
        /// Engagement name (unique)
        #[arg(long)]
        name: String,
        /// Scope file path (or use global --scope / config scope)
        #[arg(long = "scope-file")]
        scope_file: Option<PathBuf>,
        /// Engagement token budget cap (intents must fit)
        #[arg(long = "budget-tokens")]
        budget_tokens: Option<u64>,
    },
    /// List engagements
    List {
        #[arg(long)]
        all: bool,
    },
    /// Show one engagement with graph counts
    Show { engagement: String },
    /// Archive an engagement (graph writes stop; data retained)
    Archive { engagement: String },
    /// Export redacted engagement bundle JSON (target-sensitive)
    Export {
        engagement: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum GraphAction {
    /// List assets in the engagement graph
    Assets {
        #[arg(long)]
        engagement: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long, default_value_t = 200)]
        limit: u64,
    },
    /// List asset edges
    Edges {
        #[arg(long)]
        engagement: String,
        #[arg(long, default_value_t = 200)]
        limit: u64,
    },
    /// Coverage ledger cells (asset x vuln-class x auth-state)
    Coverage {
        #[arg(long)]
        engagement: String,
        #[arg(long, default_value_t = 500)]
        limit: u64,
    },
    /// Applicable cells not yet tested (untested/queued)
    Gaps {
        #[arg(long)]
        engagement: String,
        /// Auth state dimension (repeatable; default unauthenticated + authenticated)
        #[arg(long = "auth-state")]
        auth_states: Vec<String>,
        #[arg(long, default_value_t = 200)]
        limit: u64,
    },
    /// Wave F attack chains (deterministic correlation, proof-per-link)
    Chains {
        #[arg(long)]
        engagement: String,
        /// Only validated chains (proof per finding link)
        #[arg(long)]
        validated: bool,
    },
    /// Wave F prioritized open intents (transparent score components)
    Prioritize {
        #[arg(long)]
        engagement: String,
        #[arg(long, default_value_t = 20)]
        limit: u64,
    },
    /// Exploration log (one row per gated execution)
    Exploration {
        #[arg(long)]
        engagement: String,
        #[arg(long, default_value_t = 100)]
        limit: u64,
    },
}

#[derive(Subcommand, Debug)]
pub enum IntentAction {
    /// List intents (priority order)
    List {
        #[arg(long)]
        engagement: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: u64,
    },
    /// Show one intent
    Show { intent: String },
    /// Approve a proposed intent (tool-call approval still applies
    /// at execution; intrusive stays approve-each)
    Approve { intent: String },
    /// Skip a proposed/approved/blocked intent
    Skip { intent: String },
    /// Propose an intent (operator; validated + dedup-coalesced)
    Propose {
        #[arg(long)]
        engagement: String,
        /// recon|enumerate|fingerprint|crawl|discover|validate|chain|report|archive|certs|dns|js|params
        #[arg(long)]
        kind: String,
        /// Asset id in the engagement graph
        #[arg(long)]
        asset: Option<String>,
        #[arg(long = "vuln-class")]
        vuln_class: Option<String>,
        #[arg(long = "auth-state", default_value = "unauthenticated")]
        auth_state: String,
        #[arg(long)]
        skill: Option<String>,
        #[arg(long = "risk-class", default_value = "network-active")]
        risk_class: String,
        #[arg(long, default_value_t = 0)]
        priority: i64,
        #[arg(long = "budget-tokens")]
        budget_tokens: Option<u64>,
        #[arg(long = "budget-tools")]
        budget_tools: Option<u64>,
        #[arg(long = "budget-seconds")]
        budget_seconds: Option<u64>,
    },
}

fn print_json(value: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into())
    );
}

pub fn engagement_command(cli: &Cli, action: &EngagementAction) -> CliResult<u8> {
    let (loaded, store) = open_store(cli)?;
    match action {
        EngagementAction::New {
            name,
            scope_file,
            budget_tokens,
        } => {
            let scope_path = scope_file
                .clone()
                .or_else(|| cli.scope.clone())
                .or_else(|| {
                    loaded
                        .config
                        .scope
                        .scope_file
                        .as_ref()
                        .map(|p| crate::config_load::expand_home(p))
                })
                .or_else(|| {
                    loaded
                        .config
                        .security
                        .default_scope_path
                        .as_ref()
                        .map(|p| crate::config_load::expand_home(p))
                })
                .ok_or_else(|| {
                    CliError::new(
                        2,
                        "engagement new requires a scope file (--scope-file or global --scope): engagements are bound to a scope hash",
                    )
                })?;
            let text = std::fs::read_to_string(&scope_path).map_err(|e| {
                CliError::new(
                    2,
                    format!("cannot read scope file {}: {e}", scope_path.display()),
                )
            })?;
            let scope = rustysec_tools::scope::NetworkScope::parse(&text).map_err(|e| {
                CliError::new(
                    2,
                    format!("invalid scope file {}: {e}", scope_path.display()),
                )
            })?;
            let mode = cli
                .mode
                .clone()
                .unwrap_or_else(|| loaded.config.agent.mode.clone());
            let autonomy = cli
                .autonomy
                .clone()
                .unwrap_or_else(|| loaded.config.agent.autonomy.clone());
            let eng = store
                .create_engagement(
                    name,
                    &scope.hash,
                    scope.name.as_deref(),
                    &mode,
                    &autonomy,
                    *budget_tokens,
                )
                .map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::to_value(&eng).unwrap_or_default());
            } else {
                println!(
                    "engagement {} '{}' created (scope {} hash {}…, mode {}, autonomy {})",
                    eng.id,
                    eng.name,
                    eng.scope_label.as_deref().unwrap_or("unnamed"),
                    &eng.scope_hash[..12.min(eng.scope_hash.len())],
                    eng.mode,
                    eng.autonomy
                );
                println!(
                    "bind runs with: rustysec scan <target> --scope <scope.toml> --engagement {}",
                    eng.name
                );
            }
            Ok(0)
        }
        EngagementAction::List { all } => {
            let rows = store.list_engagements(*all).map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({"engagements": rows}));
            } else if rows.is_empty() {
                println!(
                    "no engagements (create one: rustysec engagement new --name <name> --scope-file scope.toml)"
                );
            } else {
                for eng in &rows {
                    let counts = store.engagement_counts(&eng.id).map_err(storage_err)?;
                    println!(
                        "{}  {:<24} {:<8} mode={} autonomy={} assets={} coverage_tested={} intents_open={} scope={}…",
                        eng.id,
                        eng.name,
                        eng.status,
                        eng.mode,
                        eng.autonomy,
                        counts.assets,
                        counts.coverage_tested,
                        counts.intents_open,
                        &eng.scope_hash[..12.min(eng.scope_hash.len())]
                    );
                }
            }
            Ok(0)
        }
        EngagementAction::Show { engagement } => {
            let eng = store.get_engagement(engagement).map_err(storage_err)?;
            let counts = store.engagement_counts(&eng.id).map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({"engagement": eng, "counts": counts}));
            } else {
                println!("engagement {} '{}' [{}]", eng.id, eng.name, eng.status);
                println!(
                    "  scope: {} (hash {}…)",
                    eng.scope_label.as_deref().unwrap_or("unnamed"),
                    &eng.scope_hash[..12.min(eng.scope_hash.len())]
                );
                println!(
                    "  mode={} autonomy={} budget_tokens={}",
                    eng.mode,
                    eng.autonomy,
                    eng.budget_tokens
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "(none)".into())
                );
                println!(
                    "  assets={} edges={} exploration={} intents={} (open {}) coverage_cells={} tested={} findings={}",
                    counts.assets,
                    counts.edges,
                    counts.exploration,
                    counts.intents_total,
                    counts.intents_open,
                    counts.coverage_cells,
                    counts.coverage_tested,
                    counts.findings
                );
                if let Ok(syn) = rustysec_report::synthesis::from_store(&store, &eng.id) {
                    println!(
                        "  synthesis: coverage {:.1}% tested ({}/{}) chains={} ({} validated) proof-bound validated {}/{} usage_tokens={}",
                        syn.coverage.tested_percent,
                        syn.coverage.tested_cells,
                        syn.coverage.applicable_cells,
                        syn.chains.len(),
                        syn.chains_validated,
                        syn.proof.proof_bound_validated,
                        syn.proof.validated_findings,
                        syn.usage_tokens
                    );
                }
                println!("  created={} updated={}", eng.created_at, eng.updated_at);
            }
            Ok(0)
        }
        EngagementAction::Archive { engagement } => {
            let eng = store.archive_engagement(engagement).map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::to_value(&eng).unwrap_or_default());
            } else {
                println!(
                    "engagement {} '{}' archived (graph retained, writes stopped)",
                    eng.id, eng.name
                );
            }
            Ok(0)
        }
        EngagementAction::Export { engagement, out } => {
            let eng = store.get_engagement(engagement).map_err(storage_err)?;
            let bundle = store.export_engagement(&eng.id).map_err(storage_err)?;
            let text = serde_json::to_string_pretty(&bundle).unwrap_or_default();
            match out {
                Some(path) => {
                    std::fs::write(path, &text).map_err(|e| {
                        CliError::new(1, format!("cannot write {}: {e}", path.display()))
                    })?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ =
                            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                    }
                    eprintln!(
                        "rustysec: engagement export written to {} (0600; target-sensitive, secrets redacted)",
                        path.display()
                    );
                }
                None => println!("{text}"),
            }
            Ok(0)
        }
    }
}

pub fn graph_command(cli: &Cli, action: &GraphAction) -> CliResult<u8> {
    let (_loaded, store) = open_store(cli)?;
    match action {
        GraphAction::Assets {
            engagement,
            kind,
            limit,
        } => {
            let eng = store.get_engagement(engagement).map_err(storage_err)?;
            let rows = store
                .list_assets(&eng.id, kind.as_deref(), *limit)
                .map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({"engagement": eng.name, "assets": rows}));
            } else if rows.is_empty() {
                println!(
                    "no assets yet (run scan/chat/audit with --engagement {})",
                    eng.name
                );
            } else {
                for asset in &rows {
                    println!(
                        "{:<12} {:<70} first={} last={} via {}",
                        asset.kind,
                        asset.canonical,
                        asset.first_seen,
                        asset.last_seen,
                        asset.source
                    );
                }
                println!("{} asset(s) shown", rows.len());
            }
            Ok(0)
        }
        GraphAction::Edges { engagement, limit } => {
            let eng = store.get_engagement(engagement).map_err(storage_err)?;
            let rows = store.list_edges(&eng.id, *limit).map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({"engagement": eng.name, "edges": rows}));
            } else {
                for edge in &rows {
                    println!("{} --{}--> {}", edge.src, edge.kind, edge.dst);
                }
                println!("{} edge(s) shown", rows.len());
            }
            Ok(0)
        }
        GraphAction::Coverage { engagement, limit } => {
            let eng = store.get_engagement(engagement).map_err(storage_err)?;
            let rows = store.list_coverage(&eng.id, *limit).map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({"engagement": eng.name, "coverage": rows}));
            } else if rows.is_empty() {
                println!(
                    "no coverage cells yet (cells are derived from evidence-backed execution)"
                );
            } else {
                for cell in &rows {
                    println!(
                        "{:<16} {:<55} {:<18} {:<22} {}",
                        cell.state, cell.asset, cell.vuln_class, cell.auth_state, cell.updated_at
                    );
                }
                println!(
                    "{} cell(s); tested-clean = tested with evidence, not a secure claim",
                    rows.len()
                );
            }
            Ok(0)
        }
        GraphAction::Gaps {
            engagement,
            auth_states,
            limit,
        } => {
            let eng = store.get_engagement(engagement).map_err(storage_err)?;
            let states = if auth_states.is_empty() {
                vec!["unauthenticated".to_string(), "authenticated".to_string()]
            } else {
                auth_states.clone()
            };
            for state in &states {
                if !rustysec_core::coverage::valid_auth_state(state) {
                    return Err(CliError::new(2, format!("invalid --auth-state '{state}'")));
                }
            }
            let rows = store
                .coverage_gaps(&eng.id, &states, *limit)
                .map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({"engagement": eng.name, "gaps": rows}));
            } else if rows.is_empty() {
                println!("no coverage gaps for auth states [{}]", states.join(", "));
            } else {
                for gap in &rows {
                    println!(
                        "{:<12} {:<55} {:<18} {:<22} {}",
                        gap.state, gap.asset, gap.vuln_class, gap.auth_state, gap.asset_kind
                    );
                }
                println!(
                    "{} gap(s) shown (applicable cells not yet tested)",
                    rows.len()
                );
            }
            Ok(0)
        }
        GraphAction::Chains {
            engagement,
            validated,
        } => {
            let syn =
                rustysec_report::synthesis::from_store(&store, engagement).map_err(storage_err)?;
            let chains: Vec<_> = syn
                .chains
                .iter()
                .filter(|c| !validated || c.status == "validated")
                .collect();
            if cli.json {
                print_json(&serde_json::json!({
                    "engagement": syn.engagement_name,
                    "chains_validated": syn.chains_validated,
                    "chains_unverified": syn.chains_unverified,
                    "coverage": syn.coverage,
                    "proof": syn.proof,
                    "chains": chains,
                    "note": "validated requires proof per finding link (DH-18); asset links are graph observations",
                }));
            } else {
                println!(
                    "engagement '{}': coverage {:.1}% tested ({}/{} cells), proof-bound validated {}/{}, chains {} validated / {} unverified",
                    syn.engagement_name,
                    syn.coverage.tested_percent,
                    syn.coverage.tested_cells,
                    syn.coverage.applicable_cells,
                    syn.proof.proof_bound_validated,
                    syn.proof.validated_findings,
                    syn.chains_validated,
                    syn.chains_unverified
                );
                if chains.is_empty() {
                    println!(
                        "no chains derived (correlation needs findings plus graph surface; nothing is fabricated)"
                    );
                }
                for chain in chains {
                    println!(
                        "[{}] {} {} (rule {}, source {}, severity hint {})",
                        chain.status.to_ascii_uppercase(),
                        chain.id,
                        chain.title,
                        chain.rule,
                        chain.source,
                        chain.severity_hint
                    );
                    for link in &chain.links {
                        println!(
                            "  - {}: {} — {} [{}]{} proof={}",
                            link.role,
                            link.label,
                            link.asset,
                            link.proof_state,
                            link.finding_id
                                .as_ref()
                                .map(|id| format!(" finding={id}"))
                                .unwrap_or_default(),
                            if link.proof_ids.is_empty() {
                                "none".to_string()
                            } else {
                                link.proof_ids.join(",")
                            }
                        );
                    }
                    for missing in &chain.missing_proof {
                        println!("  - missing proof: {missing}");
                    }
                }
            }
            Ok(0)
        }
        GraphAction::Prioritize { engagement, limit } => {
            let syn =
                rustysec_report::synthesis::from_store(&store, engagement).map_err(storage_err)?;
            let items: Vec<_> = syn
                .prioritized_intents
                .iter()
                .take(*limit as usize)
                .collect();
            if cli.json {
                print_json(&serde_json::json!({
                    "engagement": syn.engagement_name,
                    "open_intents": syn.open_intents,
                    "awaiting_approval": syn.awaiting_approval,
                    "formula": "score = asset_value(0-25) + coverage_gap(0-25) + signal_strength(0-35) + cost_efficiency(0-15)",
                    "prioritized_intents": items,
                }));
            } else {
                println!(
                    "prioritized open intents for '{}' ({} open, {} awaiting approval)",
                    syn.engagement_name, syn.open_intents, syn.awaiting_approval
                );
                println!(
                    "score = asset_value(0-25) + coverage_gap(0-25) + signal_strength(0-35) + cost_efficiency(0-15); disclosed tables, not model-ranked"
                );
                if items.is_empty() {
                    println!("no open intents");
                }
                for item in items {
                    println!(
                        "score={:<3} {} {:<10} {:<11} class={:<16} risk={:<15} asset={}",
                        item.score,
                        item.intent_id,
                        item.status,
                        item.kind,
                        item.vuln_class.as_deref().unwrap_or("-"),
                        item.risk_class,
                        item.asset.as_deref().unwrap_or("-")
                    );
                    println!(
                        "         components asset={} gap={} signal={} cost={} est_tokens={} base_priority={}",
                        item.components.asset_value,
                        item.components.coverage_gap,
                        item.components.signal_strength,
                        item.components.cost_efficiency,
                        item.estimated_cost_tokens,
                        item.base_priority
                    );
                    for reason in &item.reasons {
                        println!("         - {reason}");
                    }
                }
            }
            Ok(0)
        }
        GraphAction::Exploration { engagement, limit } => {
            let eng = store.get_engagement(engagement).map_err(storage_err)?;
            let rows = store
                .list_exploration(&eng.id, *limit)
                .map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({"engagement": eng.name, "exploration": rows}));
            } else {
                for row in &rows {
                    println!(
                        "{} {:<24} {:<8} auth={} evidence={} {}",
                        row.created_at,
                        row.action,
                        row.outcome,
                        row.auth_state,
                        row.evidence_id.as_deref().unwrap_or("-"),
                        row.detail
                    );
                }
                println!("{} exploration row(s) shown", rows.len());
            }
            Ok(0)
        }
    }
}

pub fn intent_command(cli: &Cli, action: &IntentAction) -> CliResult<u8> {
    let (_loaded, store) = open_store(cli)?;
    match action {
        IntentAction::List {
            engagement,
            status,
            limit,
        } => {
            let engagement_id = match engagement {
                Some(name) => Some(store.get_engagement(name).map_err(storage_err)?.id),
                None => None,
            };
            let rows = store
                .list_intents(engagement_id.as_deref(), status.as_deref(), *limit)
                .map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({"intents": rows}));
            } else if rows.is_empty() {
                println!("no intents");
            } else {
                for intent in &rows {
                    println!(
                        "{} {:<10} {:<11} pri={:<4} risk={:<15} class={:<16} auth={:<22} asset={}",
                        intent.id,
                        intent.status,
                        intent.kind,
                        intent.priority,
                        intent.risk_class,
                        intent.vuln_class.as_deref().unwrap_or("-"),
                        intent.auth_state,
                        intent.asset.as_deref().unwrap_or("-")
                    );
                }
                println!("{} intent(s) shown", rows.len());
            }
            Ok(0)
        }
        IntentAction::Show { intent } => {
            let row = store.get_intent(intent).map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::to_value(&row).unwrap_or_default());
            } else {
                println!(
                    "intent {} [{}] kind={} risk={} by={}",
                    row.id, row.status, row.kind, row.risk_class, row.created_by
                );
                println!(
                    "  engagement={} asset={} vuln_class={} auth_state={} skill={}",
                    row.engagement_id,
                    row.asset.as_deref().unwrap_or("-"),
                    row.vuln_class.as_deref().unwrap_or("-"),
                    row.auth_state,
                    row.skill_ref.as_deref().unwrap_or("-")
                );
                println!(
                    "  priority={} budget_tokens={} budget_tools={} budget_seconds={} attempts={}",
                    row.priority,
                    row.budget_tokens
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "-".into()),
                    row.budget_tools
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "-".into()),
                    row.budget_seconds
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "-".into()),
                    row.attempts
                );
                if let Some(summary) = &row.result_summary {
                    println!("  result: {summary}");
                }
            }
            Ok(0)
        }
        IntentAction::Approve { intent } => {
            let row = store.approve_intent(intent).map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::to_value(&row).unwrap_or_default());
            } else {
                println!(
                    "intent {} approved (execution still passes scope/approval/rate/budget gates; intrusive remains approve-each)",
                    row.id
                );
            }
            Ok(0)
        }
        IntentAction::Skip { intent } => {
            let row = store.skip_intent(intent).map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::to_value(&row).unwrap_or_default());
            } else {
                println!("intent {} skipped", row.id);
            }
            Ok(0)
        }
        IntentAction::Propose {
            engagement,
            kind,
            asset,
            vuln_class,
            auth_state,
            skill,
            risk_class,
            priority,
            budget_tokens,
            budget_tools,
            budget_seconds,
        } => {
            let eng = store.get_engagement(engagement).map_err(storage_err)?;
            let (row, coalesced) = store
                .propose_intent(
                    &eng.id,
                    &IntentProposal {
                        kind: kind.clone(),
                        asset_id: asset.clone(),
                        vuln_class: vuln_class.clone(),
                        auth_state: auth_state.clone(),
                        skill_ref: skill.clone(),
                        risk_class: risk_class.clone(),
                        priority: *priority,
                        budget_tokens: *budget_tokens,
                        budget_tools: *budget_tools,
                        budget_seconds: *budget_seconds,
                        created_by: "operator".into(),
                    },
                )
                .map_err(storage_err)?;
            if cli.json {
                print_json(&serde_json::json!({"intent": row, "coalesced": coalesced}));
            } else {
                println!(
                    "intent {} [{}]{}",
                    row.id,
                    row.status,
                    if coalesced {
                        " (coalesced into existing duplicate intent)"
                    } else {
                        " proposed"
                    }
                );
            }
            Ok(0)
        }
    }
}

/// Graph sink over the shared SQLite store (CLI wiring): converts
/// tools observations to storage ingest. One sink per run, bound to
/// one engagement whose scope hash was verified against the run's
/// scope file before any tool/provider call.
pub struct StoreGraphSink {
    pub store: Arc<Mutex<Store>>,
    pub engagement_id: String,
}

impl GraphSink for StoreGraphSink {
    fn ingest(&mut self, write: &GraphWrite) -> Result<GraphWriteReport, String> {
        let ingest = GraphIngest {
            tool: write.tool.clone(),
            target: write.target.clone(),
            status: write.status.clone(),
            evidence_id: write.evidence_id.clone(),
            execution_id: write.execution_id.clone(),
            auth_state: write.auth_state.clone(),
            intent_id: write.intent_id.clone(),
            assets: write
                .observations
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
            edges: write
                .observations
                .edges
                .iter()
                .map(|e| IngestEdge {
                    src: (e.src.kind.clone(), e.src.canonical.clone()),
                    dst: (e.dst.kind.clone(), e.dst.canonical.clone()),
                    kind: e.kind.clone(),
                })
                .collect(),
            coverage: write
                .observations
                .coverage
                .iter()
                .map(|c| IngestCoverage {
                    asset: (c.asset.kind.clone(), c.asset.canonical.clone()),
                    vuln_class: c.vuln_class.clone(),
                    finding: c.finding,
                })
                .collect(),
        };
        let mut store = self.store.lock().unwrap();
        let report = store
            .ingest_graph(&self.engagement_id, &ingest)
            .map_err(|e| e.to_string())?;
        Ok(GraphWriteReport {
            assets_upserted: report.assets_upserted,
            assets_new: report.assets_new,
            edges_upserted: report.edges_upserted,
            coverage_cells_updated: report.coverage_cells_updated,
            exploration_id: report.exploration_id,
        })
    }
}

/// Pre-flight engagement binding check for `scan` (whose guided
/// plan/tool-availability prechecks run before chat preparation):
/// scope-hash mismatch exits 3 before anything else.
pub fn check_engagement_binding(
    cli: &Cli,
    engagement_ref: &str,
    require_scope: bool,
) -> CliResult<()> {
    let loaded = crate::load_config(cli)?;
    crate::require_valid(&loaded)?;
    let cfg = &loaded.config;
    let scope_path = cli
        .scope
        .clone()
        .or_else(|| {
            cfg.scope
                .scope_file
                .as_ref()
                .map(|p| crate::config_load::expand_home(p))
        })
        .or_else(|| {
            cfg.security
                .default_scope_path
                .as_ref()
                .map(|p| crate::config_load::expand_home(p))
        });
    let network_scope = match &scope_path {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| {
                CliError::new(2, format!("cannot read scope file {}: {e}", path.display()))
            })?;
            Some(
                rustysec_tools::scope::NetworkScope::parse(&text).map_err(|e| {
                    CliError::new(2, format!("invalid scope file {}: {e}", path.display()))
                })?,
            )
        }
        None => None,
    };
    let store = Store::open(&loaded.paths.db_path).map_err(storage_err)?;
    let eng = store.get_engagement(engagement_ref).map_err(storage_err)?;
    if eng.status != "active" {
        return Err(CliError::new(
            3,
            format!(
                "engagement '{}' is {}; graph writes require an active engagement. Zero provider calls made.",
                eng.name, eng.status
            ),
        ));
    }
    match &network_scope {
        Some(scope) if scope.hash != eng.scope_hash => Err(CliError::new(
            3,
            format!(
                "engagement '{}' is bound to scope hash {}… but the supplied scope hash is {}…; re-supply the engagement scope file. Zero provider calls made.",
                eng.name,
                &eng.scope_hash[..12.min(eng.scope_hash.len())],
                &scope.hash[..12.min(scope.hash.len())]
            ),
        )),
        None if require_scope => Err(CliError::new(
            3,
            format!(
                "engagement '{}' requires its scope file (--scope); none supplied. Zero provider calls made.",
                eng.name
            ),
        )),
        _ => Ok(()),
    }
}
