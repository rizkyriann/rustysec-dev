//! Read models + loader (Phase 9 §5.5, §6.1). Every screen reads
//! through the same storage/tools/report APIs the CLI uses; the TUI
//! adds no policy logic and browsing spends zero tokens (no provider
//! is ever constructed here). Loads happen on entry/refresh only —
//! no polling (D9-11).

use rustysec_core::Config;
use rustysec_report::knowledge::{CoverageInputs, CoverageReport, PrioritizedFinding};
use rustysec_report::model::{
    EvidenceMeta, ReportData, ReportFormat, ReportOptions, ReportType, assemble,
};
use rustysec_report::render::{redaction_gate, render};
use rustysec_report::synthesis::EngagementSynthesis;
use rustysec_storage::{FindingFilter, FindingRow, SessionRow, Store, TaskRow, TaskSummaryRow};
use rustysec_tools::external::{ExternalSettings, adapter_presence, descriptors};
use rustysec_tools::registry::phase2_registry;
use rustysec_tools::scope::NetworkScope;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Caps disclosed in the UI when hit (same spirit as CLI list caps).
pub const SESSION_CAP: u64 = 200;
pub const FINDING_CAP: u64 = 500;

#[derive(Debug, Clone, Default)]
pub struct DashboardData {
    pub latest_session_id: Option<String>,
    pub latest_session_used: u64,
    pub latest_task_id: Option<String>,
    pub latest_task_used: u64,
    /// All-time totals, never compared to per-session/task caps
    /// (Phase 4 labeling discipline).
    pub all_time_calls: u64,
    pub all_time_input: u64,
    pub all_time_output: u64,
    pub all_time_cached: u64,
    pub all_time_cost_usd: f64,
    /// (phase, used tokens in latest task, calls all-time)
    pub by_phase: Vec<(String, u64, u64)>,
    pub cache_entries: u64,
    pub cache_hits: u64,
    pub cache_bytes: u64,
    pub recent_sessions: Vec<SessionRow>,
    pub db_present: bool,
}

#[derive(Debug, Clone)]
pub struct ToolRow {
    pub tool: String,
    pub binary: String,
    pub risk_class: String,
    pub cache_class: String,
    pub availability: String,
    pub available: bool,
    pub install_hint: String,
}

/// Auth profile row (labels/expiry only; values never rendered).
#[derive(Debug, Clone)]
pub struct AuthRow {
    pub label: String,
    pub kind: String,
    pub expiry: String,
    pub hosts: Vec<String>,
}

/// One bound proof row for the proof viewer (Wave F): redacted
/// quote/source/capture only, never raw traffic.
#[derive(Debug, Clone)]
pub struct ProofView {
    pub finding_id: String,
    pub proof_id: String,
    pub source: String,
    pub capture_id: Option<String>,
    pub verbatim_quote: Option<String>,
    pub captured_at: String,
    pub retest_verdict: Option<String>,
}

/// Wave F engagement view data: engagement list + deterministic
/// synthesis (coverage/proof/chains/prioritized intents) + proof rows.
#[derive(Debug, Clone, Default)]
pub struct EngagementData {
    /// (name, status) in store order.
    pub engagements: Vec<(String, String)>,
    pub selected: Option<String>,
    pub synthesis: Option<EngagementSynthesis>,
    pub proof: Vec<ProofView>,
}

/// Findings + Wave D knowledge bundle (prioritization/coverage).
#[derive(Debug, Clone, Default)]
pub struct FindingsBundle {
    pub findings: Vec<FindingRow>,
    pub prioritized: Vec<PrioritizedFinding>,
    pub coverage: CoverageReport,
    /// Wave F proof rows by finding id (proof viewer).
    pub proof: BTreeMap<String, Vec<ProofView>>,
}

#[derive(Debug, Clone)]
pub struct ScopeData {
    pub name: Option<String>,
    pub source: Option<String>,
    pub allowlist: Vec<String>,
    pub exclusions: Vec<String>,
    pub allowed_risk_classes: Vec<String>,
    pub rate_limit_per_target_per_minute: Option<u64>,
    pub hash: String,
    /// The matcher itself: the scope-test input calls
    /// `NetworkScope::verdict`, the same code the gate uses.
    pub scope: NetworkScope,
}

#[derive(Debug, Clone, Default)]
pub struct ReportPreview {
    pub report_type: String,
    pub format: String,
    pub text: String,
    pub size_bytes: usize,
    pub findings_total: u64,
    pub truncated: bool,
    pub total_matching: u64,
    pub completeness_errors: Vec<String>,
    pub completeness_warnings: Vec<String>,
    /// Secret-pattern class that would block export, if any (D8-12).
    pub redaction_gate: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SessionDetail {
    pub session_id: String,
    pub tasks: Vec<TaskRow>,
    pub summaries: Vec<TaskSummaryRow>,
}

/// Everything the read-only screens render. `tools` is `None` until
/// the Tools screen is first entered (version probes can take
/// seconds; they must not delay the first frame).
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub dashboard: DashboardData,
    pub sessions: Vec<SessionRow>,
    pub findings: Vec<FindingRow>,
    pub tools: Option<Vec<ToolRow>>,
    pub prioritized: Vec<PrioritizedFinding>,
    pub coverage: CoverageReport,
    pub proof: BTreeMap<String, Vec<ProofView>>,
    pub engagement: EngagementData,
    pub auth_profiles: Vec<AuthRow>,
    pub scope: Option<ScopeData>,
    pub report: ReportPreview,
}

/// A partial reload produced by a refresh effect.
#[derive(Debug, Clone)]
pub enum DataPatch {
    Dashboard(DashboardData),
    Sessions(Vec<SessionRow>),
    Findings(FindingsBundle),
    Engagement(Box<EngagementData>),
    Auth(Vec<AuthRow>),
    Tools(Vec<ToolRow>),
    Report(ReportPreview),
    SessionDetail(SessionDetail),
    /// Reload failed; message shown in the footer, old data kept.
    Error(String),
    /// Informational footer message, data unchanged.
    Notice(String),
}

/// Loader handles assembled by the CLI (config already validated,
/// scope already parsed, budget limits already resolved from global
/// flags). The TUI crate never re-derives policy from raw flags.
pub struct Loader {
    pub config: Config,
    pub db_path: PathBuf,
    pub external: ExternalSettings,
    pub scope: Option<NetworkScope>,
    pub scope_source: Option<String>,
    pub mode: String,
}

fn proof_views<'a>(
    store: &Store,
    finding_ids: impl Iterator<Item = &'a str>,
) -> BTreeMap<String, Vec<ProofView>> {
    let mut out: BTreeMap<String, Vec<ProofView>> = BTreeMap::new();
    for finding_id in finding_ids {
        let retest = store
            .list_retests(finding_id)
            .unwrap_or_default()
            .last()
            .map(|r| r.verdict.clone());
        let rows: Vec<ProofView> = store
            .list_proof(finding_id)
            .unwrap_or_default()
            .into_iter()
            .map(|p| ProofView {
                finding_id: finding_id.to_string(),
                proof_id: p.id,
                source: p.source,
                capture_id: p.capture_id,
                verbatim_quote: p.verbatim_quote,
                captured_at: p.captured_at,
                retest_verdict: retest.clone(),
            })
            .collect();
        if !rows.is_empty() {
            out.insert(finding_id.to_string(), rows);
        }
    }
    out
}

impl Loader {
    fn open_store(&self) -> Result<Option<Store>, String> {
        // Like `rustysec usage`: browsing a fresh install must not
        // create a database as a side effect.
        if !self.db_path.exists() {
            return Ok(None);
        }
        Store::open(&self.db_path)
            .map(Some)
            .map_err(|e| e.to_string())
    }

    pub fn scope_data(&self) -> Option<ScopeData> {
        self.scope.as_ref().map(|scope| ScopeData {
            name: scope.name.clone(),
            source: self.scope_source.clone(),
            allowlist: scope.allowlist_raw().to_vec(),
            exclusions: scope.exclusions_raw().to_vec(),
            allowed_risk_classes: scope
                .allowed_risk_classes
                .iter()
                .map(|c| c.as_str().to_string())
                .collect(),
            rate_limit_per_target_per_minute: scope.rate_limit_per_target_per_minute,
            hash: scope.hash.clone(),
            scope: scope.clone(),
        })
    }

    pub fn load_dashboard(&self) -> Result<DashboardData, String> {
        let Some(store) = self.open_store()? else {
            return Ok(DashboardData::default());
        };
        let rows = store.usage_rows(None).map_err(|e| e.to_string())?;
        let totals = rustysec_storage::totals_of(&rows);
        // Latest session/task by usage recency, exactly as `usage`
        // labels them; all-time stays separate from caps.
        let latest_session_id = rows
            .iter()
            .max_by(|a, b| a.created_at.cmp(&b.created_at))
            .map(|r| r.session_id.clone());
        let latest_task_id = rows
            .iter()
            .filter(|r| Some(&r.session_id) == latest_session_id.as_ref())
            .max_by(|a, b| a.created_at.cmp(&b.created_at))
            .map(|r| r.task_id.clone());
        let sum = |pred: &dyn Fn(&rustysec_storage::UsageRow) -> bool| -> u64 {
            rows.iter()
                .filter(|r| pred(r))
                .map(|r| r.input_tokens + r.output_tokens)
                .sum()
        };
        let latest_session_used = sum(&|r| Some(&r.session_id) == latest_session_id.as_ref());
        let latest_task_used = sum(&|r| {
            Some(&r.session_id) == latest_session_id.as_ref()
                && Some(&r.task_id) == latest_task_id.as_ref()
        });
        let mut by_phase: Vec<(String, u64, u64)> = Vec::new();
        for group in store.usage_by_phase(None).map_err(|e| e.to_string())? {
            let latest_task_phase_used = sum(&|r| {
                r.phase == group.key
                    && Some(&r.session_id) == latest_session_id.as_ref()
                    && Some(&r.task_id) == latest_task_id.as_ref()
            });
            by_phase.push((group.key, latest_task_phase_used, group.totals.calls));
        }
        let cache = store
            .cache_stats(&rustysec_core::now_rfc3339())
            .unwrap_or_default();
        Ok(DashboardData {
            latest_session_id,
            latest_session_used,
            latest_task_id,
            latest_task_used,
            all_time_calls: totals.calls,
            all_time_input: totals.input_tokens,
            all_time_output: totals.output_tokens,
            all_time_cached: totals.cached_tokens,
            all_time_cost_usd: totals.estimated_cost_usd,
            by_phase,
            cache_entries: cache.entries,
            cache_hits: cache.hits,
            cache_bytes: cache.total_bytes,
            recent_sessions: store
                .list_sessions(true, None, 5)
                .map_err(|e| e.to_string())?,
            db_present: true,
        })
    }

    pub fn load_sessions(&self) -> Result<Vec<SessionRow>, String> {
        match self.open_store()? {
            Some(store) => store
                .list_sessions(true, None, SESSION_CAP)
                .map_err(|e| e.to_string()),
            None => Ok(Vec::new()),
        }
    }

    /// Auth profiles from the vault beside the database
    /// (label/kind/expiry/hosts only; material never read here).
    pub fn load_auth_profiles(&self) -> Vec<AuthRow> {
        let Some(data_dir) = self.db_path.parent() else {
            return Vec::new();
        };
        let now = rustysec_tools::cache::now_epoch_seconds();
        rustysec_tools::auth::AuthVault::new(data_dir)
            .list()
            .unwrap_or_default()
            .iter()
            .map(|m| AuthRow {
                label: m.label.clone(),
                kind: m.kind.as_str().to_string(),
                expiry: rustysec_tools::auth::expiry_phrase(m.expires_at_epoch, now),
                hosts: m.hosts.clone(),
            })
            .collect()
    }

    fn coverage_inputs(&self, store: Option<&Store>) -> (CoverageInputs, Vec<String>) {
        let executions = store
            .and_then(|s| s.tool_executions_for_sessions(&[]).ok())
            .unwrap_or_default();
        let mut executed_tools: Vec<String> = executions.iter().map(|e| e.tool.clone()).collect();
        executed_tools.sort();
        executed_tools.dedup();
        let auth_used = executions
            .iter()
            .any(|e| e.args_redacted_json.contains("auth_profile"));
        let presence = adapter_presence(&self.external);
        let db = rustysec_tools::wave_b::trivy_db_status(&self.external);
        let memory_texts: Vec<String> = store
            .and_then(|s| s.list_memory(None, false, 100).ok())
            .unwrap_or_default()
            .iter()
            .map(|m| format!("{} {}", m.title, m.body_redacted))
            .collect();
        (
            CoverageInputs {
                executed_tools,
                available_tools: presence
                    .iter()
                    .filter(|(_, present)| *present)
                    .map(|(tool, _)| (*tool).to_string())
                    .collect(),
                missing_tools: presence
                    .iter()
                    .filter(|(_, present)| !*present)
                    .map(|(tool, _)| (*tool).to_string())
                    .collect(),
                routed_skills: Vec::new(),
                auth_used,
                report_generated: false,
                trivy_freshness: Some(if db["present"].as_bool() == Some(true) {
                    format!(
                        "operator-provisioned trivy DB present, age {} day(s){}",
                        db["age_days"]
                            .as_u64()
                            .map(|d| d.to_string())
                            .unwrap_or_else(|| "unknown".into()),
                        if db["stale"].as_bool() == Some(true) {
                            ", STALE"
                        } else {
                            ""
                        }
                    )
                } else {
                    "trivy DB not provisioned".to_string()
                }),
            },
            memory_texts,
        )
    }

    pub fn load_findings_bundle(&self) -> Result<FindingsBundle, String> {
        let store = self.open_store()?;
        let findings = match &store {
            Some(store) => store
                .list_findings(&FindingFilter {
                    limit: Some(FINDING_CAP),
                    ..Default::default()
                })
                .map_err(|e| e.to_string())?,
            None => Vec::new(),
        };
        let (inputs, memory_texts) = self.coverage_inputs(store.as_ref());
        let proof = match &store {
            Some(store) => proof_views(store, findings.iter().map(|f| f.id.as_str())),
            None => BTreeMap::new(),
        };
        Ok(FindingsBundle {
            prioritized: rustysec_report::knowledge::prioritize(&findings, &memory_texts, 10),
            coverage: rustysec_report::knowledge::coverage(&findings, &inputs),
            findings,
            proof,
        })
    }

    pub fn load_findings(&self) -> Result<Vec<FindingRow>, String> {
        match self.open_store()? {
            Some(store) => store
                .list_findings(&FindingFilter {
                    limit: Some(FINDING_CAP),
                    ..Default::default()
                })
                .map_err(|e| e.to_string()),
            None => Ok(Vec::new()),
        }
    }

    pub fn load_session_detail(&self, session_id: &str) -> Result<SessionDetail, String> {
        let store = self
            .open_store()?
            .ok_or_else(|| "no database yet".to_string())?;
        Ok(SessionDetail {
            session_id: session_id.to_string(),
            tasks: store.session_tasks(session_id).map_err(|e| e.to_string())?,
            summaries: store
                .list_task_summaries(session_id, 100)
                .map_err(|e| e.to_string())?,
        })
    }

    /// Tools doctor: five external adapters (detection + version
    /// probes, same as `tools doctor`) plus built-in fs/git tools.
    pub fn load_tools(&self) -> Vec<ToolRow> {
        let mut rows: Vec<ToolRow> = descriptors(&self.external)
            .into_iter()
            .map(|d| ToolRow {
                tool: d.tool.to_string(),
                binary: d.binary.to_string(),
                risk_class: d.risk_class.as_str().to_string(),
                cache_class: d.cache_class.to_string(),
                availability: d.availability.label(),
                available: d.availability.is_available(),
                install_hint: d.install_hint.to_string(),
            })
            .collect();
        let registry = phase2_registry();
        for name in registry.names() {
            if let Some(spec) = registry.spec(name) {
                rows.push(ToolRow {
                    tool: spec.name.to_string(),
                    binary: "built-in".to_string(),
                    risk_class: spec.risk_class.as_str().to_string(),
                    cache_class: "local".to_string(),
                    availability: "built-in".to_string(),
                    available: true,
                    install_hint: String::new(),
                });
            }
        }
        rows
    }

    /// Report preview via rustysec-report assembly + renderer
    /// (deterministic, offline, zero LLM calls; D8-2). Export is a
    /// part-2 action through the Phase 8 CLI path.
    pub fn load_report(&self, report_type: &str, format: &str) -> Result<ReportPreview, String> {
        let report_type = ReportType::parse(report_type).unwrap_or(ReportType::Findings);
        let format = ReportFormat::parse(format).unwrap_or(ReportFormat::Markdown);
        let (findings, sessions, usage, evidence_meta) = match self.open_store()? {
            Some(store) => {
                let findings = store
                    .list_findings(&FindingFilter {
                        limit: Some(FINDING_CAP),
                        ..Default::default()
                    })
                    .map_err(|e| e.to_string())?;
                let mut evidence_meta: BTreeMap<String, EvidenceMeta> = BTreeMap::new();
                for f in &findings {
                    for ev_id in &f.evidence_ids {
                        if evidence_meta.contains_key(ev_id) {
                            continue;
                        }
                        let meta = match store.evidence_by_id(ev_id) {
                            Ok(Some(row)) => EvidenceMeta {
                                id: ev_id.clone(),
                                captured_at: Some(row.created_at),
                                ..Default::default()
                            },
                            _ => EvidenceMeta {
                                id: ev_id.clone(),
                                dangling: true,
                                ..Default::default()
                            },
                        };
                        evidence_meta.insert(ev_id.clone(), meta);
                    }
                }
                (
                    findings,
                    store
                        .list_sessions(true, None, 50)
                        .map_err(|e| e.to_string())?,
                    store.usage_rows(None).map_err(|e| e.to_string())?,
                    evidence_meta,
                )
            }
            None => (Vec::new(), Vec::new(), Vec::new(), BTreeMap::new()),
        };
        let opts = ReportOptions {
            report_type,
            author: self.config.reporting.author.clone(),
            scope_label: self.scope.as_ref().and_then(|s| s.name.clone()),
            scope_hash: self.scope.as_ref().map(|s| s.hash.clone()),
            mode: Some(self.mode.clone()),
            limit: FINDING_CAP as usize,
            generated_at: rustysec_core::now_rfc3339(),
            ..Default::default()
        };
        let (coverage_inputs, memory_texts) = match self.open_store()? {
            Some(store) => self.coverage_inputs(Some(&store)),
            None => self.coverage_inputs(None),
        };
        let report = assemble(
            ReportData {
                findings,
                sessions,
                usage,
                evidence_meta,
                coverage_inputs,
                memory_texts,
                ..Default::default()
            },
            &opts,
        );
        let text = render(&report, format);
        Ok(ReportPreview {
            report_type: report_type.as_str().to_string(),
            format: format.as_str().to_string(),
            size_bytes: text.len(),
            redaction_gate: redaction_gate(&text).map(|s| s.to_string()),
            findings_total: report.summary.findings_total,
            truncated: report.truncated,
            total_matching: report.total_matching,
            completeness_errors: report.completeness.errors.clone(),
            completeness_warnings: report.completeness.warnings.clone(),
            text,
        })
    }

    /// Wave F engagement view: list + synthesis + proof rows for
    /// the selected (or first active) engagement. Offline, zero
    /// tokens; browsing never creates a database.
    pub fn load_engagement(&self, selected: Option<&str>) -> Result<EngagementData, String> {
        let Some(store) = self.open_store()? else {
            return Ok(EngagementData::default());
        };
        let rows = store.list_engagements(true).map_err(|e| e.to_string())?;
        let engagements: Vec<(String, String)> = rows
            .iter()
            .map(|e| (e.name.clone(), e.status.clone()))
            .collect();
        let chosen = selected
            .filter(|name| rows.iter().any(|e| &e.name == name))
            .map(|name| name.to_string())
            .or_else(|| {
                rows.iter()
                    .find(|e| e.status == "active")
                    .or_else(|| rows.first())
                    .map(|e| e.name.clone())
            });
        let (synthesis, proof) = match &chosen {
            Some(name) => {
                let syn = rustysec_report::synthesis::from_store(&store, name)
                    .map_err(|e| e.to_string())?;
                let finding_ids: Vec<String> = store
                    .list_engagement_findings(&syn.engagement_id, None, 200)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(|f| f.id)
                    .collect();
                let proof = proof_views(&store, finding_ids.iter().map(|id| id.as_str()))
                    .into_values()
                    .flatten()
                    .collect();
                (Some(syn), proof)
            }
            None => (None, Vec::new()),
        };
        Ok(EngagementData {
            engagements,
            selected: chosen,
            synthesis,
            proof,
        })
    }

    /// Initial snapshot for the first frame. Tools stay unloaded
    /// (lazy) so version probes never delay startup.
    pub fn load_initial(&self, report_type: &str, report_format: &str) -> Snapshot {
        let bundle = self.load_findings_bundle().unwrap_or_default();
        Snapshot {
            dashboard: self.load_dashboard().unwrap_or_default(),
            sessions: self.load_sessions().unwrap_or_default(),
            findings: bundle.findings,
            prioritized: bundle.prioritized,
            coverage: bundle.coverage,
            proof: bundle.proof,
            engagement: self.load_engagement(None).unwrap_or_default(),
            auth_profiles: self.load_auth_profiles(),
            tools: None,
            scope: self.scope_data(),
            report: self
                .load_report(report_type, report_format)
                .unwrap_or_default(),
        }
    }
}
