//! `report/v1` typed model + deterministic assembly (Phase 8,
//! plan §4). Assembly redacts every text field (SEC-6), sorts
//! deterministically, applies inclusion rules (D8-5), caps with
//! disclosed truncation (D8-6), and runs the completeness
//! validator (D8-16). No provider types; fully offline.

use crate::cvss;
use crate::knowledge::{CoverageInputs, CoverageReport, KnowledgeMapping, PrioritizedFinding};
use crate::remediation::remediation_for;
use crate::synthesis::EngagementSynthesis;
use rustysec_core::redact::redact;
use rustysec_storage::{FindingRow, SessionRow, TaskRow, UsageRow};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportType {
    Findings,
    Session,
    Project,
    BugBounty,
    Audit,
    Executive,
}
impl ReportType {
    pub fn parse(s: &str) -> Result<Self, String> {
        Ok(match s {
            "findings" => Self::Findings,
            "session" => Self::Session,
            "project" => Self::Project,
            "bug-bounty" => Self::BugBounty,
            "audit" => Self::Audit,
            "executive" => Self::Executive,
            other => {
                return Err(format!(
                    "unknown report type '{other}' (findings|session|project|bug-bounty|audit|executive)"
                ));
            }
        })
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Findings => "findings",
            Self::Session => "session",
            Self::Project => "project",
            Self::BugBounty => "bug-bounty",
            Self::Audit => "audit",
            Self::Executive => "executive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Markdown,
    Json,
    Html,
    Csv,
    Sarif,
}
impl ReportFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        Ok(match s {
            "md" | "markdown" => Self::Markdown,
            "json" => Self::Json,
            "html" => Self::Html,
            "csv" => Self::Csv,
            "sarif" => Self::Sarif,
            other => {
                return Err(format!(
                    "unknown report format '{other}' (md|json|html|csv|sarif; PDF deferred, D8-3)"
                ));
            }
        })
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Json => "json",
            Self::Html => "html",
            Self::Csv => "csv",
            Self::Sarif => "sarif",
        }
    }
    pub fn extension(&self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Json => "json",
            Self::Html => "html",
            Self::Csv => "csv",
            Self::Sarif => "sarif",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvidenceMeta {
    pub id: String,
    pub tool: Option<String>,
    pub captured_at: Option<String>,
    /// Age label when the envelope came from cache (disclosed).
    pub cache_age: Option<String>,
    /// Redacted excerpt; only populated with --evidence-excerpts (D8-7).
    pub excerpt: Option<String>,
    /// True when the evidence row no longer exists (pruned).
    pub dangling: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolMethod {
    pub name: String,
    pub version: Option<String>,
    pub runs: u64,
    pub cache_hits: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportFinding {
    /// Exact `finding/v1` object (whitelisted keys, redacted).
    pub finding: serde_json::Value,
    pub provenance: Provenance,
    pub evidence: Vec<EvidenceMeta>,
    /// Resolved remediation (finding field → mapping → not assessed).
    pub remediation: String,
    pub remediation_source: String,
    /// Recomputed CVSS score when a vector exists (vector authoritative).
    pub cvss_score_recomputed: Option<f64>,
    pub unverified: bool,
    /// Operator citation records (Phase 8 §6.5), rendered verbatim.
    pub citations: Vec<Citation>,
    /// Wave D deterministic CWE/CVE mapping (beside finding/v1).
    #[serde(default)]
    pub knowledge: KnowledgeMapping,
    /// Wave C proof citations (plan §6.2): reports cite proof IDs;
    /// quotes are the stored redacted verbatim quotes.
    #[serde(default)]
    pub proof: Vec<ProofMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofMeta {
    pub id: String,
    pub source: String,
    pub capture_id: Option<String>,
    pub verbatim_quote: Option<String>,
    pub captured_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Citation {
    pub url: String,
    pub title: Option<String>,
    pub cve: Option<String>,
    pub affected: Option<String>,
    /// Deterministic version match vs asset version; None = not determined.
    pub version_match: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provenance {
    pub source_class: String,
    pub rule_id: Option<String>,
    pub fingerprint: String,
    pub project_id: Option<String>,
    pub seen_count: u64,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub regressed_at: Option<String>,
    pub observation_sessions: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageSummary {
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub estimated_cost_usd: f64,
    pub by_phase: BTreeMap<String, PhaseUsage>,
    pub by_model: BTreeMap<String, PhaseUsage>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PhaseUsage {
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub estimated_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub at: String,
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Completeness {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: String,
    pub report_id: String,
    #[serde(rename = "type")]
    pub report_type: ReportType,
    pub generated_at: String,
    pub generator: Generator,
    pub engagement: Engagement,
    pub methodology: Methodology,
    pub summary: Summary,
    pub findings: Vec<ReportFinding>,
    /// Finding IDs in the unverified appendix (full objects in
    /// `appendix_findings`).
    pub appendix_unverified: Vec<String>,
    pub appendix_findings: Vec<ReportFinding>,
    pub false_positives: Vec<FalsePositive>,
    pub limitations: Vec<String>,
    pub timeline: Vec<TimelineEntry>,
    /// Omitted from bug-bounty submissions (internal data, §6.1).
    pub usage: Option<UsageSummary>,
    pub completeness: Completeness,
    pub contains_target_data: bool,
    /// Narrative sections when validated narrative was applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub narrative: Option<Narrative>,
    pub truncated: bool,
    pub total_matching: u64,
    /// Wave D deterministic prioritization (capped, labeled).
    #[serde(default)]
    pub prioritization: Vec<PrioritizedFinding>,
    /// Wave D methodology coverage-gap disclosure.
    #[serde(default)]
    pub coverage: CoverageReport,
    /// Wave D knowledge freshness/provenance notes.
    #[serde(default)]
    pub knowledge_notes: Vec<String>,
    /// Wave F engagement synthesis (coverage ledger summary, proof
    /// summary, chains, prioritized intents) when the report is
    /// bound to an engagement (`report --engagement`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthesis: Option<EngagementSynthesis>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Generator {
    pub rustysec_version: String,
    /// deterministic | narrative
    pub mode: String,
    pub narrative_model: Option<String>,
    pub narrative_tier: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Engagement {
    pub title: String,
    pub author: Option<String>,
    pub scope_label: Option<String>,
    pub scope_hash: Option<String>,
    pub mode: Option<String>,
    pub project_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Methodology {
    pub tools: Vec<ToolMethod>,
    pub sessions: Vec<String>,
    pub period_from: Option<String>,
    pub period_to: Option<String>,
    pub audit_chain_ok: Option<bool>,
    pub audit_events: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub findings_total: u64,
    pub observations_total: u64,
    pub by_severity: BTreeMap<String, u64>,
    pub by_status: BTreeMap<String, u64>,
    pub assets: u64,
    pub regressed: u64,
    pub unverified: u64,
    pub false_positive_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FalsePositive {
    pub id: String,
    pub title: String,
    pub asset: String,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Narrative {
    pub executive: Option<String>,
    /// finding_id → polished impact/remediation text.
    pub polish: BTreeMap<String, String>,
    pub label: String,
}

/// Operator/report options for assembly.
#[derive(Debug, Clone)]
pub struct ReportOptions {
    pub report_type: ReportType,
    pub title: Option<String>,
    pub author: Option<String>,
    pub scope_label: Option<String>,
    pub scope_hash: Option<String>,
    pub mode: Option<String>,
    pub project_id: Option<String>,
    pub include_false_positives: bool,
    pub evidence_excerpts: bool,
    pub audit_appendix: bool,
    /// Explicit --status override: selected statuses go in the body
    /// (still marked UNVERIFIED when candidate/unverified).
    pub status_override: bool,
    pub limit: usize,
    pub strict: bool,
    pub generated_at: String,
    pub rustysec_version: String,
}
impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            report_type: ReportType::Findings,
            title: None,
            author: None,
            scope_label: None,
            scope_hash: None,
            mode: None,
            project_id: None,
            include_false_positives: false,
            evidence_excerpts: false,
            audit_appendix: false,
            status_override: false,
            limit: 500,
            strict: false,
            generated_at: rustysec_core::now_rfc3339(),
            rustysec_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

/// Raw data gathered by the CLI from storage.
#[derive(Default)]
pub struct ReportData {
    pub findings: Vec<FindingRow>,
    pub sessions: Vec<SessionRow>,
    pub tasks: Vec<TaskRow>,
    pub usage: Vec<UsageRow>,
    pub tools: Vec<ToolMethod>,
    pub evidence_meta: BTreeMap<String, EvidenceMeta>,
    pub observation_sessions: BTreeMap<String, Vec<String>>,
    pub audit_chain_ok: Option<bool>,
    pub audit_events: Option<u64>,
    /// Wave D coverage/prioritization inputs (executed/missing
    /// tools, routed skills, auth use, trivy freshness, memory).
    pub coverage_inputs: CoverageInputs,
    /// Explicit operator memory texts (prioritization boost only).
    pub memory_texts: Vec<String>,
    /// Wave C proof rows by finding id (CLI-gathered).
    pub proof_by_finding: BTreeMap<String, Vec<ProofMeta>>,
    /// Wave F engagement synthesis (CLI-gathered, deterministic).
    pub synthesis: Option<EngagementSynthesis>,
}

pub fn severity_rank(sev: &str) -> u8 {
    match sev {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn redact_value(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::String(s) => serde_json::Value::String(redact(s)),
        serde_json::Value::Array(a) => {
            serde_json::Value::Array(a.iter().map(redact_value).collect())
        }
        serde_json::Value::Object(o) => serde_json::Value::Object(
            o.iter()
                .map(|(k, v)| (k.clone(), redact_value(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Whitelist a stored detail object to finding/v1 keys and fill
/// required fields from the row (D6-7 discipline), redacting all
/// text (SEC-6).
pub fn sanitize_finding(row: &FindingRow) -> serde_json::Value {
    const KEYS: &[&str] = &[
        "schema_version",
        "id",
        "title",
        "severity",
        "asset",
        "status",
        "confidence",
        "evidence_ids",
        "reproduction",
        "impact",
        "remediation",
        "scope_attestation",
        "cvss",
        "cwe_ids",
        "false_positive_notes",
        "references",
        "severity_rationale",
        "session_id",
        "created_at",
        "updated_at",
    ];
    let detail: serde_json::Value =
        serde_json::from_str(&row.detail_json).unwrap_or_else(|_| serde_json::json!({}));
    let mut out = serde_json::Map::new();
    for key in KEYS {
        if let Some(v) = detail.get(key) {
            out.insert((*key).to_string(), redact_value(v));
        }
    }
    let s = |v: &str| serde_json::Value::String(redact(v));
    out.insert("schema_version".into(), s("finding/v1"));
    out.insert("id".into(), s(&row.id));
    out.insert("title".into(), s(&row.title));
    out.insert("severity".into(), s(&row.severity));
    out.insert("asset".into(), s(&row.asset));
    out.insert("status".into(), s(&row.status));
    out.insert("confidence".into(), s(&row.confidence));
    out.insert(
        "evidence_ids".into(),
        serde_json::Value::Array(
            row.evidence_ids
                .iter()
                .map(|e| serde_json::Value::String(e.clone()))
                .collect(),
        ),
    );
    out.entry("reproduction".to_string()).or_insert_with(|| {
        serde_json::json!(["tool-reported; validate manually before reporting"])
    });
    out.entry("impact".to_string())
        .or_insert_with(|| s("unassessed (tool-reported, unverified)"));
    out.entry("remediation".to_string())
        .or_insert_with(|| s("unassessed (tool-reported, unverified)"));
    out.entry("scope_attestation".to_string())
        .or_insert_with(|| s("recorded by RustySec findings store; see provenance"));
    if let (Some(vector), Some(score)) = (&row.cvss_vector, row.cvss_score) {
        out.insert(
            "cvss".into(),
            serde_json::json!({"vector": vector, "score": score}),
        );
    }
    serde_json::Value::Object(out)
}

fn to_report_finding(
    row: &FindingRow,
    data: &ReportData,
    completeness: &mut Completeness,
) -> ReportFinding {
    let knowledge = crate::knowledge::map_finding_with_freshness(
        row,
        data.coverage_inputs.trivy_freshness.as_deref(),
    );
    let mut finding = sanitize_finding(row);
    if !knowledge.cwe_ids.is_empty()
        && let Some(obj) = finding.as_object_mut()
    {
        // finding/v1 allows cwe_ids: union explicit + mapped so
        // renderers/SARIF see the deterministic mapping.
        obj.insert(
            "cwe_ids".into(),
            serde_json::Value::Array(
                knowledge
                    .cwe_ids
                    .iter()
                    .map(|c| serde_json::Value::String(c.clone()))
                    .collect(),
            ),
        );
    }
    let unverified =
        matches!(row.status.as_str(), "candidate" | "unverified") || row.evidence_ids.is_empty();
    // CVSS recompute (vector authoritative, D8-10).
    let mut recomputed = None;
    if let Some(vector) = &row.cvss_vector {
        match cvss::base_score(vector) {
            Ok(score) => {
                recomputed = Some(score);
                if let Some(stored) = row.cvss_score
                    && (stored - score).abs() > 0.05
                {
                    completeness.warnings.push(format!(
                        "{}: stored CVSS score {stored:.1} does not match recomputed {score:.1} for vector {vector}; recomputed score shown",
                        row.id
                    ));
                }
                let band = cvss::severity_band(score);
                if band != row.severity
                    && finding
                        .get("severity_rationale")
                        .and_then(|v| v.as_str())
                        .map(|t| t.trim().is_empty())
                        .unwrap_or(true)
                {
                    completeness.warnings.push(format!(
                        "{}: severity '{}' differs from CVSS band '{band}' without severity_rationale",
                        row.id, row.severity
                    ));
                }
            }
            Err(e) => completeness
                .errors
                .push(format!("{}: invalid CVSS vector: {e}", row.id)),
        }
    }
    if row.status == "validated"
        && data
            .proof_by_finding
            .get(&row.id)
            .is_none_or(|p| p.is_empty())
    {
        completeness.warnings.push(format!(
            "{}: status 'validated' without bound proof (pre-Wave-C row or proof pruned); DH-10 requires proof for new promotions",
            row.id
        ));
    }
    if matches!(row.status.as_str(), "validated" | "reported" | "resolved")
        && row.evidence_ids.is_empty()
    {
        completeness.errors.push(format!(
            "{}: status '{}' without evidence_ids cannot be presented as confirmed (FR-SEC-5)",
            row.id, row.status
        ));
    }
    let evidence: Vec<EvidenceMeta> = row
        .evidence_ids
        .iter()
        .map(|id| {
            data.evidence_meta.get(id).cloned().unwrap_or(EvidenceMeta {
                id: id.clone(),
                dangling: true,
                ..Default::default()
            })
        })
        .collect();
    for ev in &evidence {
        if ev.dangling {
            completeness.warnings.push(format!(
                "{}: evidence {} is dangling (pruned or missing); disclosed, not dropped",
                row.id, ev.id
            ));
        }
        if let Some(age) = &ev.cache_age {
            completeness.warnings.push(format!(
                "{}: evidence {} came from cache (age {age}); revalidate before submission",
                row.id, ev.id
            ));
        }
    }
    let cwe_ids: Vec<String> = finding
        .get("cwe_ids")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let own_remediation = finding
        .get("remediation")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let (remediation, remediation_source) =
        if !own_remediation.is_empty() && !own_remediation.starts_with("unassessed") {
            (own_remediation, "finding".to_string())
        } else if let Some(pointer) = &knowledge.remediation_pointer {
            (pointer.clone(), "knowledge-mapping".to_string())
        } else if let Some(mapped) = remediation_for(row.rule_id.as_deref(), &cwe_ids) {
            (mapped.to_string(), "mapping".to_string())
        } else {
            completeness
                .warnings
                .push(format!("{}: remediation not yet assessed", row.id));
            (
                "Remediation not yet assessed.".to_string(),
                "none".to_string(),
            )
        };
    let detail_raw: serde_json::Value =
        serde_json::from_str(&row.detail_json).unwrap_or_else(|_| serde_json::json!({}));
    let asset_version = crate::remediation::asset_version(&row.asset);
    let citations: Vec<Citation> = detail_raw
        .get("citations")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|c| {
                    let url = c.get("url")?.as_str()?.to_string();
                    let affected = c
                        .get("affected")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let version_match = match (&asset_version, &affected) {
                        (Some(v), Some(range)) => crate::remediation::version_matches(v, range),
                        _ => None,
                    };
                    Some(Citation {
                        url: redact(&url),
                        title: c.get("title").and_then(|v| v.as_str()).map(redact),
                        cve: c.get("cve").and_then(|v| v.as_str()).map(redact),
                        affected,
                        version_match,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    ReportFinding {
        knowledge,
        citations,
        proof: data
            .proof_by_finding
            .get(&row.id)
            .cloned()
            .unwrap_or_default(),
        finding,
        provenance: Provenance {
            source_class: row.source_class.clone(),
            rule_id: row.rule_id.clone(),
            fingerprint: row.fingerprint.clone(),
            project_id: row.project_id.clone(),
            seen_count: row.seen_count,
            first_seen_at: row.first_seen_at.clone(),
            last_seen_at: row.last_seen_at.clone(),
            regressed_at: row.regressed_at.clone(),
            observation_sessions: data
                .observation_sessions
                .get(&row.id)
                .cloned()
                .unwrap_or_default(),
        },
        evidence,
        remediation,
        remediation_source,
        cvss_score_recomputed: recomputed,
        unverified,
    }
}

fn sort_findings(findings: &mut [ReportFinding]) {
    findings.sort_by(|a, b| {
        let sev =
            |f: &ReportFinding| severity_rank(f.finding["severity"].as_str().unwrap_or("info"));
        sev(b)
            .cmp(&sev(a))
            .then(
                b.cvss_score_recomputed
                    .unwrap_or(0.0)
                    .partial_cmp(&a.cvss_score_recomputed.unwrap_or(0.0))
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
            .then(a.provenance.first_seen_at.cmp(&b.provenance.first_seen_at))
            .then(
                a.finding["id"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b.finding["id"].as_str().unwrap_or("")),
            )
    });
}

/// Assemble the report model deterministically (plan §4).
pub fn assemble(data: ReportData, opts: &ReportOptions) -> Report {
    let mut completeness = Completeness::default();
    let total_matching = data.findings.len() as u64;

    let mut body_rows: Vec<&FindingRow> = Vec::new();
    let mut appendix_rows: Vec<&FindingRow> = Vec::new();
    let mut fp_rows: Vec<&FindingRow> = Vec::new();
    for row in &data.findings {
        match row.status.as_str() {
            "rejected-false-positive" if !opts.include_false_positives && !opts.status_override => {
                fp_rows.push(row)
            }
            "candidate" | "unverified" if !opts.status_override => appendix_rows.push(row),
            _ => body_rows.push(row),
        }
    }
    // Cap body+appendix at limit, disclosed (D8-6).
    let mut truncated = false;
    let mut body: Vec<ReportFinding> = body_rows
        .iter()
        .map(|r| to_report_finding(r, &data, &mut completeness))
        .collect();
    let mut appendix: Vec<ReportFinding> = appendix_rows
        .iter()
        .map(|r| to_report_finding(r, &data, &mut completeness))
        .collect();
    sort_findings(&mut body);
    sort_findings(&mut appendix);
    if body.len() + appendix.len() > opts.limit {
        truncated = true;
        body.truncate(opts.limit);
        let remaining = opts.limit.saturating_sub(body.len());
        appendix.truncate(remaining);
        completeness.warnings.push(format!(
            "finding list truncated at cap {} of {total_matching} matching findings (--limit raises it)",
            opts.limit
        ));
    }
    if !appendix.is_empty() {
        completeness.warnings.push(format!(
            "{} unverified finding(s) in appendix; not presented as confirmed",
            appendix.len()
        ));
    }

    let false_positives: Vec<FalsePositive> = fp_rows
        .iter()
        .map(|r| {
            let detail = sanitize_finding(r);
            FalsePositive {
                id: r.id.clone(),
                title: redact(&r.title),
                asset: redact(&r.asset),
                notes: detail
                    .get("false_positive_notes")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
            }
        })
        .collect();

    // Summary over all matching findings (before cap).
    let mut summary = Summary {
        findings_total: total_matching,
        false_positive_count: fp_rows.len() as u64
            + data
                .findings
                .iter()
                .filter(|f| {
                    f.status == "rejected-false-positive"
                        && (opts.include_false_positives || opts.status_override)
                })
                .count() as u64,
        ..Default::default()
    };
    let mut assets = BTreeSet::new();
    for f in &data.findings {
        *summary.by_severity.entry(f.severity.clone()).or_default() += 1;
        *summary.by_status.entry(f.status.clone()).or_default() += 1;
        assets.insert(f.asset.clone());
        summary.observations_total += f.seen_count;
        if f.regressed_at.is_some() {
            summary.regressed += 1;
        }
        if matches!(f.status.as_str(), "candidate" | "unverified") || f.evidence_ids.is_empty() {
            summary.unverified += 1;
        }
    }
    summary.assets = assets.len() as u64;

    let mut limitations: Vec<String> = Vec::new();
    if summary.unverified > 0 {
        limitations.push(format!(
            "{} finding(s) are unverified/candidate and listed only in the appendix; they are not confirmed results.",
            summary.unverified
        ));
    }
    if summary.false_positive_count > 0 && !opts.include_false_positives {
        limitations.push(format!(
            "{} finding(s) were rejected as false positives and are summarized, not detailed (use --include-false-positives for detail).",
            summary.false_positive_count
        ));
    }
    if truncated {
        limitations.push(format!(
            "Finding list truncated at {} of {total_matching} matching findings.",
            opts.limit
        ));
    }
    if body.is_empty() && appendix.is_empty() {
        limitations.push(
            "No findings matched the report filters; absence of findings is not proof of absence of vulnerabilities."
                .to_string(),
        );
    }
    for w in &completeness.warnings {
        if w.contains("dangling") || w.contains("cache") {
            limitations.push(w.clone());
        }
    }
    // Wave D knowledge layer: deterministic prioritization +
    // coverage gaps over all matching findings (before cap).
    let prioritization = crate::knowledge::prioritize(&data.findings, &data.memory_texts, 10);
    let mut coverage_inputs = data.coverage_inputs.clone();
    if coverage_inputs.executed_tools.is_empty() {
        coverage_inputs.executed_tools = data.tools.iter().map(|t| t.name.clone()).collect();
    }
    coverage_inputs.report_generated = true;
    let coverage = crate::knowledge::coverage(&data.findings, &coverage_inputs);
    for gap in coverage.gaps.iter().take(8) {
        limitations.push(format!("Coverage gap: {gap}"));
    }
    let mut knowledge_notes: Vec<String> = vec![
        "CWE/CVE mapping and prioritization are deterministic Rust tables/scoring (Wave D); the model did not rank findings. No live CVE fetch was performed.".to_string(),
    ];
    if let Some(note) = &coverage_inputs.trivy_freshness {
        knowledge_notes.push(format!("Trivy DB freshness: {note}"));
    }
    if data
        .findings
        .iter()
        .any(|f| !crate::knowledge::map_finding(f).cve_ids.is_empty())
        && coverage_inputs.trivy_freshness.is_none()
    {
        knowledge_notes.push(
            "CVE findings present but trivy DB freshness was not probed for this report; run `rustysec tools doctor` for DB age.".to_string(),
        );
    }

    // Timeline: sessions, tasks, finding first-seen (titles/outcomes only).
    let mut timeline: Vec<TimelineEntry> = Vec::new();
    for s in &data.sessions {
        timeline.push(TimelineEntry {
            at: s.created_at.clone(),
            kind: "session".into(),
            text: format!(
                "Session {} started (mode {}, autonomy {})",
                s.id, s.mode, s.autonomy
            ),
        });
    }
    for t in &data.tasks {
        timeline.push(TimelineEntry {
            at: t.started_at.clone().unwrap_or_else(|| t.created_at.clone()),
            kind: "task".into(),
            text: format!(
                "Task {} in {}: {}{}",
                t.id,
                t.session_id,
                t.status,
                t.termination_reason
                    .as_ref()
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default()
            ),
        });
    }
    for f in &data.findings {
        timeline.push(TimelineEntry {
            at: f.first_seen_at.clone(),
            kind: "finding".into(),
            text: format!("Finding {} first observed: {}", f.id, redact(&f.title)),
        });
        if let Some(at) = &f.regressed_at {
            timeline.push(TimelineEntry {
                at: at.clone(),
                kind: "regression".into(),
                text: format!("Finding {} regressed", f.id),
            });
        }
    }
    timeline.sort_by(|a, b| a.at.cmp(&b.at).then(a.text.cmp(&b.text)));

    let usage = if opts.report_type == ReportType::BugBounty {
        None
    } else {
        Some(summarize_usage(&data.usage))
    };

    let period_from = data
        .sessions
        .iter()
        .map(|s| s.created_at.clone())
        .min()
        .or_else(|| data.findings.iter().map(|f| f.first_seen_at.clone()).min());
    let period_to = data
        .sessions
        .iter()
        .map(|s| s.updated_at.clone())
        .max()
        .or_else(|| data.findings.iter().map(|f| f.last_seen_at.clone()).max());

    if opts.strict && !completeness.warnings.is_empty() {
        let warnings = std::mem::take(&mut completeness.warnings);
        completeness.errors.extend(
            warnings
                .into_iter()
                .map(|w| format!("{w} (promoted by --strict)")),
        );
    }

    let mut report = Report {
        schema_version: "report/v1".into(),
        report_id: String::new(),
        report_type: opts.report_type,
        generated_at: opts.generated_at.clone(),
        generator: Generator {
            rustysec_version: opts.rustysec_version.clone(),
            mode: "deterministic".into(),
            narrative_model: None,
            narrative_tier: None,
        },
        engagement: Engagement {
            title: redact(opts.title.as_deref().unwrap_or(match opts.report_type {
                ReportType::Audit => "Security Audit Report",
                ReportType::BugBounty => "Bug Bounty Submission",
                ReportType::Executive => "Executive Security Summary",
                ReportType::Session => "Session Report",
                ReportType::Project => "Project Security Report",
                ReportType::Findings => "Findings Report",
            })),
            author: opts.author.as_ref().map(|a| redact(a)),
            scope_label: opts.scope_label.as_ref().map(|a| redact(a)),
            scope_hash: opts.scope_hash.clone(),
            mode: opts.mode.clone(),
            project_id: opts.project_id.clone(),
        },
        methodology: Methodology {
            tools: data.tools.clone(),
            sessions: data.sessions.iter().map(|s| s.id.clone()).collect(),
            period_from,
            period_to,
            audit_chain_ok: if opts.audit_appendix {
                data.audit_chain_ok
            } else {
                None
            },
            audit_events: if opts.audit_appendix {
                data.audit_events
            } else {
                None
            },
        },
        summary,
        appendix_unverified: appendix
            .iter()
            .map(|f| f.finding["id"].as_str().unwrap_or("").to_string())
            .collect(),
        findings: body,
        appendix_findings: appendix,
        false_positives,
        limitations,
        timeline,
        usage,
        completeness,
        contains_target_data: true,
        narrative: None,
        truncated,
        total_matching,
        prioritization,
        coverage,
        knowledge_notes,
        synthesis: data.synthesis.as_ref().map(|synthesis| {
            let mut synthesis = synthesis.clone();
            if opts.report_type == ReportType::BugBounty {
                // Bug-bounty submissions carry validated chains and
                // proof counts only; coverage matrix and intent
                // queue are internal engagement data.
                synthesis.chains.retain(|c| c.status == "validated");
                synthesis.chains_unverified = 0;
                synthesis.prioritized_intents.clear();
                synthesis.coverage = Default::default();
            }
            synthesis
        }),
    };
    report.report_id = report_id(&report);
    report
}

/// Deterministic report identity: hash of the model content
/// (excluding generated_at/report_id) — D8-17.
pub fn report_id(report: &Report) -> String {
    let mut clone = report.clone();
    clone.report_id = String::new();
    clone.generated_at = String::new();
    let json = serde_json::to_string(&clone).unwrap_or_default();
    let hash = Sha256::digest(json.as_bytes());
    format!("rpt_{}", hex_prefix(&hash, 16))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_prefix(hash: &[u8], chars: usize) -> String {
    hash.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        .chars()
        .take(chars)
        .collect()
}

pub fn summarize_usage(rows: &[UsageRow]) -> UsageSummary {
    let mut u = UsageSummary::default();
    for r in rows {
        u.calls += r.api_calls.max(1);
        u.input_tokens += r.input_tokens;
        u.output_tokens += r.output_tokens;
        u.cached_tokens += r.cached_tokens;
        u.estimated_cost_usd += r.estimated_cost_usd;
        for map in [
            (&mut u.by_phase, r.phase.clone()),
            (&mut u.by_model, r.model.clone()),
        ] {
            let e = map.0.entry(map.1).or_default();
            e.calls += r.api_calls.max(1);
            e.input_tokens += r.input_tokens;
            e.output_tokens += r.output_tokens;
            e.cached_tokens += r.cached_tokens;
            e.estimated_cost_usd += r.estimated_cost_usd;
        }
    }
    u
}
