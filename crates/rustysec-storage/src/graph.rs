//! Phase 11 Wave A engagement graph (deep-hunting plan §4,
//! migration 0005): engagements, asset graph, exploration graph,
//! coverage ledger (asset × vuln-class × auth-state), intent model,
//! proof table. Deterministic Rust writes only — parser
//! observations arrive pre-cap via the CLI graph sink, coverage is
//! derived from evidence-backed signals/intent completion, and
//! intent proposals are validated here (asset in-graph, risk class,
//! budget fit, dedup coalescing) before any worker exists (Wave B).
//!
//! Deviations from the §4.1 sketch, recorded in decision 0014:
//! coverage primary key includes `auth_state` (Appendix D); asset
//! kinds add `file`/`package` for local adapters; intents carry
//! `auth_state`, `budget_seconds`, `attempts`, `dedup_key`.

use crate::{AuditEventRow, StorageError, Store};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const ASSET_KINDS: &[&str] = &[
    "domain",
    "subdomain",
    "host",
    "service",
    "endpoint",
    "parameter",
    "technology",
    "file",
    "package",
];
pub const INTENT_KINDS: &[&str] = &[
    "recon",
    "enumerate",
    "fingerprint",
    "crawl",
    "discover",
    "validate",
    "chain",
    "report",
    // Phase 11 Wave D deep-recon intents (plan §7): distinct kinds
    // so dedup does not coalesce archive/cert/dns/js/param work
    // with enumerate/crawl on the same asset.
    "archive",
    "certs",
    "dns",
    "js",
    "params",
];
pub const INTENT_STATUSES: &[&str] = &[
    "proposed", "approved", "claimed", "running", "done", "failed", "blocked", "skipped",
];
pub const COVERAGE_STATES: &[&str] = &[
    "untested",
    "queued",
    "tested-clean",
    "finding",
    "validated",
    "false-positive",
    "not-applicable",
];
pub const RISK_CLASSES: &[&str] = &[
    "read-only",
    "network-passive",
    "network-active",
    "intrusive",
    "filesystem-write",
    "shell-template",
];
/// Duplicate-intent freshness window: an identical
/// asset+kind+class+auth intent proposed within this window (or
/// still open) coalesces into the existing row (plan §4.2).
pub const INTENT_DEDUP_TTL_SECONDS: i64 = 24 * 3600;

fn validation(msg: impl Into<String>) -> StorageError {
    StorageError::Validation(msg.into())
}

fn redact_text(s: &str) -> String {
    rustysec_core::redact::redact(s)
}

pub(crate) fn redact_json_pub(v: &Value) -> Value {
    redact_json(v)
}

fn redact_json(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(redact_text(s)),
        Value::Array(items) => Value::Array(items.iter().map(redact_json).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, val)| {
                    let lower = k.to_ascii_lowercase();
                    if (lower.contains("secret")
                        || lower.contains("password")
                        || lower == "token"
                        || lower == "cookie"
                        || lower == "set-cookie"
                        || lower == "authorization"
                        || lower.contains("api_key"))
                        && !val.is_null()
                    {
                        (k.clone(), Value::String("[REDACTED]".into()))
                    } else {
                        (k.clone(), redact_json(val))
                    }
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Epoch seconds for an RFC3339 UTC timestamp (`...Z`), enough for
/// TTL comparisons; unparseable = 0 (treated as stale).
pub(crate) fn epoch_seconds(rfc3339: &str) -> i64 {
    // Days-from-civil (Howard Hinnant) — no date dependency needed
    // for a TTL check.
    let b = rfc3339.as_bytes();
    if b.len() < 19 {
        return 0;
    }
    let num = |from: usize, len: usize| -> i64 { rfc3339[from..from + len].parse().unwrap_or(0) };
    let (y, m, d) = (num(0, 4), num(5, 2), num(8, 2));
    let (hh, mm, ss) = (num(11, 2), num(14, 2), num(17, 2));
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + hh * 3600 + mm * 60 + ss
}

// ------------------------------------------------------------------ rows

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngagementRow {
    pub schema_version: String,
    pub id: String,
    pub name: String,
    pub scope_hash: String,
    pub scope_label: Option<String>,
    pub mode: String,
    pub autonomy: String,
    pub budget_tokens: Option<u64>,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngagementCounts {
    pub assets: u64,
    pub edges: u64,
    pub intents_open: u64,
    pub intents_total: u64,
    pub exploration: u64,
    pub coverage_cells: u64,
    pub coverage_tested: u64,
    pub findings: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetRow {
    pub schema_version: String,
    pub id: String,
    pub engagement_id: String,
    pub kind: String,
    pub canonical: String,
    pub parent_id: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub source: String,
    pub attrs: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetEdgeRow {
    pub src_id: String,
    pub dst_id: String,
    pub src: String,
    pub dst: String,
    pub kind: String,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentRow {
    pub schema_version: String,
    pub id: String,
    pub engagement_id: String,
    pub kind: String,
    pub asset_id: Option<String>,
    pub asset: Option<String>,
    pub vuln_class: Option<String>,
    pub auth_state: String,
    pub skill_ref: Option<String>,
    pub risk_class: String,
    pub status: String,
    pub priority: i64,
    pub budget_tokens: Option<u64>,
    pub budget_tools: Option<u64>,
    pub budget_seconds: Option<u64>,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
    pub claimed_by: Option<String>,
    pub finished_at: Option<String>,
    pub attempts: u64,
    pub result_summary: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IntentProposal {
    pub kind: String,
    pub asset_id: Option<String>,
    pub vuln_class: Option<String>,
    pub auth_state: String,
    pub skill_ref: Option<String>,
    pub risk_class: String,
    pub priority: i64,
    pub budget_tokens: Option<u64>,
    pub budget_tools: Option<u64>,
    pub budget_seconds: Option<u64>,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplorationRow {
    pub id: String,
    pub engagement_id: String,
    pub intent_id: Option<String>,
    pub asset_id: Option<String>,
    pub action: String,
    pub outcome: String,
    pub evidence_id: Option<String>,
    pub finding_id: Option<String>,
    pub auth_state: String,
    pub detail: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageRow {
    pub schema_version: String,
    pub engagement_id: String,
    pub asset_id: String,
    pub asset_kind: String,
    pub asset: String,
    pub vuln_class: String,
    pub auth_state: String,
    pub state: String,
    pub last_intent_id: Option<String>,
    pub evidence_id: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageGap {
    pub asset_id: String,
    pub asset_kind: String,
    pub asset: String,
    pub vuln_class: String,
    pub auth_state: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofRow {
    pub id: String,
    pub finding_id: String,
    pub engagement_id: Option<String>,
    pub asset_id: Option<String>,
    pub request_evidence_id: Option<String>,
    pub response_evidence_id: Option<String>,
    pub verbatim_quote: Option<String>,
    pub captured_at: String,
    pub source: String,
    /// Recording-proxy capture this proof was bound from (Wave C).
    #[serde(default)]
    pub capture_id: Option<String>,
}

/// Storage-side graph ingest (mirrors tools::GraphWrite; storage
/// stays independent of tools, the CLI sink converts).
#[derive(Debug, Clone, Default)]
pub struct GraphIngest {
    pub tool: String,
    pub target: Option<String>,
    pub status: String,
    pub evidence_id: Option<String>,
    pub execution_id: String,
    pub auth_state: String,
    pub intent_id: Option<String>,
    pub assets: Vec<IngestAsset>,
    pub edges: Vec<IngestEdge>,
    pub coverage: Vec<IngestCoverage>,
}

#[derive(Debug, Clone)]
pub struct IngestAsset {
    pub kind: String,
    pub canonical: String,
    pub parent: Option<(String, String)>,
    pub attrs: Value,
}

#[derive(Debug, Clone)]
pub struct IngestEdge {
    pub src: (String, String),
    pub dst: (String, String),
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct IngestCoverage {
    pub asset: (String, String),
    pub vuln_class: String,
    pub finding: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GraphIngestReport {
    pub assets_upserted: u64,
    pub assets_new: u64,
    pub edges_upserted: u64,
    pub coverage_cells_updated: u64,
    pub exploration_id: String,
}

fn engagement_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EngagementRow> {
    Ok(EngagementRow {
        schema_version: "engagement/v1".into(),
        id: row.get(0)?,
        name: row.get(1)?,
        scope_hash: row.get(2)?,
        scope_label: row.get(3)?,
        mode: row.get(4)?,
        autonomy: row.get(5)?,
        budget_tokens: row.get::<_, Option<i64>>(6)?.map(|v| v as u64),
        status: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

const ENGAGEMENT_COLS: &str = "id, name, scope_hash, scope_label, mode, autonomy, budget_tokens, status, created_at, updated_at";

impl Store {
    fn audit_graph(&self, event_type: &str, detail: Value) -> Result<(), StorageError> {
        crate::insert_audit_conn(
            &self.conn,
            &AuditEventRow {
                id: rustysec_core::new_id("audit"),
                session_id: None,
                task_id: None,
                event_type: event_type.to_string(),
                detail_redacted_json: redact_json(&detail).to_string(),
                created_at: rustysec_core::now_rfc3339(),
            },
        )
    }

    // ------------------------------------------------------ engagements

    #[allow(clippy::too_many_arguments)]
    pub fn create_engagement(
        &self,
        name: &str,
        scope_hash: &str,
        scope_label: Option<&str>,
        mode: &str,
        autonomy: &str,
        budget_tokens: Option<u64>,
    ) -> Result<EngagementRow, StorageError> {
        let name = name.trim();
        if name.is_empty() || name.len() > 120 || name.chars().any(|c| c.is_control()) {
            return Err(validation(
                "engagement name must be 1-120 chars without control characters",
            ));
        }
        if scope_hash.is_empty() {
            return Err(validation(
                "engagement requires a scope hash (create it from a scope file)",
            ));
        }
        if !matches!(mode, "learn" | "lab" | "bug-bounty" | "audit") {
            return Err(validation(format!("invalid mode '{mode}'")));
        }
        if !matches!(autonomy, "manual" | "assisted" | "autonomous") {
            return Err(validation(format!("invalid autonomy '{autonomy}'")));
        }
        if self.conn.query_row(
            "SELECT COUNT(*) FROM engagements WHERE name = ?1",
            params![name],
            |r| r.get::<_, i64>(0),
        )? > 0
        {
            return Err(validation(format!(
                "engagement name '{name}' already exists"
            )));
        }
        let now = rustysec_core::now_rfc3339();
        let id = rustysec_core::new_id("eng");
        self.conn.execute(
            "INSERT INTO engagements(id, name, scope_hash, scope_label, mode, autonomy,
                budget_tokens, status, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,'active',?8,?8)",
            params![
                id,
                name,
                scope_hash,
                scope_label.map(redact_text),
                mode,
                autonomy,
                budget_tokens.map(|v| v as i64),
                now
            ],
        )?;
        self.audit_graph(
            "engagement_created",
            serde_json::json!({"engagement_id": id, "name": name, "scope_hash": scope_hash}),
        )?;
        self.get_engagement(&id)
    }

    pub fn list_engagements(
        &self,
        include_archived: bool,
    ) -> Result<Vec<EngagementRow>, StorageError> {
        let sql = if include_archived {
            format!("SELECT {ENGAGEMENT_COLS} FROM engagements ORDER BY created_at, id")
        } else {
            format!(
                "SELECT {ENGAGEMENT_COLS} FROM engagements WHERE status = 'active' ORDER BY created_at, id"
            )
        };
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], engagement_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Resolve by exact id, exact name, or unique id prefix.
    pub fn get_engagement(&self, id_or_name: &str) -> Result<EngagementRow, StorageError> {
        let found = self
            .conn
            .query_row(
                &format!("SELECT {ENGAGEMENT_COLS} FROM engagements WHERE id = ?1 OR name = ?1"),
                params![id_or_name],
                engagement_from_row,
            )
            .optional()?;
        if let Some(row) = found {
            return Ok(row);
        }
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {ENGAGEMENT_COLS} FROM engagements WHERE id LIKE ?1 ESCAPE '\\'"
        ))?;
        let pattern = format!(
            "{}%",
            id_or_name
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let rows = stmt.query_map(params![pattern], engagement_from_row)?;
        let mut matches = Vec::new();
        for r in rows {
            matches.push(r?);
        }
        match matches.len() {
            1 => Ok(matches.into_iter().next().unwrap()),
            0 => Err(StorageError::NotFound(format!("engagement '{id_or_name}'"))),
            n => Err(StorageError::Ambiguous(format!(
                "engagement prefix '{id_or_name}' matches {n} engagements"
            ))),
        }
    }

    pub fn archive_engagement(&self, id_or_name: &str) -> Result<EngagementRow, StorageError> {
        let eng = self.get_engagement(id_or_name)?;
        self.conn.execute(
            "UPDATE engagements SET status = 'archived', updated_at = ?2 WHERE id = ?1",
            params![eng.id, rustysec_core::now_rfc3339()],
        )?;
        self.audit_graph(
            "engagement_archived",
            serde_json::json!({"engagement_id": eng.id, "name": eng.name}),
        )?;
        self.get_engagement(&eng.id)
    }

    pub fn engagement_counts(&self, engagement_id: &str) -> Result<EngagementCounts, StorageError> {
        let count = |sql: &str| -> Result<u64, StorageError> {
            Ok(self
                .conn
                .query_row(sql, params![engagement_id], |r| r.get::<_, i64>(0))?
                as u64)
        };
        Ok(EngagementCounts {
            assets: count("SELECT COUNT(*) FROM assets WHERE engagement_id = ?1")?,
            edges: count("SELECT COUNT(*) FROM asset_edges WHERE engagement_id = ?1")?,
            intents_open: count(
                "SELECT COUNT(*) FROM intents WHERE engagement_id = ?1
                 AND status IN ('proposed','approved','claimed','running','blocked')",
            )?,
            intents_total: count("SELECT COUNT(*) FROM intents WHERE engagement_id = ?1")?,
            exploration: count("SELECT COUNT(*) FROM exploration WHERE engagement_id = ?1")?,
            coverage_cells: count("SELECT COUNT(*) FROM coverage WHERE engagement_id = ?1")?,
            coverage_tested: count(
                "SELECT COUNT(*) FROM coverage WHERE engagement_id = ?1
                 AND state IN ('tested-clean','finding','validated','false-positive')",
            )?,
            findings: count("SELECT COUNT(*) FROM findings WHERE engagement_id = ?1")?,
        })
    }

    pub fn link_session_engagement(
        &self,
        session_id: &str,
        engagement_id: &str,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE sessions SET engagement_id = ?2 WHERE id = ?1",
            params![session_id, engagement_id],
        )?;
        Ok(())
    }
}

impl Store {
    // ---------------------------------------------------------- ingest

    /// Deterministic graph write for one gated execution: dedup by
    /// canonical identity, re-observation updates last_seen/attrs,
    /// one exploration row, coverage signals applied with state
    /// precedence (validated/finding never downgraded by a later
    /// tested-clean). Single transaction; secrets redacted again
    /// here as defense in depth.
    pub fn ingest_graph(
        &mut self,
        engagement_id: &str,
        ingest: &GraphIngest,
    ) -> Result<GraphIngestReport, StorageError> {
        let eng = self.get_engagement(engagement_id)?;
        if eng.status != "active" {
            return Err(validation(format!(
                "engagement '{}' is {}; graph writes require an active engagement",
                eng.name, eng.status
            )));
        }
        if !rustysec_core::coverage::valid_auth_state(&ingest.auth_state) {
            return Err(validation(format!(
                "invalid auth_state '{}'",
                ingest.auth_state
            )));
        }
        let now = rustysec_core::now_rfc3339();
        let tx = self.conn.transaction()?;
        let mut report = GraphIngestReport::default();
        // (kind, canonical) -> asset id, dedup within the batch.
        let mut ids: BTreeMap<(String, String), String> = BTreeMap::new();

        let upsert = |tx: &rusqlite::Transaction<'_>,
                      kind: &str,
                      canonical: &str,
                      parent: Option<&(String, String)>,
                      attrs: &Value,
                      ids: &mut BTreeMap<(String, String), String>,
                      report: &mut GraphIngestReport|
         -> Result<Option<String>, StorageError> {
            if !ASSET_KINDS.contains(&kind) {
                return Ok(None);
            }
            let canonical = redact_text(canonical.trim());
            if canonical.is_empty() || canonical.len() > 2048 {
                return Ok(None);
            }
            let key = (kind.to_string(), canonical.clone());
            if let Some(id) = ids.get(&key) {
                return Ok(Some(id.clone()));
            }
            let parent_id = match parent {
                Some((pk, pc)) => ids.get(&(pk.clone(), redact_text(pc.trim()))).cloned(),
                None => None,
            };
            let existing: Option<String> = tx
                .query_row(
                    "SELECT id FROM assets WHERE engagement_id = ?1 AND kind = ?2 AND canonical = ?3",
                    params![engagement_id, kind, canonical],
                    |r| r.get(0),
                )
                .optional()?;
            let attrs_json = redact_json(attrs).to_string();
            let id = match existing {
                Some(id) => {
                    tx.execute(
                        "UPDATE assets SET last_seen = ?2, source = ?3,
                            attrs_json = CASE WHEN ?4 = '{}' THEN attrs_json ELSE ?4 END,
                            parent_id = COALESCE(parent_id, ?5)
                         WHERE id = ?1",
                        params![id, now, ingest.tool, attrs_json, parent_id],
                    )?;
                    id
                }
                None => {
                    let id = rustysec_core::new_id("asset");
                    tx.execute(
                        "INSERT INTO assets(id, engagement_id, kind, canonical, parent_id,
                            first_seen, last_seen, source, attrs_json)
                         VALUES (?1,?2,?3,?4,?5,?6,?6,?7,?8)",
                        params![
                            id,
                            engagement_id,
                            kind,
                            canonical,
                            parent_id,
                            now,
                            ingest.tool,
                            attrs_json
                        ],
                    )?;
                    report.assets_new += 1;
                    id
                }
            };
            report.assets_upserted += 1;
            ids.insert(key, id.clone());
            Ok(Some(id))
        };

        // Parents first so parent_id links resolve within the batch.
        for asset in &ingest.assets {
            if let Some(parent) = &asset.parent {
                upsert(
                    &tx,
                    &parent.0,
                    &parent.1,
                    None,
                    &serde_json::json!({}),
                    &mut ids,
                    &mut report,
                )?;
            }
        }
        for asset in &ingest.assets {
            upsert(
                &tx,
                &asset.kind,
                &asset.canonical,
                asset.parent.as_ref(),
                &asset.attrs,
                &mut ids,
                &mut report,
            )?;
        }
        for edge in &ingest.edges {
            let src = upsert(
                &tx,
                &edge.src.0,
                &edge.src.1,
                None,
                &serde_json::json!({}),
                &mut ids,
                &mut report,
            )?;
            let dst = upsert(
                &tx,
                &edge.dst.0,
                &edge.dst.1,
                None,
                &serde_json::json!({}),
                &mut ids,
                &mut report,
            )?;
            if let (Some(src), Some(dst)) = (src, dst) {
                if src == dst {
                    continue;
                }
                tx.execute(
                    "INSERT INTO asset_edges(engagement_id, src_id, dst_id, kind, first_seen, last_seen)
                     VALUES (?1,?2,?3,?4,?5,?5)
                     ON CONFLICT(engagement_id, src_id, dst_id, kind)
                     DO UPDATE SET last_seen = excluded.last_seen",
                    params![engagement_id, src, dst, edge.kind, now],
                )?;
                report.edges_upserted += 1;
            }
        }
        for signal in &ingest.coverage {
            if !rustysec_core::coverage::valid_vuln_class(&signal.vuln_class) {
                continue;
            }
            let asset_id = upsert(
                &tx,
                &signal.asset.0,
                &signal.asset.1,
                None,
                &serde_json::json!({}),
                &mut ids,
                &mut report,
            )?;
            let Some(asset_id) = asset_id else { continue };
            // Coverage derivation requires evidence: a signal
            // without an evidence id records the asset but never
            // marks a cell tested (plan §4.1).
            if ingest.evidence_id.is_none() {
                continue;
            }
            let state = if signal.finding {
                "finding"
            } else {
                "tested-clean"
            };
            apply_coverage(
                &tx,
                engagement_id,
                &asset_id,
                &signal.vuln_class,
                &ingest.auth_state,
                state,
                ingest.intent_id.as_deref(),
                ingest.evidence_id.as_deref(),
                &now,
            )?;
            report.coverage_cells_updated += 1;
        }

        // Primary asset for the exploration row: the target when it
        // resolves to an observed asset, else first observed asset.
        let primary_asset = ids.values().next().cloned();
        let exploration_id = rustysec_core::new_id("expl");
        tx.execute(
            "INSERT INTO exploration(id, engagement_id, intent_id, asset_id, action, outcome,
                evidence_id, finding_id, tool_execution_id, auth_state, detail_json, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,NULL,?8,?9,?10,?11)",
            params![
                exploration_id,
                engagement_id,
                ingest.intent_id,
                primary_asset,
                ingest.tool,
                ingest.status,
                ingest.evidence_id,
                ingest.execution_id,
                ingest.auth_state,
                redact_json(&serde_json::json!({
                    "target": ingest.target,
                    "assets_upserted": report.assets_upserted,
                    "assets_new": report.assets_new,
                    "edges_upserted": report.edges_upserted,
                    "coverage_cells_updated": report.coverage_cells_updated,
                }))
                .to_string(),
                now
            ],
        )?;
        tx.execute(
            "UPDATE engagements SET updated_at = ?2 WHERE id = ?1",
            params![engagement_id, now],
        )?;
        report.exploration_id = exploration_id;
        tx.commit()?;
        Ok(report)
    }

    pub fn list_assets(
        &self,
        engagement_id: &str,
        kind: Option<&str>,
        limit: u64,
    ) -> Result<Vec<AssetRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, engagement_id, kind, canonical, parent_id, first_seen, last_seen, source, attrs_json
             FROM assets WHERE engagement_id = ?1 AND (?2 IS NULL OR kind = ?2)
             ORDER BY kind, canonical LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![engagement_id, kind, limit as i64], |row| {
            Ok(AssetRow {
                schema_version: "asset/v1".into(),
                id: row.get(0)?,
                engagement_id: row.get(1)?,
                kind: row.get(2)?,
                canonical: row.get(3)?,
                parent_id: row.get(4)?,
                first_seen: row.get(5)?,
                last_seen: row.get(6)?,
                source: row.get(7)?,
                attrs: serde_json::from_str(&row.get::<_, String>(8)?)
                    .unwrap_or_else(|_| serde_json::json!({})),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_edges(
        &self,
        engagement_id: &str,
        limit: u64,
    ) -> Result<Vec<AssetEdgeRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT e.src_id, e.dst_id, s.kind || ':' || s.canonical,
                    d.kind || ':' || d.canonical, e.kind, e.first_seen, e.last_seen
             FROM asset_edges e
             JOIN assets s ON s.id = e.src_id
             JOIN assets d ON d.id = e.dst_id
             WHERE e.engagement_id = ?1 ORDER BY e.kind, s.canonical, d.canonical LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![engagement_id, limit as i64], |row| {
            Ok(AssetEdgeRow {
                src_id: row.get(0)?,
                dst_id: row.get(1)?,
                src: row.get(2)?,
                dst: row.get(3)?,
                kind: row.get(4)?,
                first_seen: row.get(5)?,
                last_seen: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_exploration(
        &self,
        engagement_id: &str,
        limit: u64,
    ) -> Result<Vec<ExplorationRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, engagement_id, intent_id, asset_id, action, outcome, evidence_id,
                    finding_id, auth_state, detail_json, created_at
             FROM exploration WHERE engagement_id = ?1 ORDER BY created_at DESC, id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![engagement_id, limit as i64], |row| {
            Ok(ExplorationRow {
                id: row.get(0)?,
                engagement_id: row.get(1)?,
                intent_id: row.get(2)?,
                asset_id: row.get(3)?,
                action: row.get(4)?,
                outcome: row.get(5)?,
                evidence_id: row.get(6)?,
                finding_id: row.get(7)?,
                auth_state: row.get(8)?,
                detail: serde_json::from_str(&row.get::<_, String>(9)?)
                    .unwrap_or_else(|_| serde_json::json!({})),
                created_at: row.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

/// Coverage state precedence: a stronger state is never downgraded
/// by a weaker later signal (validated, then finding, then
/// false-positive, then tested-clean, then queued, then untested;
/// not-applicable is sticky unless a finding/validated arrives).
fn coverage_rank(state: &str) -> u8 {
    match state {
        "validated" => 6,
        "finding" => 5,
        "false-positive" => 4,
        "tested-clean" => 3,
        "not-applicable" => 2,
        "queued" => 1,
        _ => 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_coverage(
    tx: &rusqlite::Transaction<'_>,
    engagement_id: &str,
    asset_id: &str,
    vuln_class: &str,
    auth_state: &str,
    state: &str,
    intent_id: Option<&str>,
    evidence_id: Option<&str>,
    now: &str,
) -> Result<(), StorageError> {
    let existing: Option<String> = tx
        .query_row(
            "SELECT state FROM coverage
             WHERE engagement_id = ?1 AND asset_id = ?2 AND vuln_class = ?3 AND auth_state = ?4",
            params![engagement_id, asset_id, vuln_class, auth_state],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(existing) = &existing
        && coverage_rank(existing) > coverage_rank(state)
    {
        // Keep the stronger state; still refresh provenance.
        tx.execute(
            "UPDATE coverage SET updated_at = ?5,
                last_intent_id = COALESCE(?6, last_intent_id)
             WHERE engagement_id = ?1 AND asset_id = ?2 AND vuln_class = ?3 AND auth_state = ?4",
            params![
                engagement_id,
                asset_id,
                vuln_class,
                auth_state,
                now,
                intent_id
            ],
        )?;
        return Ok(());
    }
    tx.execute(
        "INSERT INTO coverage(engagement_id, asset_id, vuln_class, auth_state, state,
            last_intent_id, evidence_id, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
         ON CONFLICT(engagement_id, asset_id, vuln_class, auth_state)
         DO UPDATE SET state = excluded.state,
            last_intent_id = COALESCE(excluded.last_intent_id, coverage.last_intent_id),
            evidence_id = COALESCE(excluded.evidence_id, coverage.evidence_id),
            updated_at = excluded.updated_at",
        params![
            engagement_id,
            asset_id,
            vuln_class,
            auth_state,
            state,
            intent_id,
            evidence_id,
            now
        ],
    )?;
    Ok(())
}

const INTENT_COLS: &str = "i.id, i.engagement_id, i.kind, i.asset_id, a.canonical, i.vuln_class,
    i.auth_state, i.skill_ref, i.risk_class, i.status, i.priority, i.budget_tokens,
    i.budget_tools, i.budget_seconds, i.created_by, i.created_at, i.updated_at,
    i.claimed_by, i.finished_at, i.attempts, i.result_summary";

fn intent_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<IntentRow> {
    Ok(IntentRow {
        schema_version: "intent/v1".into(),
        id: row.get(0)?,
        engagement_id: row.get(1)?,
        kind: row.get(2)?,
        asset_id: row.get(3)?,
        asset: row.get(4)?,
        vuln_class: row.get(5)?,
        auth_state: row.get(6)?,
        skill_ref: row.get(7)?,
        risk_class: row.get(8)?,
        status: row.get(9)?,
        priority: row.get(10)?,
        budget_tokens: row.get::<_, Option<i64>>(11)?.map(|v| v as u64),
        budget_tools: row.get::<_, Option<i64>>(12)?.map(|v| v as u64),
        budget_seconds: row.get::<_, Option<i64>>(13)?.map(|v| v as u64),
        created_by: row.get(14)?,
        created_at: row.get(15)?,
        updated_at: row.get(16)?,
        claimed_by: row.get(17)?,
        finished_at: row.get(18)?,
        attempts: row.get::<_, i64>(19)? as u64,
        result_summary: row.get(20)?,
    })
}

impl Store {
    // ---------------------------------------------------------- intents

    /// Validate + record an intent proposal (plan §4.2). Returns
    /// (row, coalesced): a duplicate open/fresh intent returns the
    /// existing row instead of creating work. The planner (Wave B)
    /// and operator both go through here; an LLM proposal is
    /// untrusted input validated identically.
    pub fn propose_intent(
        &self,
        engagement_id: &str,
        proposal: &IntentProposal,
    ) -> Result<(IntentRow, bool), StorageError> {
        let eng = self.get_engagement(engagement_id)?;
        if eng.status != "active" {
            return Err(validation(format!(
                "engagement '{}' is {}; intents require an active engagement",
                eng.name, eng.status
            )));
        }
        if !INTENT_KINDS.contains(&proposal.kind.as_str()) {
            return Err(validation(format!(
                "invalid intent kind '{}' ({})",
                proposal.kind,
                INTENT_KINDS.join("|")
            )));
        }
        if !RISK_CLASSES.contains(&proposal.risk_class.as_str()) {
            return Err(validation(format!(
                "invalid risk_class '{}'",
                proposal.risk_class
            )));
        }
        if !matches!(proposal.created_by.as_str(), "planner" | "llm" | "operator") {
            return Err(validation(format!(
                "invalid created_by '{}' (planner|llm|operator)",
                proposal.created_by
            )));
        }
        if !rustysec_core::coverage::valid_auth_state(&proposal.auth_state) {
            return Err(validation(format!(
                "invalid auth_state '{}'",
                proposal.auth_state
            )));
        }
        if let Some(class) = &proposal.vuln_class
            && !rustysec_core::coverage::valid_vuln_class(class)
        {
            return Err(validation(format!("invalid vuln_class '{class}'")));
        }
        if let Some(asset_id) = &proposal.asset_id {
            let in_graph: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM assets WHERE id = ?1 AND engagement_id = ?2",
                params![asset_id, engagement_id],
                |r| r.get(0),
            )?;
            if in_graph == 0 {
                return Err(validation(
                    "intent asset must exist in the engagement graph (scope is re-checked at claim time in Wave B)",
                ));
            }
        }
        if let (Some(cap), Some(budget)) = (eng.budget_tokens, proposal.budget_tokens)
            && budget > cap
        {
            return Err(validation(format!(
                "intent budget_tokens {budget} exceeds engagement budget {cap}"
            )));
        }
        let dedup_key = crate::sha256_hex(
            format!(
                "{}|{}|{}|{}|{}",
                engagement_id,
                proposal.kind,
                proposal.asset_id.as_deref().unwrap_or(""),
                proposal.vuln_class.as_deref().unwrap_or(""),
                proposal.auth_state
            )
            .as_bytes(),
        );
        let now = rustysec_core::now_rfc3339();
        let existing = self
            .conn
            .query_row(
                &format!(
                    "SELECT {INTENT_COLS}, i.created_at FROM intents i
                     LEFT JOIN assets a ON a.id = i.asset_id
                     WHERE i.dedup_key = ?1
                       AND i.status IN ('proposed','approved','claimed','running','blocked','done','failed')
                     ORDER BY i.created_at DESC LIMIT 1"
                ),
                params![dedup_key],
                |row| {
                    let intent = intent_from_row(row)?;
                    let created: String = row.get(21)?;
                    Ok((intent, created))
                },
            )
            .optional()?;
        if let Some((intent, created)) = existing {
            let open = matches!(
                intent.status.as_str(),
                "proposed" | "approved" | "claimed" | "running" | "blocked"
            );
            let fresh = epoch_seconds(&now) - epoch_seconds(&created) <= INTENT_DEDUP_TTL_SECONDS;
            // Fresh done intents coalesce (no duplicate execution);
            // so do finally-failed intents (attempt cap reached):
            // without this the planner re-proposes a failing intent
            // every round (live-found: crt.sh egress failure retried
            // 4x in one hunt). After the TTL a retry is allowed.
            let finally_failed = intent.status == "failed" && intent.attempts >= 2;
            if open || ((intent.status == "done" || finally_failed) && fresh) {
                return Ok((intent, true));
            }
        }
        let id = rustysec_core::new_id("intent");
        self.conn.execute(
            "INSERT INTO intents(id, engagement_id, kind, asset_id, vuln_class, auth_state,
                skill_ref, risk_class, status, priority, budget_tokens, budget_tools,
                budget_seconds, created_by, created_at, updated_at, dedup_key)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'proposed',?9,?10,?11,?12,?13,?14,?14,?15)",
            params![
                id,
                engagement_id,
                proposal.kind,
                proposal.asset_id,
                proposal.vuln_class,
                proposal.auth_state,
                proposal.skill_ref.as_deref().map(redact_text),
                proposal.risk_class,
                proposal.priority,
                proposal.budget_tokens.map(|v| v as i64),
                proposal.budget_tools.map(|v| v as i64),
                proposal.budget_seconds.map(|v| v as i64),
                proposal.created_by,
                now,
                dedup_key
            ],
        )?;
        // Queue the coverage cell so gaps distinguish queued from
        // untested (only when the intent names a class + asset).
        if let (Some(asset_id), Some(class)) = (&proposal.asset_id, &proposal.vuln_class) {
            self.conn.execute(
                "INSERT INTO coverage(engagement_id, asset_id, vuln_class, auth_state, state,
                    last_intent_id, updated_at)
                 VALUES (?1,?2,?3,?4,'queued',?5,?6)
                 ON CONFLICT(engagement_id, asset_id, vuln_class, auth_state)
                 DO UPDATE SET last_intent_id = excluded.last_intent_id, updated_at = excluded.updated_at
                 WHERE coverage.state IN ('untested','queued')",
                params![
                    engagement_id,
                    asset_id,
                    class,
                    proposal.auth_state,
                    id,
                    now
                ],
            )?;
        }
        Ok((self.get_intent(&id)?, false))
    }

    pub fn get_intent(&self, id_or_prefix: &str) -> Result<IntentRow, StorageError> {
        let found = self
            .conn
            .query_row(
                &format!(
                    "SELECT {INTENT_COLS} FROM intents i LEFT JOIN assets a ON a.id = i.asset_id
                     WHERE i.id = ?1"
                ),
                params![id_or_prefix],
                intent_from_row,
            )
            .optional()?;
        if let Some(row) = found {
            return Ok(row);
        }
        let pattern = format!(
            "{}%",
            id_or_prefix
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {INTENT_COLS} FROM intents i LEFT JOIN assets a ON a.id = i.asset_id
             WHERE i.id LIKE ?1 ESCAPE '\\'"
        ))?;
        let rows = stmt.query_map(params![pattern], intent_from_row)?;
        let mut matches = Vec::new();
        for r in rows {
            matches.push(r?);
        }
        match matches.len() {
            1 => Ok(matches.into_iter().next().unwrap()),
            0 => Err(StorageError::NotFound(format!("intent '{id_or_prefix}'"))),
            n => Err(StorageError::Ambiguous(format!(
                "intent prefix '{id_or_prefix}' matches {n} intents"
            ))),
        }
    }

    pub fn list_intents(
        &self,
        engagement_id: Option<&str>,
        status: Option<&str>,
        limit: u64,
    ) -> Result<Vec<IntentRow>, StorageError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {INTENT_COLS} FROM intents i LEFT JOIN assets a ON a.id = i.asset_id
             WHERE (?1 IS NULL OR i.engagement_id = ?1)
               AND (?2 IS NULL OR i.status = ?2)
             ORDER BY i.priority DESC, i.created_at, i.id LIMIT ?3"
        ))?;
        let rows = stmt.query_map(
            params![engagement_id, status, limit as i64],
            intent_from_row,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Operator approval of a proposed intent. Intrusive intents
    /// are approve-each at execution too (Wave B gate); approving
    /// the intent never pre-approves the tool call (DH-7).
    pub fn approve_intent(&self, id_or_prefix: &str) -> Result<IntentRow, StorageError> {
        let intent = self.get_intent(id_or_prefix)?;
        if intent.status != "proposed" {
            return Err(validation(format!(
                "intent {} is {}; only proposed intents can be approved",
                intent.id, intent.status
            )));
        }
        self.conn.execute(
            "UPDATE intents SET status = 'approved', updated_at = ?2 WHERE id = ?1",
            params![intent.id, rustysec_core::now_rfc3339()],
        )?;
        self.audit_graph(
            "intent_approved",
            serde_json::json!({
                "intent_id": intent.id, "engagement_id": intent.engagement_id,
                "kind": intent.kind, "risk_class": intent.risk_class,
            }),
        )?;
        self.get_intent(&intent.id)
    }

    pub fn skip_intent(&self, id_or_prefix: &str) -> Result<IntentRow, StorageError> {
        let intent = self.get_intent(id_or_prefix)?;
        if !matches!(intent.status.as_str(), "proposed" | "approved" | "blocked") {
            return Err(validation(format!(
                "intent {} is {}; only proposed/approved/blocked intents can be skipped",
                intent.id, intent.status
            )));
        }
        self.conn.execute(
            "UPDATE intents SET status = 'skipped', finished_at = ?2, updated_at = ?2 WHERE id = ?1",
            params![intent.id, rustysec_core::now_rfc3339()],
        )?;
        self.audit_graph(
            "intent_skipped",
            serde_json::json!({"intent_id": intent.id, "engagement_id": intent.engagement_id}),
        )?;
        self.get_intent(&intent.id)
    }

    /// Atomic claim for Wave B workers: exactly one worker wins an
    /// approved intent (single UPDATE … WHERE status='approved').
    pub fn claim_intent(
        &self,
        id_or_prefix: &str,
        worker: &str,
    ) -> Result<Option<IntentRow>, StorageError> {
        let intent = self.get_intent(id_or_prefix)?;
        let now = rustysec_core::now_rfc3339();
        let changed = self.conn.execute(
            "UPDATE intents SET status = 'claimed', claimed_by = ?2, claimed_at = ?3,
                attempts = attempts + 1, updated_at = ?3
             WHERE id = ?1 AND status = 'approved'",
            params![intent.id, worker, now],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        Ok(Some(self.get_intent(&intent.id)?))
    }

    /// Finish a claimed/running intent. Coverage derivation: a
    /// done intent naming asset+class marks the cell tested-clean
    /// only with evidence; `finding` outcome marks finding.
    /// Failed/blocked never marks tested.
    pub fn finish_intent(
        &mut self,
        id_or_prefix: &str,
        outcome: &str,
        evidence_id: Option<&str>,
        result_summary: Option<&str>,
    ) -> Result<IntentRow, StorageError> {
        if !matches!(outcome, "done" | "failed" | "blocked") {
            return Err(validation(format!(
                "invalid intent outcome '{outcome}' (done|failed|blocked)"
            )));
        }
        let intent = self.get_intent(id_or_prefix)?;
        if !matches!(intent.status.as_str(), "claimed" | "running" | "approved") {
            return Err(validation(format!(
                "intent {} is {}; only approved/claimed/running intents can finish",
                intent.id, intent.status
            )));
        }
        let now = rustysec_core::now_rfc3339();
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE intents SET status = ?2, finished_at = ?3, updated_at = ?3,
                result_summary = ?4 WHERE id = ?1",
            params![
                intent.id,
                outcome,
                now,
                result_summary.map(|s| redact_text(s).chars().take(500).collect::<String>())
            ],
        )?;
        if outcome == "done"
            && let (Some(asset_id), Some(class), Some(evidence)) =
                (&intent.asset_id, &intent.vuln_class, evidence_id)
        {
            apply_coverage(
                &tx,
                &intent.engagement_id,
                asset_id,
                class,
                &intent.auth_state,
                "tested-clean",
                Some(&intent.id),
                Some(evidence),
                &now,
            )?;
        }
        tx.commit()?;
        self.get_intent(&intent.id)
    }

    // --------------------------------------------------------- coverage

    pub fn list_coverage(
        &self,
        engagement_id: &str,
        limit: u64,
    ) -> Result<Vec<CoverageRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT c.engagement_id, c.asset_id, a.kind, a.canonical, c.vuln_class,
                    c.auth_state, c.state, c.last_intent_id, c.evidence_id, c.updated_at
             FROM coverage c JOIN assets a ON a.id = c.asset_id
             WHERE c.engagement_id = ?1
             ORDER BY a.kind, a.canonical, c.vuln_class, c.auth_state LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![engagement_id, limit as i64], |row| {
            Ok(CoverageRow {
                schema_version: "coverage/v1".into(),
                engagement_id: row.get(0)?,
                asset_id: row.get(1)?,
                asset_kind: row.get(2)?,
                asset: row.get(3)?,
                vuln_class: row.get(4)?,
                auth_state: row.get(5)?,
                state: row.get(6)?,
                last_intent_id: row.get(7)?,
                evidence_id: row.get(8)?,
                updated_at: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Gaps = applicable asset×class×auth cells with no tested
    /// state. Auth dimension defaults to unauthenticated +
    /// authenticated; a profile-specific cell
    /// (`authenticated:<label>`) also satisfies the generic
    /// authenticated cell for gap purposes.
    pub fn coverage_gaps(
        &self,
        engagement_id: &str,
        auth_states: &[String],
        limit: u64,
    ) -> Result<Vec<CoverageGap>, StorageError> {
        let assets = self.list_assets(engagement_id, None, 100_000)?;
        let cells = self.list_coverage(engagement_id, 1_000_000)?;
        let mut tested: std::collections::BTreeSet<(String, String, String)> =
            std::collections::BTreeSet::new();
        let mut states: BTreeMap<(String, String, String), String> = BTreeMap::new();
        for cell in &cells {
            let key = (
                cell.asset_id.clone(),
                cell.vuln_class.clone(),
                cell.auth_state.clone(),
            );
            states.insert(key.clone(), cell.state.clone());
            if matches!(
                cell.state.as_str(),
                "tested-clean" | "finding" | "validated" | "false-positive" | "not-applicable"
            ) {
                tested.insert(key);
                if cell.auth_state.starts_with("authenticated") {
                    tested.insert((
                        cell.asset_id.clone(),
                        cell.vuln_class.clone(),
                        "authenticated".to_string(),
                    ));
                    // Single-auth-state classes count once in the
                    // denominator; authenticated evidence satisfies
                    // that one cell.
                    if rustysec_core::coverage::applicable_auth_states(&cell.vuln_class).len() == 1
                    {
                        tested.insert((
                            cell.asset_id.clone(),
                            cell.vuln_class.clone(),
                            "unauthenticated".to_string(),
                        ));
                    }
                }
            }
        }
        let mut gaps = Vec::new();
        for asset in &assets {
            // Relevance-filtered cells (static assets carry none).
            // Each denominator cell maps to at most one requested
            // auth-state: exact match preferred, otherwise an
            // authenticated request maps onto the cell (profile
            // labels included), so planner calls with a single
            // profile auth-state still see their gaps exactly once.
            for (class, cell_auth) in
                rustysec_core::coverage::applicable_cells(&asset.kind, &asset.canonical)
            {
                let chosen = auth_states
                    .iter()
                    .find(|a| a.as_str() == cell_auth)
                    .or_else(|| {
                        auth_states.iter().find(|a| {
                            (cell_auth == "authenticated" && a.starts_with("authenticated:"))
                                || (cell_auth == "unauthenticated"
                                    && rustysec_core::coverage::applicable_auth_states(class).len()
                                        == 1
                                    && a.starts_with("authenticated"))
                        })
                    });
                let Some(auth) = chosen else { continue };
                let key = (asset.id.clone(), class.to_string(), cell_auth.to_string());
                if !tested.contains(&key) {
                    gaps.push(CoverageGap {
                        asset_id: asset.id.clone(),
                        asset_kind: asset.kind.clone(),
                        asset: asset.canonical.clone(),
                        vuln_class: class.to_string(),
                        auth_state: auth.clone(),
                        state: states
                            .get(&key)
                            .cloned()
                            .unwrap_or_else(|| "untested".into()),
                    });
                    if gaps.len() as u64 >= limit {
                        return Ok(gaps);
                    }
                }
            }
        }
        Ok(gaps)
    }

    /// Operator/planner coverage override for not-applicable and
    /// false-positive adjudication; tested states require evidence
    /// and go through ingest/finish, never this path.
    pub fn set_coverage_state(
        &mut self,
        engagement_id: &str,
        asset_id: &str,
        vuln_class: &str,
        auth_state: &str,
        state: &str,
    ) -> Result<(), StorageError> {
        if !matches!(state, "not-applicable" | "false-positive" | "untested") {
            return Err(validation(format!(
                "coverage state '{state}' cannot be asserted directly; tested states are derived from evidence"
            )));
        }
        if !rustysec_core::coverage::valid_vuln_class(vuln_class)
            || !rustysec_core::coverage::valid_auth_state(auth_state)
        {
            return Err(validation("invalid vuln_class or auth_state"));
        }
        let now = rustysec_core::now_rfc3339();
        let tx = self.conn.transaction()?;
        apply_coverage(
            &tx,
            engagement_id,
            asset_id,
            vuln_class,
            auth_state,
            state,
            None,
            None,
            &now,
        )?;
        tx.commit()?;
        Ok(())
    }

    // ------------------------------------------------- findings / proof

    /// Link a durable finding to the engagement and, when its asset
    /// string canonicalizes to an in-graph asset, to that asset;
    /// coverage cell for a known class becomes `finding`.
    pub fn link_finding_engagement(
        &mut self,
        finding_id: &str,
        engagement_id: &str,
        vuln_class: Option<&str>,
        auth_state: &str,
    ) -> Result<(), StorageError> {
        let asset_text: Option<String> = self
            .conn
            .query_row(
                "SELECT asset FROM findings WHERE id = ?1",
                params![finding_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(asset_text) = asset_text else {
            return Err(StorageError::NotFound(format!("finding '{finding_id}'")));
        };
        // Candidate canonical forms: raw, URL-normalized without
        // query values, host:port service form, file path w/o line.
        let mut candidates: Vec<String> = vec![asset_text.clone()];
        if let Some((base, _)) = asset_text.split_once('?') {
            candidates.push(base.to_string());
        }
        if let Some((file, line)) = asset_text.rsplit_once(':')
            && line.chars().all(|c| c.is_ascii_digit())
        {
            candidates.push(file.to_string());
            candidates.push(format!("{file}:{line}/tcp"));
        }
        let mut asset_id: Option<String> = None;
        for candidate in &candidates {
            asset_id = self
                .conn
                .query_row(
                    "SELECT id FROM assets WHERE engagement_id = ?1 AND canonical = ?2 LIMIT 1",
                    params![engagement_id, candidate],
                    |r| r.get(0),
                )
                .optional()?;
            if asset_id.is_some() {
                break;
            }
        }
        let now = rustysec_core::now_rfc3339();
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE findings SET engagement_id = ?2, asset_id = COALESCE(?3, asset_id)
             WHERE id = ?1",
            params![finding_id, engagement_id, asset_id],
        )?;
        if let (Some(asset_id), Some(class)) = (&asset_id, vuln_class)
            && rustysec_core::coverage::valid_vuln_class(class)
            && rustysec_core::coverage::valid_auth_state(auth_state)
        {
            let evidence: Option<String> = tx
                .query_row(
                    "SELECT evidence_id FROM finding_evidence WHERE finding_id = ?1 LIMIT 1",
                    params![finding_id],
                    |r| r.get(0),
                )
                .optional()?;
            if evidence.is_some() {
                apply_coverage(
                    &tx,
                    engagement_id,
                    asset_id,
                    class,
                    auth_state,
                    "finding",
                    None,
                    evidence.as_deref(),
                    &now,
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Record proof binding. Promotion to validated requires a
    /// proof row (DH-10, enforced in `set_finding_status`); the
    /// checked path for proxy captures is
    /// `capture::Store::bind_proof_checked` (verbatim-quote check).
    #[allow(clippy::too_many_arguments)] // proof binding fields
    pub fn add_proof(
        &self,
        finding_id: &str,
        engagement_id: Option<&str>,
        asset_id: Option<&str>,
        request_evidence_id: Option<&str>,
        response_evidence_id: Option<&str>,
        verbatim_quote: Option<&str>,
        source: &str,
    ) -> Result<ProofRow, StorageError> {
        self.add_proof_with_capture(
            finding_id,
            engagement_id,
            asset_id,
            request_evidence_id,
            response_evidence_id,
            verbatim_quote,
            source,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)] // proof binding fields
    pub fn add_proof_with_capture(
        &self,
        finding_id: &str,
        engagement_id: Option<&str>,
        asset_id: Option<&str>,
        request_evidence_id: Option<&str>,
        response_evidence_id: Option<&str>,
        verbatim_quote: Option<&str>,
        source: &str,
        capture_id: Option<&str>,
    ) -> Result<ProofRow, StorageError> {
        if !matches!(source, "proxy" | "validation" | "adapter") {
            return Err(validation(format!(
                "invalid proof source '{source}' (proxy|validation|adapter)"
            )));
        }
        let exists: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM findings WHERE id = ?1",
            params![finding_id],
            |r| r.get(0),
        )?;
        if exists == 0 {
            return Err(StorageError::NotFound(format!("finding '{finding_id}'")));
        }
        let id = rustysec_core::new_id("proof");
        let now = rustysec_core::now_rfc3339();
        self.conn.execute(
            "INSERT INTO proof(id, finding_id, engagement_id, asset_id, request_evidence_id,
                response_evidence_id, verbatim_quote, captured_at, source, capture_id)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                id,
                finding_id,
                engagement_id,
                asset_id,
                request_evidence_id,
                response_evidence_id,
                verbatim_quote.map(|q| redact_text(q).chars().take(1000).collect::<String>()),
                now,
                source,
                capture_id
            ],
        )?;
        self.audit_graph(
            "proof_bound",
            serde_json::json!({"proof_id": id, "finding_id": finding_id, "source": source, "capture_id": capture_id}),
        )?;
        Ok(ProofRow {
            id,
            finding_id: finding_id.to_string(),
            engagement_id: engagement_id.map(|s| s.to_string()),
            asset_id: asset_id.map(|s| s.to_string()),
            request_evidence_id: request_evidence_id.map(|s| s.to_string()),
            response_evidence_id: response_evidence_id.map(|s| s.to_string()),
            verbatim_quote: verbatim_quote.map(redact_text),
            captured_at: now,
            source: source.to_string(),
            capture_id: capture_id.map(|s| s.to_string()),
        })
    }

    pub fn list_proof(&self, finding_id: &str) -> Result<Vec<ProofRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, finding_id, engagement_id, asset_id, request_evidence_id,
                    response_evidence_id, verbatim_quote, captured_at, source, capture_id
             FROM proof WHERE finding_id = ?1 ORDER BY captured_at, id",
        )?;
        let rows = stmt.query_map(params![finding_id], |row| {
            Ok(ProofRow {
                id: row.get(0)?,
                finding_id: row.get(1)?,
                engagement_id: row.get(2)?,
                asset_id: row.get(3)?,
                request_evidence_id: row.get(4)?,
                response_evidence_id: row.get(5)?,
                verbatim_quote: row.get(6)?,
                captured_at: row.get(7)?,
                source: row.get(8)?,
                capture_id: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Redacted engagement export bundle (`engagement-export/v1`):
    /// graph + coverage + intents + exploration + linked findings.
    /// Target-sensitive: caller warns; redaction applied here.
    pub fn export_engagement(&self, engagement_id: &str) -> Result<Value, StorageError> {
        let eng = self.get_engagement(engagement_id)?;
        let counts = self.engagement_counts(&eng.id)?;
        let assets = self.list_assets(&eng.id, None, 100_000)?;
        let edges = self.list_edges(&eng.id, 100_000)?;
        let intents = self.list_intents(Some(&eng.id), None, 100_000)?;
        let coverage = self.list_coverage(&eng.id, 1_000_000)?;
        let exploration = self.list_exploration(&eng.id, 100_000)?;
        let mut stmt = self.conn.prepare(
            "SELECT id, title, severity, status, asset, asset_id FROM findings
             WHERE engagement_id = ?1 ORDER BY severity, title",
        )?;
        let finding_rows = stmt.query_map(params![eng.id], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "title": row.get::<_, String>(1)?,
                "severity": row.get::<_, String>(2)?,
                "status": row.get::<_, String>(3)?,
                "asset": row.get::<_, String>(4)?,
                "asset_id": row.get::<_, Option<String>>(5)?,
            }))
        })?;
        let mut findings = Vec::new();
        for r in finding_rows {
            findings.push(r?);
        }
        let bundle = serde_json::json!({
            "schema_version": "engagement-export/v1",
            "exported_at": rustysec_core::now_rfc3339(),
            "engagement": eng,
            "counts": counts,
            "assets": assets,
            "edges": edges,
            "intents": intents,
            "coverage": coverage,
            "exploration": exploration,
            "findings": findings,
            "note": "target-sensitive engagement data; secrets redacted; coverage tested-clean means tested with evidence, not secure",
        });
        self.audit_graph(
            "engagement_exported",
            serde_json::json!({"engagement_id": eng.id, "assets": counts.assets}),
        )?;
        Ok(redact_json(&bundle))
    }
}

// ---------------------------------------------------------- Wave B hunt

/// Minimal engagement finding view for the planner (Wave B):
/// unverified findings drive validation intents; no detail body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngagementFinding {
    pub id: String,
    pub title: String,
    /// Wave F: deterministic vuln-class derivation input.
    pub rule_id: Option<String>,
    pub severity: String,
    pub status: String,
    pub asset: String,
    pub asset_id: Option<String>,
}

impl Store {
    /// Seed assets deterministically from the operator scope file
    /// (Wave B hunt start): canonical kind+identity rows only, no
    /// exploration row (seeding is not exploration), no coverage.
    /// Returns how many were newly inserted.
    pub fn seed_assets(
        &self,
        engagement_id: &str,
        seeds: &[(String, String)],
    ) -> Result<u64, StorageError> {
        let eng = self.get_engagement(engagement_id)?;
        if eng.status != "active" {
            return Err(validation(format!(
                "engagement '{}' is {}; seeding requires an active engagement",
                eng.name, eng.status
            )));
        }
        let now = rustysec_core::now_rfc3339();
        let mut inserted = 0u64;
        for (kind, canonical) in seeds {
            if !ASSET_KINDS.contains(&kind.as_str()) {
                continue;
            }
            let canonical = redact_text(canonical.trim());
            if canonical.is_empty() || canonical.len() > 2048 {
                continue;
            }
            inserted += self.conn.execute(
                "INSERT OR IGNORE INTO assets(id, engagement_id, kind, canonical, parent_id,
                    first_seen, last_seen, source, attrs_json)
                 VALUES (?1,?2,?3,?4,NULL,?5,?5,'scope-seed','{}')",
                params![
                    rustysec_core::new_id("asset"),
                    engagement_id,
                    kind,
                    canonical,
                    now
                ],
            )? as u64;
        }
        if inserted > 0 {
            self.audit_graph(
                "engagement_seeded",
                serde_json::json!({"engagement_id": engagement_id, "assets_new": inserted}),
            )?;
        }
        Ok(inserted)
    }

    pub fn get_asset(&self, asset_id: &str) -> Result<Option<AssetRow>, StorageError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, engagement_id, kind, canonical, parent_id, first_seen, last_seen, source, attrs_json
                 FROM assets WHERE id = ?1",
                params![asset_id],
                |row| {
                    Ok(AssetRow {
                        schema_version: "asset/v1".into(),
                        id: row.get(0)?,
                        engagement_id: row.get(1)?,
                        kind: row.get(2)?,
                        canonical: row.get(3)?,
                        parent_id: row.get(4)?,
                        first_seen: row.get(5)?,
                        last_seen: row.get(6)?,
                        source: row.get(7)?,
                        attrs: serde_json::from_str(&row.get::<_, String>(8)?)
                            .unwrap_or_else(|_| serde_json::json!({})),
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Atomic next-intent claim for Wave B workers: one UPDATE whose
    /// subquery picks the highest-priority approved intent, so two
    /// workers (even in separate processes) can never claim the same
    /// intent. `allow_intrusive=false` leaves intrusive intents
    /// approved-but-waiting (autonomous mode, DH-7).
    pub fn claim_next_intent(
        &self,
        engagement_id: &str,
        worker: &str,
        allow_intrusive: bool,
    ) -> Result<Option<IntentRow>, StorageError> {
        let now = rustysec_core::now_rfc3339();
        let claimed_id: Option<String> = self
            .conn
            .query_row(
                "UPDATE intents SET status = 'claimed', claimed_by = ?2, claimed_at = ?3,
                    attempts = attempts + 1, updated_at = ?3
                 WHERE id = (SELECT id FROM intents
                             WHERE engagement_id = ?1 AND status = 'approved'
                               AND (?4 OR risk_class != 'intrusive')
                             ORDER BY priority DESC, created_at, id LIMIT 1)
                 RETURNING id",
                params![engagement_id, worker, now, allow_intrusive as i64],
                |r| r.get(0),
            )
            .optional()?;
        match claimed_id {
            Some(id) => Ok(Some(self.get_intent(&id)?)),
            None => Ok(None),
        }
    }

    pub fn mark_intent_running(&self, intent_id: &str, worker: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE intents SET status = 'running', updated_at = ?3
             WHERE id = ?1 AND status = 'claimed' AND claimed_by = ?2",
            params![intent_id, worker, rustysec_core::now_rfc3339()],
        )?;
        Ok(())
    }

    /// Crash/resume recovery: claimed/running intents from a dead
    /// run return to approved (attempts already counted at claim).
    /// Blocked intents (tool unavailable, host paused, approval
    /// denied) also requeue on a fresh operator-initiated run —
    /// otherwise a transient block stalls the engagement forever
    /// (live DVWA verification, 2026-12-11). Intrusive blocked
    /// intents return to proposed so approve-each is re-asked.
    /// Approvals are never carried by this — intent approval is
    /// queue state, tool-call approval is re-asked at the gate.
    pub fn requeue_stale_intents(&self, engagement_id: &str) -> Result<u64, StorageError> {
        let now = rustysec_core::now_rfc3339();
        let mut changed = self.conn.execute(
            "UPDATE intents SET status = 'approved', claimed_by = NULL, updated_at = ?2
             WHERE engagement_id = ?1 AND status IN ('claimed','running')",
            params![engagement_id, now],
        )? as u64;
        changed += self.conn.execute(
            "UPDATE intents SET status = 'approved', claimed_by = NULL, updated_at = ?2
             WHERE engagement_id = ?1 AND status = 'blocked'
               AND risk_class != 'intrusive'",
            params![engagement_id, now],
        )? as u64;
        changed += self.conn.execute(
            "UPDATE intents SET status = 'proposed', claimed_by = NULL, updated_at = ?2
             WHERE engagement_id = ?1 AND status = 'blocked'
               AND risk_class = 'intrusive'",
            params![engagement_id, now],
        )? as u64;
        if changed > 0 {
            self.audit_graph(
                "intents_requeued",
                serde_json::json!({"engagement_id": engagement_id, "count": changed}),
            )?;
        }
        Ok(changed)
    }

    /// Bounded retry: a failed intent returns to approved only
    /// while attempts < cap (no silent loops, plan §5.3).
    pub fn requeue_failed_intent(
        &self,
        intent_id: &str,
        max_attempts: u64,
    ) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "UPDATE intents SET status = 'approved', claimed_by = NULL, updated_at = ?3
             WHERE id = ?1 AND status = 'failed' AND attempts < ?2",
            params![intent_id, max_attempts as i64, rustysec_core::now_rfc3339()],
        )?;
        Ok(changed > 0)
    }

    /// Cumulative provider tokens spent by sessions bound to this
    /// engagement (the engagement budget ledger; deterministic hunt
    /// rounds spend zero).
    pub fn engagement_usage_tokens(&self, engagement_id: &str) -> Result<u64, StorageError> {
        let total: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(u.input_tokens + u.output_tokens), 0)
             FROM usage_records u JOIN sessions s ON s.id = u.session_id
             WHERE s.engagement_id = ?1",
            params![engagement_id],
            |r| r.get(0),
        )?;
        Ok(total.max(0) as u64)
    }

    pub fn list_engagement_findings(
        &self,
        engagement_id: &str,
        status: Option<&str>,
        limit: u64,
    ) -> Result<Vec<EngagementFinding>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, title, severity, status, asset, asset_id, rule_id FROM findings
             WHERE engagement_id = ?1 AND (?2 IS NULL OR status = ?2)
             ORDER BY created_at, id LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![engagement_id, status, limit as i64], |row| {
            Ok(EngagementFinding {
                id: row.get(0)?,
                title: row.get(1)?,
                severity: row.get(2)?,
                status: row.get(3)?,
                asset: row.get(4)?,
                asset_id: row.get(5)?,
                rule_id: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Operator run settings recorded on the engagement (autonomy /
    /// budget changes are audit events; planner code never calls
    /// this — only the hunt CLI with operator flags).
    pub fn update_engagement_run(
        &self,
        engagement_id: &str,
        autonomy: Option<&str>,
        budget_tokens: Option<u64>,
    ) -> Result<EngagementRow, StorageError> {
        let eng = self.get_engagement(engagement_id)?;
        if let Some(a) = autonomy
            && !matches!(a, "manual" | "assisted" | "autonomous")
        {
            return Err(validation(format!("invalid autonomy '{a}'")));
        }
        self.conn.execute(
            "UPDATE engagements SET autonomy = COALESCE(?2, autonomy),
                budget_tokens = COALESCE(?3, budget_tokens), updated_at = ?4
             WHERE id = ?1",
            params![
                eng.id,
                autonomy,
                budget_tokens.map(|v| v as i64),
                rustysec_core::now_rfc3339()
            ],
        )?;
        self.audit_graph(
            "engagement_run_updated",
            serde_json::json!({
                "engagement_id": eng.id, "autonomy": autonomy,
                "budget_tokens": budget_tokens,
            }),
        )?;
        self.get_engagement(&eng.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with_engagement() -> (tempfile::TempDir, Store, EngagementRow) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db")).unwrap();
        let eng = store
            .create_engagement(
                "example",
                "scopehash123",
                Some("example"),
                "bug-bounty",
                "assisted",
                Some(100_000),
            )
            .unwrap();
        (dir, store, eng)
    }

    fn ingest(endpoint: &str, finding: bool, evidence: Option<&str>) -> GraphIngest {
        GraphIngest {
            tool: "dalfox_xss".into(),
            target: Some(endpoint.to_string()),
            status: "ok".into(),
            evidence_id: evidence.map(|s| s.to_string()),
            execution_id: "exec_TEST".into(),
            auth_state: "unauthenticated".into(),
            intent_id: None,
            assets: vec![
                IngestAsset {
                    kind: "endpoint".into(),
                    canonical: endpoint.to_string(),
                    parent: Some(("host".into(), "example.com".into())),
                    attrs: serde_json::json!({"status": 200}),
                },
                IngestAsset {
                    kind: "parameter".into(),
                    canonical: format!("{endpoint}#id"),
                    parent: Some(("endpoint".into(), endpoint.to_string())),
                    attrs: serde_json::json!({"name": "id"}),
                },
            ],
            edges: vec![IngestEdge {
                src: ("endpoint".into(), endpoint.to_string()),
                dst: ("parameter".into(), format!("{endpoint}#id")),
                kind: "has-parameter".into(),
            }],
            coverage: vec![IngestCoverage {
                asset: ("parameter".into(), format!("{endpoint}#id")),
                vuln_class: "xss".into(),
                finding,
            }],
        }
    }

    #[test]
    fn ingest_dedups_canonical_and_derives_coverage_with_auth_state() {
        let (_dir, mut store, eng) = store_with_engagement();
        let first = store
            .ingest_graph(
                &eng.id,
                &ingest("https://example.com/item?id", true, Some("ev_1")),
            )
            .unwrap();
        assert!(first.assets_new >= 3);
        // Re-observation: no duplicates, last_seen refresh only.
        let second = store
            .ingest_graph(
                &eng.id,
                &ingest("https://example.com/item?id", false, Some("ev_2")),
            )
            .unwrap();
        assert_eq!(second.assets_new, 0);
        let assets = store.list_assets(&eng.id, None, 100).unwrap();
        assert_eq!(assets.len(), 3, "{assets:?}");
        // finding state is never downgraded by later tested-clean.
        let coverage = store.list_coverage(&eng.id, 100).unwrap();
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0].state, "finding");
        assert_eq!(coverage[0].auth_state, "unauthenticated");
        // XSS is a single-auth-state class in the relevance
        // denominator: one cell, satisfied by the finding above.
        // IDOR keeps both auth dimensions.
        let gaps = store
            .coverage_gaps(
                &eng.id,
                &["unauthenticated".into(), "authenticated".into()],
                1000,
            )
            .unwrap();
        assert!(
            !gaps
                .iter()
                .any(|g| g.vuln_class == "xss" && g.asset.ends_with("#id")),
            "single-state xss cell already satisfied: {gaps:?}"
        );
        assert!(
            gaps.iter().any(|g| g.vuln_class == "idor"
                && g.auth_state == "authenticated"
                && g.asset.ends_with("#id")),
            "authenticated idor gap expected: {gaps:?}"
        );
        assert!(
            !gaps.iter().any(|g| g.vuln_class == "xss"
                && g.auth_state == "unauthenticated"
                && g.asset.ends_with("#id")),
            "tested unauthenticated cell must not be a gap"
        );
        assert_eq!(store.list_exploration(&eng.id, 10).unwrap().len(), 2);
    }

    #[test]
    fn coverage_requires_evidence() {
        let (_dir, mut store, eng) = store_with_engagement();
        store
            .ingest_graph(&eng.id, &ingest("https://example.com/a?id", false, None))
            .unwrap();
        assert!(
            store.list_coverage(&eng.id, 100).unwrap().is_empty(),
            "no evidence id -> no tested cell"
        );
    }

    #[test]
    fn intent_lifecycle_validation_dedup_claim_finish() {
        let (_dir, mut store, eng) = store_with_engagement();
        store
            .ingest_graph(
                &eng.id,
                &ingest("https://example.com/item?id", false, Some("ev_1")),
            )
            .unwrap();
        let param = store
            .list_assets(&eng.id, Some("parameter"), 10)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let proposal = IntentProposal {
            kind: "validate".into(),
            asset_id: Some(param.id.clone()),
            vuln_class: Some("sqli".into()),
            auth_state: "authenticated:alice".into(),
            skill_ref: Some("hunt-sqli".into()),
            risk_class: "intrusive".into(),
            priority: 10,
            budget_tokens: Some(5_000),
            budget_tools: Some(2),
            budget_seconds: Some(300),
            created_by: "planner".into(),
        };
        let (intent, coalesced) = store.propose_intent(&eng.id, &proposal).unwrap();
        assert!(!coalesced);
        assert_eq!(intent.status, "proposed");
        // Duplicate coalesces.
        let (again, coalesced) = store.propose_intent(&eng.id, &proposal).unwrap();
        assert!(coalesced);
        assert_eq!(again.id, intent.id);
        // Queued coverage cell exists.
        let coverage = store.list_coverage(&eng.id, 100).unwrap();
        assert!(
            coverage
                .iter()
                .any(|c| c.vuln_class == "sqli" && c.state == "queued")
        );
        // Invalid proposals rejected deterministically.
        let mut bad = proposal.clone();
        bad.asset_id = Some("asset_nope".into());
        assert!(store.propose_intent(&eng.id, &bad).is_err());
        let mut bad = proposal.clone();
        bad.budget_tokens = Some(999_999);
        assert!(store.propose_intent(&eng.id, &bad).is_err());
        let mut bad = proposal.clone();
        bad.created_by = "skill-text".into();
        assert!(store.propose_intent(&eng.id, &bad).is_err());
        // Approve -> claim exactly once -> finish with evidence.
        store.approve_intent(&intent.id).unwrap();
        assert!(store.approve_intent(&intent.id).is_err());
        let claimed = store.claim_intent(&intent.id, "worker-1").unwrap();
        assert!(claimed.is_some());
        assert!(
            store
                .claim_intent(&intent.id, "worker-2")
                .unwrap()
                .is_none()
        );
        let done = store
            .finish_intent(&intent.id, "done", Some("ev_9"), Some("clean"))
            .unwrap();
        assert_eq!(done.status, "done");
        let coverage = store.list_coverage(&eng.id, 100).unwrap();
        let cell = coverage.iter().find(|c| c.vuln_class == "sqli").unwrap();
        assert_eq!(cell.state, "tested-clean");
        assert_eq!(cell.auth_state, "authenticated:alice");
        // Fresh done intent still coalesces within TTL.
        let (_again, coalesced) = store.propose_intent(&eng.id, &proposal).unwrap();
        assert!(coalesced);
    }

    #[test]
    fn engagement_archive_blocks_writes_and_export_is_redacted() {
        let (_dir, mut store, eng) = store_with_engagement();
        let mut write = ingest("https://example.com/item?id", false, Some("ev_1"));
        write.assets[0].attrs =
            serde_json::json!({"authorization": "Bearer synthetic-secret-value-123456"});
        store.ingest_graph(&eng.id, &write).unwrap();
        let bundle = store.export_engagement(&eng.id).unwrap();
        let text = bundle.to_string();
        assert_eq!(bundle["schema_version"], "engagement-export/v1");
        assert!(!text.contains("synthetic-secret-value"), "{text}");
        store.archive_engagement(&eng.id).unwrap();
        assert!(
            store
                .ingest_graph(
                    &eng.id,
                    &ingest("https://example.com/b?id", false, Some("ev_2"))
                )
                .is_err()
        );
    }

    #[test]
    fn migration_0004_to_0005_preserves_data_with_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v4.db");
        {
            let store = Store::open(&path).unwrap();
            store
                .create_session("sess_V4", "bug-bounty", "assisted")
                .unwrap();
            // Rewind to schema v4: drop 0005 artifacts.
            store
                .conn
                .execute_batch(
                    "DROP TABLE retests; DROP TABLE captures;
                     DROP TABLE proof; DROP TABLE coverage; DROP TABLE exploration;
                     DROP TABLE intents; DROP TABLE asset_edges; DROP TABLE assets;
                     DROP TABLE engagements;
                     ALTER TABLE sessions DROP COLUMN engagement_id;
                     ALTER TABLE findings DROP COLUMN engagement_id;
                     ALTER TABLE findings DROP COLUMN asset_id;
                     DELETE FROM schema_migrations WHERE version >= 5;",
                )
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(
            crate::current_version(&store.conn).unwrap(),
            crate::CURRENT_SCHEMA_VERSION
        );
        assert!(store.get_session("sess_V4").is_ok(), "v4 data preserved");
        let backup = path.with_extension("db.bak-4");
        assert!(backup.exists(), "pre-migration backup at {backup:?}");
        // Graph tables usable after migration.
        let eng = store
            .create_engagement("migrated", "hash", None, "lab", "manual", None)
            .unwrap();
        assert_eq!(eng.status, "active");
        // Idempotent reopen.
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(
            crate::current_version(&store.conn).unwrap(),
            crate::CURRENT_SCHEMA_VERSION
        );
    }

    #[test]
    fn wave_b_claim_next_requeue_seed_usage() {
        let (_dir, mut store, eng) = store_with_engagement();
        let seeded = store
            .seed_assets(
                &eng.id,
                &[
                    ("domain".into(), "example.com".into()),
                    ("domain".into(), "example.com".into()),
                    ("bogus".into(), "x".into()),
                ],
            )
            .unwrap();
        assert_eq!(seeded, 1);
        assert_eq!(
            store
                .seed_assets(&eng.id, &[("domain".into(), "example.com".into())])
                .unwrap(),
            0
        );
        let asset = store.list_assets(&eng.id, None, 10).unwrap().remove(0);
        assert_eq!(
            store.get_asset(&asset.id).unwrap().unwrap().canonical,
            "example.com"
        );
        let mk = |kind: &str, risk: &str, pri: i64, class: Option<&str>| IntentProposal {
            kind: kind.into(),
            asset_id: Some(asset.id.clone()),
            vuln_class: class.map(|c| c.into()),
            auth_state: "unauthenticated".into(),
            skill_ref: None,
            risk_class: risk.into(),
            priority: pri,
            budget_tokens: Some(1000),
            budget_tools: Some(1),
            budget_seconds: Some(60),
            created_by: "planner".into(),
        };
        let (low, _) = store
            .propose_intent(&eng.id, &mk("enumerate", "network-passive", 1, None))
            .unwrap();
        let (high, _) = store
            .propose_intent(&eng.id, &mk("fingerprint", "network-active", 9, None))
            .unwrap();
        let (intr, _) = store
            .propose_intent(&eng.id, &mk("validate", "intrusive", 99, Some("xss")))
            .unwrap();
        for i in [&low, &high, &intr] {
            store.approve_intent(&i.id).unwrap();
        }
        // Autonomous claim skips intrusive, takes highest priority.
        let claimed = store
            .claim_next_intent(&eng.id, "w1", false)
            .unwrap()
            .unwrap();
        assert_eq!(claimed.id, high.id);
        assert_eq!(claimed.attempts, 1);
        store.mark_intent_running(&claimed.id, "w1").unwrap();
        assert_eq!(store.get_intent(&claimed.id).unwrap().status, "running");
        // Second worker gets the next, never the same intent.
        let second = store
            .claim_next_intent(&eng.id, "w2", false)
            .unwrap()
            .unwrap();
        assert_eq!(second.id, low.id);
        assert!(
            store
                .claim_next_intent(&eng.id, "w3", false)
                .unwrap()
                .is_none(),
            "intrusive waits in autonomous mode"
        );
        // Resume requeues claimed/running; intrusive claimable when allowed.
        assert_eq!(store.requeue_stale_intents(&eng.id).unwrap(), 2);
        let intr_claimed = store
            .claim_next_intent(&eng.id, "w1", true)
            .unwrap()
            .unwrap();
        assert_eq!(intr_claimed.id, intr.id);
        // Bounded retry.
        store
            .finish_intent(&intr.id, "failed", None, Some("boom"))
            .unwrap();
        assert!(store.requeue_failed_intent(&intr.id, 2).unwrap());
        let again = store
            .claim_next_intent(&eng.id, "w1", true)
            .unwrap()
            .unwrap();
        assert_eq!(again.id, intr.id);
        store
            .finish_intent(&intr.id, "failed", None, Some("boom2"))
            .unwrap();
        assert!(
            !store.requeue_failed_intent(&intr.id, 2).unwrap(),
            "attempt cap"
        );
        // Blocked intents requeue on a fresh run (transient tool
        // unavailability must not stall the engagement); intrusive
        // blocked returns to proposed for approve-each.
        store
            .finish_intent(&low.id, "blocked", None, Some("tool unavailable"))
            .unwrap();
        let (intr2, _) = store
            .propose_intent(&eng.id, &mk("validate", "intrusive", 98, Some("ssrf")))
            .unwrap();
        store.approve_intent(&intr2.id).unwrap();
        store
            .finish_intent(&intr2.id, "blocked", None, Some("host paused"))
            .unwrap();
        assert_eq!(store.requeue_stale_intents(&eng.id).unwrap(), 2);
        assert_eq!(store.get_intent(&low.id).unwrap().status, "approved");
        assert_eq!(store.get_intent(&intr2.id).unwrap().status, "proposed");
        // Finally-failed intents coalesce on re-proposal within the
        // dedup TTL (planner must not retry every round).
        let (reproposed, deduped) = store
            .propose_intent(&eng.id, &mk("validate", "intrusive", 99, Some("xss")))
            .unwrap();
        assert!(deduped && reproposed.id == intr.id && reproposed.status == "failed");
        assert_eq!(store.engagement_usage_tokens(&eng.id).unwrap(), 0);
        let updated = store
            .update_engagement_run(&eng.id, Some("autonomous"), Some(5000))
            .unwrap();
        assert_eq!(updated.autonomy, "autonomous");
        assert_eq!(updated.budget_tokens, Some(5000));
        assert!(
            store
                .update_engagement_run(&eng.id, Some("yolo"), None)
                .is_err()
        );
    }

    #[test]
    fn epoch_seconds_ttl_math() {
        assert_eq!(epoch_seconds("1970-01-01T00:00:00Z"), 0);
        assert_eq!(
            epoch_seconds("2026-12-11T00:00:00Z") - epoch_seconds("2026-12-10T00:00:00Z"),
            86400
        );
    }
}
