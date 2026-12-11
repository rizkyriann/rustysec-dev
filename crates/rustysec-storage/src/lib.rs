//! SQLite storage via rusqlite. Phase 1 tables (sessions, tasks,
//! usage_records) + Phase 2 migration 0002 (tool_executions, approvals,
//! audit_events, evidence) + Phase 4 migration 0003 (cache_entries,
//! estimator columns on usage_records) + Phase 6 migration 0004
//! (projects, session depth, findings, memory, audit hash chain;
//! `phase6` module) + Phase 11 Wave A migration 0005 (engagement
//! graph, coverage ledger, intents, exploration, proof; `graph`
//! module) + Phase 11 Wave C migration 0006 (recording-proxy
//! captures, retests, proof.capture_id; `capture` module). Cache payloads are redacted envelopes only
//! (Phase 4 plan §9.3); Phase 6 text writes are redacted before
//! persist (Phase 6 plan §4.2/§8.2).

pub mod capture;
pub mod graph;
pub mod phase6;
pub use capture::*;
pub use graph::*;
pub use phase6::*;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const CURRENT_SCHEMA_VERSION: i64 = 6;

/// `prev_hash` of the first hash-chained audit event (Phase 6 plan
/// §7.1/§8.3): pre-0004 events are unchained and reported honestly as
/// the pre-chain boundary, never retro-hashed.
pub const AUDIT_GENESIS: &str = "genesis-0004";

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Audit chain hash (plan §8.3):
/// SHA-256(prev | id | session | task | type | detail | created).
pub(crate) fn audit_event_hash(prev_hash: &str, r: &AuditEventRow) -> String {
    sha256_hex(
        format!(
            "{prev_hash}|{}|{}|{}|{}|{}|{}",
            r.id,
            r.session_id.as_deref().unwrap_or(""),
            r.task_id.as_deref().unwrap_or(""),
            r.event_type,
            r.detail_redacted_json,
            r.created_at
        )
        .as_bytes(),
    )
}

/// Insert one chained audit event on any connection/transaction.
/// `prev_hash` is the last chained event's hash, or
/// [`AUDIT_GENESIS`] when none exists yet.
pub(crate) fn insert_audit_conn(conn: &Connection, r: &AuditEventRow) -> Result<(), StorageError> {
    let prev: Option<String> = conn
        .query_row(
            "SELECT event_hash FROM audit_events
             WHERE event_hash IS NOT NULL ORDER BY rowid DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let prev = prev.unwrap_or_else(|| AUDIT_GENESIS.to_string());
    let hash = audit_event_hash(&prev, r);
    conn.execute(
        "INSERT INTO audit_events(id, session_id, task_id, event_type,
            detail_redacted_json, created_at, prev_hash, event_hash)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            r.id,
            r.session_id,
            r.task_id,
            r.event_type,
            r.detail_redacted_json,
            r.created_at,
            prev,
            hash
        ],
    )?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("storage I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error(
        "database at {path} appears corrupt or unreadable ({detail}); it was left untouched. \
         Move it aside manually if you want RustySec to start a fresh database"
    )]
    Corrupt { path: PathBuf, detail: String },
    #[error(
        "database schema version {found} is newer than this binary supports ({supported}); upgrade RustySec"
    )]
    NewerDb { found: i64, supported: i64 },
    /// Caller-supplied value failed deterministic validation (Phase 6:
    /// status transitions, memory secret rejection, enum checks).
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("ambiguous id prefix: {0}")]
    Ambiguous(String),
}

#[derive(Debug, Clone)]
pub struct UsageRow {
    pub id: String,
    pub session_id: String,
    pub task_id: String,
    pub provider: String,
    pub model: String,
    pub tier: String,
    pub phase: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub estimated_cost_usd: f64,
    pub estimated: bool,
    pub api_calls: u64,
    pub latency_ms: Option<u64>,
    pub routing_reason: Option<String>,
    /// Pre-flight estimator figures (migration 0003, plan §11); None
    /// when no estimate was recorded (all pre-Phase-4 rows).
    pub est_input_tokens: Option<u64>,
    pub est_output_tokens: Option<u64>,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Totals {
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub estimated_cost_usd: f64,
    pub estimated_records: u64,
    pub records: u64,
}

/// One `cache_entries` row (migration 0003, plan §9.3). Exactly one of
/// `payload_json` (compact redacted envelope) / `payload_ref`
/// (evidence id for large payloads) is normally set; eviction deletes
/// this row only, never the referenced evidence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    pub key: String,
    /// tool-output | file-hash | fingerprint | analysis
    pub kind: String,
    pub tool: Option<String>,
    pub target: Option<String>,
    pub scope_hash: String,
    pub payload_json: Option<String>,
    pub payload_ref: Option<String>,
    pub evidence_id: Option<String>,
    pub size_bytes: u64,
    pub created_at: String,
    pub expires_at: String,
    pub last_accessed_at: String,
    pub hit_count: u64,
}

/// Aggregate cache state for `rustysec usage` (plan §11). Misses are
/// not persisted (no column in the §9.3 schema); the caller tracks
/// them per run if it wants a hit rate.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheStats {
    pub entries: u64,
    pub total_bytes: u64,
    /// Sum of per-entry hit counts.
    pub hits: u64,
    pub expired_entries: u64,
}

/// Usage totals for one group key (phase or task id).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageGroup {
    pub key: String,
    pub totals: Totals,
}

/// Estimator-vs-reported delta over records where both are known
/// (plan §11). Deltas are signed percent: (estimate - actual) /
/// actual * 100, median across samples. `estimated` records (where
/// the "actual" is itself an estimate) are excluded.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EstimatorDelta {
    pub input_samples: u64,
    pub median_input_delta_percent: Option<f64>,
    pub output_samples: u64,
    pub median_output_delta_percent: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct ToolExecutionRow {
    pub id: String,
    pub session_id: String,
    pub task_id: String,
    pub agent_id: String,
    pub tool: String,
    pub risk_class: String,
    pub args_redacted_json: String,
    pub target: Option<String>,
    pub scope_verdict: String,
    pub scope_hash: Option<String>,
    pub approval_id: Option<String>,
    pub status: String,
    pub error_code: Option<String>,
    pub duration_ms: u64,
    pub exit_status: Option<i64>,
    pub evidence_id: Option<String>,
    pub cached: bool,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct ApprovalRow {
    pub id: String,
    pub session_id: String,
    pub task_id: Option<String>,
    pub tool: String,
    pub target: Option<String>,
    pub risk_class: String,
    pub decision: String,
    pub scope_hash: Option<String>,
    pub decided_at: String,
}

#[derive(Debug, Clone)]
pub struct AuditEventRow {
    pub id: String,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub event_type: String,
    pub detail_redacted_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct EvidenceRow {
    pub id: String,
    pub session_id: String,
    pub tool_execution_id: Option<String>,
    pub kind: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub truncated: bool,
    pub contains_secret_patterns: bool,
    pub created_at: String,
}

pub struct Store {
    pub(crate) conn: Connection,
    pub path: PathBuf,
}

pub(crate) fn ensure_dir_0700(dir: &Path) -> Result<(), StorageError> {
    std::fs::create_dir_all(dir).map_err(|e| StorageError::Io {
        path: dir.to_path_buf(),
        source: e,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub(crate) fn set_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

impl Store {
    /// Open (creating/migrating lazily) the database at `path`.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_dir_0700(parent)?;
            }
        }
        let existed_nonempty = std::fs::metadata(path)
            .map(|m| m.len() > 0)
            .unwrap_or(false);
        let mut conn = Connection::open(path).map_err(|e| StorageError::Corrupt {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        // Detect corrupt/non-SQLite files before writing anything.
        let quick: Result<String, _> = conn.query_row("PRAGMA quick_check", [], |r| r.get(0));
        match quick {
            Ok(ref s) if s == "ok" => {}
            Ok(other) => {
                return Err(StorageError::Corrupt {
                    path: path.to_path_buf(),
                    detail: other,
                });
            }
            Err(e) => {
                return Err(StorageError::Corrupt {
                    path: path.to_path_buf(),
                    detail: e.to_string(),
                });
            }
        }
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        let version = current_version(&conn)?;
        if version > CURRENT_SCHEMA_VERSION {
            return Err(StorageError::NewerDb {
                found: version,
                supported: CURRENT_SCHEMA_VERSION,
            });
        }
        if version < CURRENT_SCHEMA_VERSION {
            if existed_nonempty && version > 0 {
                // Flush any WAL into the main file so the plain copy
                // below is a complete pre-migration backup (§7.4).
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
                // Backup before migrating an existing database (plan §8.2).
                let backup = path.with_extension(format!("db.bak-{version}"));
                std::fs::copy(path, &backup).map_err(|e| StorageError::Io {
                    path: backup.clone(),
                    source: e,
                })?;
                set_0600(&backup);
            }
            migrate(&mut conn, version)?;
        }
        // WAL (D6-17): readers do not block the writer. Set after any
        // migration so the backup copy above never races a -wal file.
        conn.execute_batch("PRAGMA journal_mode = WAL;")?;
        set_0600(path);
        for suffix in ["-wal", "-shm"] {
            let side = PathBuf::from(format!("{}{suffix}", path.display()));
            if side.exists() {
                set_0600(&side);
            }
        }
        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    pub fn create_session(&self, id: &str, mode: &str, autonomy: &str) -> Result<(), StorageError> {
        let now = rustysec_core::now_rfc3339();
        self.conn.execute(
            "INSERT INTO sessions(id, created_at, updated_at, mode, autonomy, status)
             VALUES (?1, ?2, ?2, ?3, ?4, 'active')",
            params![id, now, mode, autonomy],
        )?;
        Ok(())
    }

    pub fn finish_session(&self, id: &str, status: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE sessions SET status = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, status, rustysec_core::now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn create_task(&self, id: &str, session_id: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO tasks(id, session_id, created_at, status) VALUES (?1, ?2, ?3, 'active')",
            params![id, session_id, rustysec_core::now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn finish_task(
        &self,
        id: &str,
        status: &str,
        termination_reason: Option<&str>,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE tasks SET status = ?2, termination_reason = ?3 WHERE id = ?1",
            params![id, status, termination_reason],
        )?;
        Ok(())
    }

    pub fn insert_usage(&self, r: &UsageRow) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO usage_records(
                id, session_id, task_id, provider, model, tier, phase,
                input_tokens, output_tokens, cached_tokens, estimated_cost_usd,
                estimated, api_calls, latency_ms, routing_reason,
                est_input_tokens, est_output_tokens, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
            params![
                r.id,
                r.session_id,
                r.task_id,
                r.provider,
                r.model,
                r.tier,
                r.phase,
                r.input_tokens as i64,
                r.output_tokens as i64,
                r.cached_tokens as i64,
                r.estimated_cost_usd,
                r.estimated as i64,
                r.api_calls as i64,
                r.latency_ms.map(|v| v as i64),
                r.routing_reason,
                r.est_input_tokens.map(|v| v as i64),
                r.est_output_tokens.map(|v| v as i64),
                r.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn usage_rows(&self, session_id: Option<&str>) -> Result<Vec<UsageRow>, StorageError> {
        let sql_all = "SELECT id, session_id, task_id, provider, model, tier, phase,
                              input_tokens, output_tokens, cached_tokens, estimated_cost_usd,
                              estimated, api_calls, latency_ms, routing_reason,
                              est_input_tokens, est_output_tokens, created_at
                       FROM usage_records ORDER BY created_at, id";
        let sql_session = "SELECT id, session_id, task_id, provider, model, tier, phase,
                              input_tokens, output_tokens, cached_tokens, estimated_cost_usd,
                              estimated, api_calls, latency_ms, routing_reason,
                              est_input_tokens, est_output_tokens, created_at
                       FROM usage_records WHERE session_id = ?1 ORDER BY created_at, id";
        let mut stmt = self.conn.prepare(if session_id.is_some() {
            sql_session
        } else {
            sql_all
        })?;
        let map = |row: &rusqlite::Row<'_>| -> rusqlite::Result<UsageRow> {
            Ok(UsageRow {
                id: row.get(0)?,
                session_id: row.get(1)?,
                task_id: row.get(2)?,
                provider: row.get(3)?,
                model: row.get(4)?,
                tier: row.get(5)?,
                phase: row.get(6)?,
                input_tokens: row.get::<_, i64>(7)? as u64,
                output_tokens: row.get::<_, i64>(8)? as u64,
                cached_tokens: row.get::<_, i64>(9)? as u64,
                estimated_cost_usd: row.get(10)?,
                estimated: row.get::<_, i64>(11)? != 0,
                api_calls: row.get::<_, i64>(12)? as u64,
                latency_ms: row.get::<_, Option<i64>>(13)?.map(|v| v as u64),
                routing_reason: row.get(14)?,
                est_input_tokens: row.get::<_, Option<i64>>(15)?.map(|v| v as u64),
                est_output_tokens: row.get::<_, Option<i64>>(16)?.map(|v| v as u64),
                created_at: row.get(17)?,
            })
        };
        let rows = match session_id {
            Some(sid) => stmt.query_map(params![sid], map)?,
            None => stmt.query_map([], map)?,
        };
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn set_session_scope_hash(&self, id: &str, hash: Option<&str>) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE sessions SET scope_hash = ?2 WHERE id = ?1",
            params![id, hash],
        )?;
        Ok(())
    }

    pub fn insert_approval(&self, r: &ApprovalRow) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO approvals(id, session_id, task_id, tool, target, risk_class, decision, scope_hash, decided_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![r.id, r.session_id, r.task_id, r.tool, r.target, r.risk_class, r.decision, r.scope_hash, r.decided_at],
        )?;
        Ok(())
    }

    pub fn insert_tool_execution(&self, r: &ToolExecutionRow) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO tool_executions(id, session_id, task_id, agent_id, tool, risk_class,
                args_redacted_json, target, scope_verdict, scope_hash, approval_id, status,
                error_code, duration_ms, exit_status, evidence_id, cached, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
            params![
                r.id,
                r.session_id,
                r.task_id,
                r.agent_id,
                r.tool,
                r.risk_class,
                r.args_redacted_json,
                r.target,
                r.scope_verdict,
                r.scope_hash,
                r.approval_id,
                r.status,
                r.error_code,
                r.duration_ms as i64,
                r.exit_status,
                r.evidence_id,
                r.cached as i64,
                r.created_at
            ],
        )?;
        Ok(())
    }

    /// Insert an audit event, hash-chained to its predecessor
    /// (Phase 6 plan §8.3, D6-13). Tamper-evidence against casual or
    /// accidental modification — not proof against the machine owner.
    pub fn insert_audit_event(&self, r: &AuditEventRow) -> Result<(), StorageError> {
        insert_audit_conn(&self.conn, r)
    }

    pub fn insert_evidence(&self, r: &EvidenceRow) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO evidence(id, session_id, tool_execution_id, kind, path, sha256,
                size_bytes, truncated, contains_secret_patterns, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                r.id,
                r.session_id,
                r.tool_execution_id,
                r.kind,
                r.path,
                r.sha256,
                r.size_bytes as i64,
                r.truncated as i64,
                r.contains_secret_patterns as i64,
                r.created_at
            ],
        )?;
        Ok(())
    }

    /// Data directory (parent of the DB file); evidence lives under it.
    pub fn data_dir(&self) -> PathBuf {
        self.path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    }

    /// Write raw evidence bytes to evidence/<session>/<id>.txt (0700/0600)
    /// and record metadata. Returns the evidence row. Caller supplies the
    /// SHA-256 hex (computed by the tools crate) to keep storage hash-free.
    // Evidence metadata fields are all required; a params struct would
    // only move the same list around for two call sites.
    #[allow(clippy::too_many_arguments)]
    pub fn write_evidence(
        &self,
        session_id: &str,
        tool_execution_id: Option<&str>,
        evidence_id: &str,
        bytes: &[u8],
        sha256_hex: &str,
        truncated: bool,
        contains_secret_patterns: bool,
    ) -> Result<EvidenceRow, StorageError> {
        self.write_evidence_kind(
            session_id,
            tool_execution_id,
            evidence_id,
            bytes,
            sha256_hex,
            truncated,
            contains_secret_patterns,
            "tool-output",
        )
    }

    /// [`Store::write_evidence`] with an explicit evidence kind
    /// (Wave C: `proxy-request` / `proxy-response` / `retest`).
    #[allow(clippy::too_many_arguments)]
    pub fn write_evidence_kind(
        &self,
        session_id: &str,
        tool_execution_id: Option<&str>,
        evidence_id: &str,
        bytes: &[u8],
        sha256_hex: &str,
        truncated: bool,
        contains_secret_patterns: bool,
        kind: &str,
    ) -> Result<EvidenceRow, StorageError> {
        let rel = format!("evidence/{session_id}/{evidence_id}.txt");
        let abs = self.data_dir().join(&rel);
        if let Some(parent) = abs.parent() {
            ensure_dir_0700(parent)?;
            if let Some(grand) = parent.parent() {
                ensure_dir_0700(grand)?;
            }
        }
        std::fs::write(&abs, bytes).map_err(|e| StorageError::Io {
            path: abs.clone(),
            source: e,
        })?;
        set_0600(&abs);
        let row = EvidenceRow {
            id: evidence_id.to_string(),
            session_id: session_id.to_string(),
            tool_execution_id: tool_execution_id.map(|s| s.to_string()),
            kind: kind.to_string(),
            path: rel,
            sha256: sha256_hex.to_string(),
            size_bytes: bytes.len() as u64,
            truncated,
            contains_secret_patterns,
            created_at: rustysec_core::now_rfc3339(),
        };
        self.insert_evidence(&row)?;
        Ok(row)
    }

    pub fn tool_execution_count(&self, session_id: &str) -> Result<u64, StorageError> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM tool_executions WHERE session_id = ?1",
            params![session_id],
            |r| r.get(0),
        )?;
        Ok(n as u64)
    }

    pub fn approval_count(&self, session_id: &str) -> Result<u64, StorageError> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM approvals WHERE session_id = ?1",
            params![session_id],
            |r| r.get(0),
        )?;
        Ok(n as u64)
    }

    pub fn audit_event_types(&self, session_id: &str) -> Result<Vec<String>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT event_type FROM audit_events WHERE session_id = ?1 ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map(params![session_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------ cache

    /// Insert or replace a cache entry. Replacement resets the row to
    /// the supplied values (callers pass `hit_count: 0` for a fresh
    /// payload). Eviction is the caller's job (`cache_evict_lru`)
    /// after putting, so the size cap is enforced in one place.
    pub fn cache_put(&self, e: &CacheEntry) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO cache_entries(key, kind, tool, target, scope_hash,
                payload_json, payload_ref, evidence_id, size_bytes,
                created_at, expires_at, last_accessed_at, hit_count)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
             ON CONFLICT(key) DO UPDATE SET
                kind=excluded.kind, tool=excluded.tool, target=excluded.target,
                scope_hash=excluded.scope_hash, payload_json=excluded.payload_json,
                payload_ref=excluded.payload_ref, evidence_id=excluded.evidence_id,
                size_bytes=excluded.size_bytes, created_at=excluded.created_at,
                expires_at=excluded.expires_at,
                last_accessed_at=excluded.last_accessed_at,
                hit_count=excluded.hit_count",
            params![
                e.key,
                e.kind,
                e.tool,
                e.target,
                e.scope_hash,
                e.payload_json,
                e.payload_ref,
                e.evidence_id,
                e.size_bytes as i64,
                e.created_at,
                e.expires_at,
                e.last_accessed_at,
                e.hit_count as i64
            ],
        )?;
        Ok(())
    }

    /// Fetch a live entry. Expiry is checked here against `now`
    /// (RFC 3339 UTC, injectable for tests): an expired row is
    /// deleted and reported as a miss, never served. Does not touch
    /// `last_accessed_at`/`hit_count` — the caller records the hit
    /// with `cache_touch` only once it actually serves the payload
    /// (after revalidation), so poisoned rows do not gain hits.
    pub fn cache_get(&self, key: &str, now: &str) -> Result<Option<CacheEntry>, StorageError> {
        let entry = self
            .conn
            .query_row(
                "SELECT key, kind, tool, target, scope_hash, payload_json,
                        payload_ref, evidence_id, size_bytes, created_at,
                        expires_at, last_accessed_at, hit_count
                 FROM cache_entries WHERE key = ?1",
                params![key],
                |row| {
                    Ok(CacheEntry {
                        key: row.get(0)?,
                        kind: row.get(1)?,
                        tool: row.get(2)?,
                        target: row.get(3)?,
                        scope_hash: row.get(4)?,
                        payload_json: row.get(5)?,
                        payload_ref: row.get(6)?,
                        evidence_id: row.get(7)?,
                        size_bytes: row.get::<_, i64>(8)? as u64,
                        created_at: row.get(9)?,
                        expires_at: row.get(10)?,
                        last_accessed_at: row.get(11)?,
                        hit_count: row.get::<_, i64>(12)? as u64,
                    })
                },
            )
            .optional()?;
        let Some(entry) = entry else {
            return Ok(None);
        };
        // datetime() normalizes fractional seconds; second precision
        // is ample for hour-scale TTLs.
        let live: i64 = self.conn.query_row(
            "SELECT datetime(?1) > datetime(?2)",
            params![entry.expires_at, now],
            |r| r.get(0),
        )?;
        if live == 0 {
            self.cache_delete(key)?;
            return Ok(None);
        }
        Ok(Some(entry))
    }

    /// Record a served hit: bump `hit_count`, refresh recency.
    /// Returns false when the key no longer exists.
    pub fn cache_touch(&self, key: &str, now: &str) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            "UPDATE cache_entries
             SET hit_count = hit_count + 1, last_accessed_at = ?2
             WHERE key = ?1",
            params![key, now],
        )?;
        Ok(n > 0)
    }

    pub fn cache_delete(&self, key: &str) -> Result<bool, StorageError> {
        let n = self
            .conn
            .execute("DELETE FROM cache_entries WHERE key = ?1", params![key])?;
        Ok(n > 0)
    }

    /// Delete every expired row; returns how many were removed.
    pub fn cache_purge_expired(&self, now: &str) -> Result<u64, StorageError> {
        let n = self.conn.execute(
            "DELETE FROM cache_entries WHERE datetime(expires_at) <= datetime(?1)",
            params![now],
        )?;
        Ok(n as u64)
    }

    /// Evict least-recently-accessed entries until total size fits
    /// `max_bytes`; returns the evicted count. Only cache rows are
    /// deleted — evidence referenced via `payload_ref`/`evidence_id`
    /// is never touched (plan §9.4).
    pub fn cache_evict_lru(&self, max_bytes: u64) -> Result<u64, StorageError> {
        let mut evicted = 0u64;
        loop {
            let total: i64 = self.conn.query_row(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM cache_entries",
                [],
                |r| r.get(0),
            )?;
            if total as u64 <= max_bytes {
                return Ok(evicted);
            }
            let oldest: Option<String> = self
                .conn
                .query_row(
                    "SELECT key FROM cache_entries
                     ORDER BY datetime(last_accessed_at) ASC, key ASC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(key) = oldest else {
                return Ok(evicted);
            };
            self.cache_delete(&key)?;
            evicted += 1;
        }
    }

    pub fn cache_stats(&self, now: &str) -> Result<CacheStats, StorageError> {
        let (entries, total_bytes, hits, expired): (i64, i64, i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes),0),
                    COALESCE(SUM(hit_count),0),
                    COALESCE(SUM(CASE WHEN datetime(expires_at) <= datetime(?1)
                                      THEN 1 ELSE 0 END),0)
             FROM cache_entries",
            params![now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        Ok(CacheStats {
            entries: entries as u64,
            total_bytes: total_bytes as u64,
            hits: hits as u64,
            expired_entries: expired as u64,
        })
    }

    // ------------------------------------------------- usage aggregates

    /// Totals grouped by budget phase, optionally within one session.
    pub fn usage_by_phase(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<UsageGroup>, StorageError> {
        let rows = self.usage_rows(session_id)?;
        Ok(group_totals(&rows, |r| r.phase.clone()))
    }

    /// Totals grouped by task within one session.
    pub fn usage_by_task(&self, session_id: &str) -> Result<Vec<UsageGroup>, StorageError> {
        let rows = self.usage_rows(Some(session_id))?;
        Ok(group_totals(&rows, |r| r.task_id.clone()))
    }

    /// Median estimator-vs-reported delta (plan §11), optionally
    /// within one session.
    pub fn estimator_delta(
        &self,
        session_id: Option<&str>,
    ) -> Result<EstimatorDelta, StorageError> {
        let rows = self.usage_rows(session_id)?;
        let mut input: Vec<f64> = Vec::new();
        let mut output: Vec<f64> = Vec::new();
        for r in &rows {
            if r.estimated {
                continue; // "actual" is itself an estimate
            }
            if let (Some(est), actual) = (r.est_input_tokens, r.input_tokens)
                && actual > 0
            {
                input.push((est as f64 - actual as f64) / actual as f64 * 100.0);
            }
            if let (Some(est), actual) = (r.est_output_tokens, r.output_tokens)
                && actual > 0
            {
                output.push((est as f64 - actual as f64) / actual as f64 * 100.0);
            }
        }
        Ok(EstimatorDelta {
            input_samples: input.len() as u64,
            median_input_delta_percent: median(&mut input),
            output_samples: output.len() as u64,
            median_output_delta_percent: median(&mut output),
        })
    }

    // --------------------------------------------------------- evidence

    pub fn evidence_by_id(&self, id: &str) -> Result<Option<EvidenceRow>, StorageError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, session_id, tool_execution_id, kind, path, sha256,
                        size_bytes, truncated, contains_secret_patterns, created_at
                 FROM evidence WHERE id = ?1",
                params![id],
                |row| {
                    Ok(EvidenceRow {
                        id: row.get(0)?,
                        session_id: row.get(1)?,
                        tool_execution_id: row.get(2)?,
                        kind: row.get(3)?,
                        path: row.get(4)?,
                        sha256: row.get(5)?,
                        size_bytes: row.get::<_, i64>(6)? as u64,
                        truncated: row.get::<_, i64>(7)? != 0,
                        contains_secret_patterns: row.get::<_, i64>(8)? != 0,
                        created_at: row.get(9)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Evidence row + raw bytes, for the `evidence_slice` tool. The
    /// caller must confine access to the owning session before
    /// slicing (tools crate `evidence::check_session`).
    pub fn read_evidence(&self, id: &str) -> Result<Option<(EvidenceRow, Vec<u8>)>, StorageError> {
        let Some(row) = self.evidence_by_id(id)? else {
            return Ok(None);
        };
        let abs = self.data_dir().join(&row.path);
        let bytes = std::fs::read(&abs).map_err(|e| StorageError::Io {
            path: abs,
            source: e,
        })?;
        Ok(Some((row, bytes)))
    }

    pub fn session_totals(&self, session_id: &str) -> Result<Totals, StorageError> {
        let rows = self.usage_rows(Some(session_id))?;
        Ok(totals_of(&rows))
    }
}

pub fn totals_of(rows: &[UsageRow]) -> Totals {
    let mut t = Totals::default();
    for r in rows {
        t.records += 1;
        t.calls += r.api_calls;
        t.input_tokens += r.input_tokens;
        t.output_tokens += r.output_tokens;
        t.cached_tokens += r.cached_tokens;
        t.estimated_cost_usd += r.estimated_cost_usd;
        if r.estimated {
            t.estimated_records += 1;
        }
    }
    t
}

fn group_totals(rows: &[UsageRow], key: impl Fn(&UsageRow) -> String) -> Vec<UsageGroup> {
    let mut groups: Vec<UsageGroup> = Vec::new();
    for row in rows {
        let k = key(row);
        let group = match groups.iter_mut().find(|g| g.key == k) {
            Some(g) => g,
            None => {
                groups.push(UsageGroup {
                    key: k,
                    totals: Totals::default(),
                });
                groups.last_mut().expect("just pushed")
            }
        };
        let t = &mut group.totals;
        t.records += 1;
        t.calls += row.api_calls;
        t.input_tokens += row.input_tokens;
        t.output_tokens += row.output_tokens;
        t.cached_tokens += row.cached_tokens;
        t.estimated_cost_usd += row.estimated_cost_usd;
        if row.estimated {
            t.estimated_records += 1;
        }
    }
    groups.sort_by(|a, b| a.key.cmp(&b.key));
    groups
}

fn median(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some((values[mid - 1] + values[mid]) / 2.0)
    }
}

fn current_version(conn: &Connection) -> Result<i64, StorageError> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'",
        [],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Ok(0);
    }
    let v: Option<i64> = conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
        r.get(0)
    })?;
    Ok(v.unwrap_or(0))
}

fn migrate(conn: &mut Connection, from: i64) -> Result<(), StorageError> {
    if from < 1 {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations(
                 version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             CREATE TABLE sessions(
                 id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                 mode TEXT NOT NULL, autonomy TEXT NOT NULL, status TEXT NOT NULL);
             CREATE TABLE tasks(
                 id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id),
                 created_at TEXT NOT NULL, status TEXT NOT NULL, termination_reason TEXT);
             CREATE TABLE usage_records(
                 id TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL REFERENCES sessions(id),
                 task_id TEXT NOT NULL REFERENCES tasks(id),
                 provider TEXT NOT NULL, model TEXT NOT NULL, tier TEXT NOT NULL,
                 phase TEXT NOT NULL,
                 input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL,
                 cached_tokens INTEGER NOT NULL, estimated_cost_usd REAL NOT NULL,
                 estimated INTEGER NOT NULL, api_calls INTEGER NOT NULL,
                 latency_ms INTEGER, routing_reason TEXT, created_at TEXT NOT NULL);
             CREATE INDEX idx_usage_session ON usage_records(session_id);
             CREATE INDEX idx_usage_created ON usage_records(created_at);
             CREATE INDEX idx_usage_model ON usage_records(model);",
        )?;
        tx.execute(
            "INSERT INTO schema_migrations(version, applied_at) VALUES (1, ?1)",
            params![rustysec_core::now_rfc3339()],
        )?;
        tx.commit()?;
    }

    if from < 2 {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE approvals(
                 id TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL REFERENCES sessions(id),
                 task_id TEXT REFERENCES tasks(id),
                 tool TEXT NOT NULL, target TEXT, risk_class TEXT NOT NULL,
                 decision TEXT NOT NULL, scope_hash TEXT, decided_at TEXT NOT NULL);
             CREATE TABLE evidence(
                 id TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL REFERENCES sessions(id),
                 tool_execution_id TEXT,
                 kind TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL,
                 size_bytes INTEGER NOT NULL, truncated INTEGER NOT NULL DEFAULT 0,
                 contains_secret_patterns INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT NOT NULL);
             CREATE TABLE tool_executions(
                 id TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL REFERENCES sessions(id),
                 task_id TEXT NOT NULL REFERENCES tasks(id),
                 agent_id TEXT NOT NULL DEFAULT 'main',
                 tool TEXT NOT NULL, risk_class TEXT NOT NULL,
                 args_redacted_json TEXT NOT NULL, target TEXT,
                 scope_verdict TEXT NOT NULL, scope_hash TEXT,
                 approval_id TEXT REFERENCES approvals(id),
                 status TEXT NOT NULL, error_code TEXT,
                 duration_ms INTEGER NOT NULL, exit_status INTEGER,
                 evidence_id TEXT REFERENCES evidence(id),
                 cached INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
             CREATE INDEX idx_exec_session ON tool_executions(session_id);
             CREATE INDEX idx_exec_task ON tool_executions(task_id);
             CREATE TABLE audit_events(
                 id TEXT PRIMARY KEY,
                 session_id TEXT REFERENCES sessions(id),
                 task_id TEXT REFERENCES tasks(id),
                 event_type TEXT NOT NULL, detail_redacted_json TEXT NOT NULL,
                 created_at TEXT NOT NULL);
             CREATE INDEX idx_audit_session ON audit_events(session_id);
             ALTER TABLE tasks ADD COLUMN agent_id TEXT NOT NULL DEFAULT 'main';
             ALTER TABLE sessions ADD COLUMN scope_hash TEXT;",
        )?;
        tx.execute(
            "INSERT INTO schema_migrations(version, applied_at) VALUES (2, ?1)",
            params![rustysec_core::now_rfc3339()],
        )?;
        tx.commit()?;
    }

    if from < 3 {
        // Phase 4 (plan §9.3): persistent cache + estimator columns.
        // Forward-only like 0002; Store::open already took the
        // pre-migration backup for existing databases.
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE cache_entries(
                 key TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 tool TEXT, target TEXT,
                 scope_hash TEXT NOT NULL,
                 payload_json TEXT,
                 payload_ref TEXT,
                 evidence_id TEXT,
                 size_bytes INTEGER NOT NULL,
                 created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                 last_accessed_at TEXT NOT NULL,
                 hit_count INTEGER NOT NULL DEFAULT 0);
             CREATE INDEX idx_cache_expires ON cache_entries(expires_at);
             CREATE INDEX idx_cache_last_accessed ON cache_entries(last_accessed_at);
             ALTER TABLE usage_records ADD COLUMN est_input_tokens INTEGER;
             ALTER TABLE usage_records ADD COLUMN est_output_tokens INTEGER;",
        )?;
        tx.execute(
            "INSERT INTO schema_migrations(version, applied_at) VALUES (3, ?1)",
            params![rustysec_core::now_rfc3339()],
        )?;
        tx.commit()?;
    }

    if from < 4 {
        // Phase 6 (plan §7.1): projects, session/task depth,
        // session_state, task_summaries, findings + observations +
        // evidence links, memory_items, audit hash chain columns.
        // Forward-only; Store::open already took the pre-migration
        // backup for existing databases.
        //
        // Deviation from the §7.1 sketch, recorded for decision 0008:
        // audit_events is rebuilt WITHOUT its session/task foreign
        // keys. Deletion semantics (§8.5) require audit rows — whose
        // chain hash covers session_id/task_id — to survive session
        // deletion byte-for-byte; an FK would force either blocking
        // the delete or nulling IDs and breaking the chain. Audit is
        // an append-only log; dangling session references in it are
        // provenance, not corruption (same rationale as
        // finding_evidence.evidence_id having no FK).
        let pre_chain: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_events", [], |r| r.get(0))
            .unwrap_or(0);
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE projects(
                 id TEXT PRIMARY KEY, key_hash TEXT NOT NULL UNIQUE,
                 kind TEXT NOT NULL, name TEXT,
                 created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
             ALTER TABLE sessions ADD COLUMN project_id TEXT REFERENCES projects(id);
             ALTER TABLE sessions ADD COLUMN title TEXT;
             ALTER TABLE sessions ADD COLUMN transcript_mode TEXT NOT NULL DEFAULT 'summary';
             ALTER TABLE sessions ADD COLUMN archived INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE tasks ADD COLUMN prompt_redacted TEXT;
             ALTER TABLE tasks ADD COLUMN final_summary_redacted TEXT;
             ALTER TABLE tasks ADD COLUMN started_at TEXT;
             ALTER TABLE tasks ADD COLUMN finished_at TEXT;
             CREATE TABLE session_state(
                 session_id TEXT PRIMARY KEY REFERENCES sessions(id),
                 schema_version TEXT NOT NULL,
                 working_memory_json TEXT NOT NULL,
                 updated_at TEXT NOT NULL);
             CREATE TABLE task_summaries(
                 task_id TEXT PRIMARY KEY REFERENCES tasks(id),
                 session_id TEXT NOT NULL REFERENCES sessions(id),
                 summary_json TEXT NOT NULL,
                 created_at TEXT NOT NULL);
             CREATE INDEX idx_task_summaries_session
                 ON task_summaries(session_id, created_at);
             CREATE TABLE findings(
                 id TEXT PRIMARY KEY,
                 fingerprint TEXT NOT NULL UNIQUE,
                 fingerprint_version TEXT NOT NULL,
                 project_id TEXT REFERENCES projects(id),
                 source_class TEXT NOT NULL, rule_id TEXT,
                 title TEXT NOT NULL, severity TEXT NOT NULL,
                 confidence TEXT NOT NULL, status TEXT NOT NULL,
                 asset TEXT NOT NULL,
                 cvss_vector TEXT, cvss_score REAL,
                 detail_json TEXT NOT NULL,
                 first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
                 seen_count INTEGER NOT NULL DEFAULT 1,
                 regressed_at TEXT,
                 created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE INDEX idx_findings_project_status
                 ON findings(project_id, status, severity);
             CREATE INDEX idx_findings_last_seen ON findings(last_seen_at);
             CREATE TABLE finding_observations(
                 id TEXT PRIMARY KEY,
                 finding_id TEXT NOT NULL REFERENCES findings(id),
                 session_id TEXT, task_id TEXT, tool_execution_id TEXT,
                 severity TEXT NOT NULL, observed_at TEXT NOT NULL);
             CREATE INDEX idx_finding_obs_finding
                 ON finding_observations(finding_id, observed_at);
             CREATE TABLE finding_evidence(
                 finding_id TEXT NOT NULL REFERENCES findings(id),
                 evidence_id TEXT NOT NULL,
                 linked_at TEXT NOT NULL,
                 PRIMARY KEY(finding_id, evidence_id));
             CREATE TABLE memory_items(
                 id TEXT PRIMARY KEY,
                 project_id TEXT REFERENCES projects(id),
                 kind TEXT NOT NULL, title TEXT NOT NULL,
                 body_redacted TEXT NOT NULL,
                 tags_json TEXT NOT NULL DEFAULT '[]',
                 trust TEXT NOT NULL,
                 source_session_id TEXT, source_evidence_id TEXT,
                 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                 expires_at TEXT, last_used_at TEXT,
                 use_count INTEGER NOT NULL DEFAULT 0);
             CREATE INDEX idx_memory_project_kind
                 ON memory_items(project_id, kind);
             CREATE TABLE audit_events_0004(
                 id TEXT PRIMARY KEY,
                 session_id TEXT, task_id TEXT,
                 event_type TEXT NOT NULL,
                 detail_redacted_json TEXT NOT NULL,
                 created_at TEXT NOT NULL,
                 prev_hash TEXT, event_hash TEXT);
             INSERT INTO audit_events_0004(id, session_id, task_id,
                    event_type, detail_redacted_json, created_at)
                 SELECT id, session_id, task_id, event_type,
                        detail_redacted_json, created_at
                 FROM audit_events ORDER BY rowid;
             DROP TABLE audit_events;
             ALTER TABLE audit_events_0004 RENAME TO audit_events;
             CREATE INDEX idx_audit_session ON audit_events(session_id);",
        )?;
        tx.execute(
            "INSERT INTO schema_migrations(version, applied_at) VALUES (4, ?1)",
            params![rustysec_core::now_rfc3339()],
        )?;
        if from > 0 {
            // Migration audit event: first chained row, prev_hash =
            // genesis-0004, recording the honest pre-chain boundary
            // (§7.1/§8.3). Fresh databases skip it; their first real
            // event still chains from genesis-0004.
            insert_audit_conn(
                &tx,
                &AuditEventRow {
                    id: rustysec_core::new_id("audit"),
                    session_id: None,
                    task_id: None,
                    event_type: "schema_migrated".to_string(),
                    detail_redacted_json: format!(
                        "{{\"migration\":4,\"pre_chain_events\":{pre_chain}}}"
                    ),
                    created_at: rustysec_core::now_rfc3339(),
                },
            )?;
        }
        tx.commit()?;
    }

    if from < 5 {
        // Phase 11 Wave A (deep-hunting plan §4.1): engagement
        // graph. Forward-only; Store::open already took the
        // pre-migration backup for existing databases. Existing
        // sessions/findings gain nullable engagement links;
        // pre-Phase-11 data stays valid.
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS engagements(
                 id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
                 scope_hash TEXT NOT NULL, scope_label TEXT,
                 mode TEXT NOT NULL, autonomy TEXT NOT NULL,
                 budget_tokens INTEGER,
                 status TEXT NOT NULL DEFAULT 'active',
                 created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS assets(
                 id TEXT PRIMARY KEY,
                 engagement_id TEXT NOT NULL REFERENCES engagements(id),
                 kind TEXT NOT NULL, canonical TEXT NOT NULL,
                 parent_id TEXT REFERENCES assets(id),
                 first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                 source TEXT NOT NULL, attrs_json TEXT NOT NULL DEFAULT '{}',
                 UNIQUE(engagement_id, kind, canonical));
             CREATE INDEX IF NOT EXISTS idx_assets_engagement_kind
                 ON assets(engagement_id, kind);
             CREATE TABLE IF NOT EXISTS asset_edges(
                 engagement_id TEXT NOT NULL REFERENCES engagements(id),
                 src_id TEXT NOT NULL REFERENCES assets(id),
                 dst_id TEXT NOT NULL REFERENCES assets(id),
                 kind TEXT NOT NULL,
                 first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                 PRIMARY KEY(engagement_id, src_id, dst_id, kind));
             CREATE INDEX IF NOT EXISTS idx_edges_src ON asset_edges(src_id);
             CREATE INDEX IF NOT EXISTS idx_edges_dst ON asset_edges(dst_id);
             CREATE TABLE IF NOT EXISTS intents(
                 id TEXT PRIMARY KEY,
                 engagement_id TEXT NOT NULL REFERENCES engagements(id),
                 kind TEXT NOT NULL,
                 asset_id TEXT REFERENCES assets(id),
                 vuln_class TEXT,
                 auth_state TEXT NOT NULL DEFAULT 'unauthenticated',
                 skill_ref TEXT, risk_class TEXT NOT NULL,
                 status TEXT NOT NULL DEFAULT 'proposed',
                 priority INTEGER NOT NULL DEFAULT 0,
                 budget_tokens INTEGER, budget_tools INTEGER,
                 budget_seconds INTEGER,
                 created_by TEXT NOT NULL,
                 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                 claimed_by TEXT, claimed_at TEXT, finished_at TEXT,
                 attempts INTEGER NOT NULL DEFAULT 0,
                 result_summary TEXT, dedup_key TEXT);
             CREATE INDEX IF NOT EXISTS idx_intents_status_priority
                 ON intents(engagement_id, status, priority DESC);
             CREATE INDEX IF NOT EXISTS idx_intents_dedup ON intents(dedup_key);
             CREATE TABLE IF NOT EXISTS exploration(
                 id TEXT PRIMARY KEY,
                 engagement_id TEXT NOT NULL REFERENCES engagements(id),
                 intent_id TEXT REFERENCES intents(id),
                 asset_id TEXT REFERENCES assets(id),
                 action TEXT NOT NULL, outcome TEXT NOT NULL,
                 evidence_id TEXT, finding_id TEXT,
                 tool_execution_id TEXT,
                 auth_state TEXT NOT NULL DEFAULT 'unauthenticated',
                 detail_json TEXT NOT NULL DEFAULT '{}',
                 created_at TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS idx_exploration_engagement
                 ON exploration(engagement_id, created_at);
             CREATE TABLE IF NOT EXISTS coverage(
                 engagement_id TEXT NOT NULL REFERENCES engagements(id),
                 asset_id TEXT NOT NULL REFERENCES assets(id),
                 vuln_class TEXT NOT NULL,
                 auth_state TEXT NOT NULL DEFAULT 'unauthenticated',
                 state TEXT NOT NULL,
                 last_intent_id TEXT REFERENCES intents(id),
                 evidence_id TEXT, updated_at TEXT NOT NULL,
                 PRIMARY KEY(engagement_id, asset_id, vuln_class, auth_state));
             CREATE INDEX IF NOT EXISTS idx_coverage_asset
                 ON coverage(asset_id, vuln_class);
             CREATE TABLE IF NOT EXISTS proof(
                 id TEXT PRIMARY KEY,
                 finding_id TEXT NOT NULL REFERENCES findings(id),
                 engagement_id TEXT REFERENCES engagements(id),
                 asset_id TEXT REFERENCES assets(id),
                 request_evidence_id TEXT, response_evidence_id TEXT,
                 verbatim_quote TEXT, captured_at TEXT NOT NULL,
                 source TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS idx_proof_finding ON proof(finding_id);
             ",
        )?;
        // Column adds are conditional so a partially-applied 0005
        // (crash between DDL steps) resumes instead of failing.
        for (table, column, ddl) in [
            (
                "sessions",
                "engagement_id",
                "ALTER TABLE sessions ADD COLUMN engagement_id TEXT REFERENCES engagements(id)",
            ),
            (
                "findings",
                "engagement_id",
                "ALTER TABLE findings ADD COLUMN engagement_id TEXT REFERENCES engagements(id)",
            ),
            (
                "findings",
                "asset_id",
                "ALTER TABLE findings ADD COLUMN asset_id TEXT REFERENCES assets(id)",
            ),
        ] {
            let exists: i64 = tx.query_row(
                "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
                params![table, column],
                |r| r.get(0),
            )?;
            if exists == 0 {
                tx.execute_batch(ddl)?;
            }
        }
        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (5, ?1)",
            params![rustysec_core::now_rfc3339()],
        )?;
        if from > 0 {
            insert_audit_conn(
                &tx,
                &AuditEventRow {
                    id: rustysec_core::new_id("audit"),
                    session_id: None,
                    task_id: None,
                    event_type: "schema_migrated".to_string(),
                    detail_redacted_json: "{\"migration\":5}".to_string(),
                    created_at: rustysec_core::now_rfc3339(),
                },
            )?;
        }
        tx.commit()?;
    }

    if from < 6 {
        // Phase 11 Wave C (deep-hunting plan §6): recording-proxy
        // captures + retester results; proof gains capture_id.
        // Forward-only, idempotent DDL like 0005.
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS captures(
                 id TEXT PRIMARY KEY,
                 engagement_id TEXT REFERENCES engagements(id),
                 session_id TEXT,
                 method TEXT NOT NULL, url TEXT NOT NULL,
                 scheme TEXT NOT NULL, host TEXT NOT NULL,
                 port INTEGER NOT NULL, status INTEGER,
                 outcome TEXT NOT NULL, block_reason TEXT,
                 request_evidence_id TEXT, response_evidence_id TEXT,
                 request_body_bytes INTEGER NOT NULL DEFAULT 0,
                 response_body_bytes INTEGER NOT NULL DEFAULT 0,
                 request_truncated INTEGER NOT NULL DEFAULT 0,
                 response_truncated INTEGER NOT NULL DEFAULT 0,
                 content_type TEXT, duration_ms INTEGER NOT NULL DEFAULT 0,
                 tls_intercepted INTEGER NOT NULL DEFAULT 0,
                 captured_at TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS idx_captures_engagement
                 ON captures(engagement_id, captured_at);
             CREATE INDEX IF NOT EXISTS idx_captures_host
                 ON captures(host, captured_at);
             CREATE TABLE IF NOT EXISTS retests(
                 id TEXT PRIMARY KEY,
                 finding_id TEXT NOT NULL REFERENCES findings(id),
                 proof_id TEXT NOT NULL REFERENCES proof(id),
                 capture_id TEXT REFERENCES captures(id),
                 verdict TEXT NOT NULL, diff_json TEXT NOT NULL,
                 created_at TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS idx_retests_finding
                 ON retests(finding_id, created_at);
             ",
        )?;
        let exists: i64 = tx.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('proof') WHERE name = 'capture_id'",
            [],
            |r| r.get(0),
        )?;
        if exists == 0 {
            tx.execute_batch(
                "ALTER TABLE proof ADD COLUMN capture_id TEXT REFERENCES captures(id)",
            )?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (6, ?1)",
            params![rustysec_core::now_rfc3339()],
        )?;
        if from > 0 {
            insert_audit_conn(
                &tx,
                &AuditEventRow {
                    id: rustysec_core::new_id("audit"),
                    session_id: None,
                    task_id: None,
                    event_type: "schema_migrated".to_string(),
                    detail_redacted_json: "{\"migration\":6}".to_string(),
                    created_at: rustysec_core::now_rfc3339(),
                },
            )?;
        }
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(session: &str, task: &str) -> UsageRow {
        UsageRow {
            id: rustysec_core::new_id("usage"),
            session_id: session.into(),
            task_id: task.into(),
            provider: "openai-compatible".into(),
            model: "m".into(),
            tier: "standard".into(),
            phase: "analysis".into(),
            input_tokens: 1834,
            output_tokens: 412,
            cached_tokens: 1200,
            estimated_cost_usd: 0.001578,
            estimated: false,
            api_calls: 1,
            latency_ms: Some(10),
            routing_reason: Some("default-tier".into()),
            est_input_tokens: Some(2000),
            est_output_tokens: Some(400),
            created_at: rustysec_core::now_rfc3339(),
        }
    }

    #[test]
    fn migration_insert_query_and_idempotent_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/rustysec.db");
        {
            let store = Store::open(&path).unwrap();
            store.create_session("sess_A", "learn", "assisted").unwrap();
            store.create_task("task_A", "sess_A").unwrap();
            store.insert_usage(&row("sess_A", "task_A")).unwrap();
            let totals = store.session_totals("sess_A").unwrap();
            assert_eq!(totals.input_tokens, 1834);
            assert_eq!(totals.cached_tokens, 1200);
            assert_eq!(totals.records, 1);
        }
        // Reopen: migration is a no-op, data intact.
        let store = Store::open(&path).unwrap();
        assert_eq!(store.usage_rows(None).unwrap().len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dmode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dmode, 0o700);
        }
    }

    #[test]
    fn no_transcript_columns_exist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rustysec.db");
        let store = Store::open(&path).unwrap();
        let mut stmt = store
            .conn
            .prepare("SELECT name FROM pragma_table_info('usage_records')")
            .unwrap();
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        for banned in ["prompt", "response", "content", "transcript", "message"] {
            assert!(!cols.iter().any(|c| c.contains(banned)), "{cols:?}");
        }
    }

    #[test]
    fn corrupt_db_is_typed_error_and_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rustysec.db");
        std::fs::write(&path, b"this is not sqlite at all, really").unwrap();
        let before = std::fs::read(&path).unwrap();
        match Store::open(&path) {
            Err(StorageError::Corrupt { .. }) => {}
            Err(e) => panic!("wrong error: {e}"),
            Ok(_) => panic!("corrupt db opened"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn migration_0001_to_0002_upgrades_phase1_db_with_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rustysec.db");
        // Build a Phase 1 (schema v1) fixture DB by hand.
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
                 INSERT INTO schema_migrations VALUES (1, '2026-12-10T00:00:00Z');
                 CREATE TABLE sessions(id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, mode TEXT NOT NULL, autonomy TEXT NOT NULL, status TEXT NOT NULL);
                 CREATE TABLE tasks(id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id), created_at TEXT NOT NULL, status TEXT NOT NULL, termination_reason TEXT);
                 CREATE TABLE usage_records(id TEXT PRIMARY KEY, session_id TEXT NOT NULL, task_id TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL, tier TEXT NOT NULL, phase TEXT NOT NULL, input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL, cached_tokens INTEGER NOT NULL, estimated_cost_usd REAL NOT NULL, estimated INTEGER NOT NULL, api_calls INTEGER NOT NULL, latency_ms INTEGER, routing_reason TEXT, created_at TEXT NOT NULL);
                 INSERT INTO sessions VALUES ('sess_P1','2026-12-10T00:00:00Z','2026-12-10T00:00:00Z','learn','assisted','closed');
                 INSERT INTO tasks VALUES ('task_P1','sess_P1','2026-12-10T00:00:00Z','completed',NULL);
                 INSERT INTO usage_records VALUES ('usage_P1','sess_P1','task_P1','openai-compatible','m','standard','analysis',88,71,0,0.000028,0,1,10,NULL,'2026-12-10T00:00:00Z');",
            ).unwrap();
        }
        let store = Store::open(&path).unwrap();
        // Phase 1 data intact, backup created, v2 tables usable.
        assert_eq!(store.usage_rows(None).unwrap().len(), 1);
        assert!(
            path.with_extension("db.bak-1").exists(),
            "pre-migration backup"
        );
        assert_eq!(
            current_version(&store.conn).unwrap(),
            CURRENT_SCHEMA_VERSION
        );
        store
            .create_session("sess_P2", "audit", "assisted")
            .unwrap();
        store.create_task("task_P2", "sess_P2").unwrap();
        let ev = store
            .write_evidence(
                "sess_P2",
                None,
                "ev_TEST123",
                b"raw output",
                "abc123",
                false,
                true,
            )
            .unwrap();
        assert_eq!(ev.size_bytes, 10);
        let abs = store.data_dir().join(&ev.path);
        assert_eq!(std::fs::read(&abs).unwrap(), b"raw output");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&abs).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(abs.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        store
            .insert_approval(&ApprovalRow {
                id: "appr_T".into(),
                session_id: "sess_P2".into(),
                task_id: Some("task_P2".into()),
                tool: "fs_list".into(),
                target: Some(".".into()),
                risk_class: "read-only".into(),
                decision: "auto".into(),
                scope_hash: None,
                decided_at: rustysec_core::now_rfc3339(),
            })
            .unwrap();
        assert_eq!(store.approval_count("sess_P2").unwrap(), 1);
        // Reopen idempotent.
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(
            current_version(&store.conn).unwrap(),
            CURRENT_SCHEMA_VERSION
        );
    }

    #[test]
    fn newer_db_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rustysec.db");
        {
            let store = Store::open(&path).unwrap();
            store
                .conn
                .execute(
                    "INSERT INTO schema_migrations(version, applied_at) VALUES (99, 'x')",
                    [],
                )
                .unwrap();
        }
        match Store::open(&path) {
            Err(StorageError::NewerDb { found: 99, .. }) => {}
            Err(e) => panic!("wrong error: {e}"),
            Ok(_) => panic!("newer db opened"),
        }
    }
    fn cache_entry(
        key: &str,
        size: u64,
        created: &str,
        expires: &str,
        accessed: &str,
    ) -> CacheEntry {
        CacheEntry {
            key: key.into(),
            kind: "tool-output".into(),
            tool: Some("fs_list".into()),
            target: Some(".".into()),
            scope_hash: "scopehash".into(),
            payload_json: Some("{\"ok\":true}".into()),
            payload_ref: None,
            evidence_id: Some("ev_TEST".into()),
            size_bytes: size,
            created_at: created.into(),
            expires_at: expires.into(),
            last_accessed_at: accessed.into(),
            hit_count: 0,
        }
    }

    #[test]
    fn cache_crud_ttl_touch_stats_and_lru_eviction() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("rustysec.db")).unwrap();
        assert_eq!(
            current_version(&store.conn).unwrap(),
            CURRENT_SCHEMA_VERSION,
            "fresh DB reaches current schema"
        );
        let now = "2026-12-10T12:00:00Z";
        store
            .cache_put(&cache_entry(
                "k1",
                100,
                now,
                "2026-12-11T12:00:00Z",
                "2026-12-10T10:00:00Z",
            ))
            .unwrap();
        store
            .cache_put(&cache_entry(
                "k2",
                200,
                now,
                "2026-12-11T12:00:00Z",
                "2026-12-10T11:00:00Z",
            ))
            .unwrap();
        store
            .cache_put(&cache_entry(
                "k3",
                300,
                now,
                "2026-12-10T11:00:00Z",
                "2026-12-10T09:00:00Z",
            ))
            .unwrap();
        // Live hit; get alone does not count as a hit.
        let got = store.cache_get("k1", now).unwrap().expect("live entry");
        assert_eq!(got.hit_count, 0);
        assert!(store.cache_touch("k1", now).unwrap());
        assert!(store.cache_touch("k1", now).unwrap());
        assert!(!store.cache_touch("missing", now).unwrap());
        assert_eq!(store.cache_get("k1", now).unwrap().unwrap().hit_count, 2);
        // Expired: miss + row deleted.
        assert!(store.cache_get("k3", now).unwrap().is_none());
        let stats = store.cache_stats(now).unwrap();
        assert_eq!((stats.entries, stats.total_bytes, stats.hits), (2, 300, 2));
        // LRU: k1 was touched at `now`, k2 last accessed 11:00 -> k2 goes first.
        assert_eq!(store.cache_evict_lru(150).unwrap(), 1);
        assert!(store.cache_get("k2", now).unwrap().is_none());
        assert!(store.cache_get("k1", now).unwrap().is_some());
        assert_eq!(store.cache_evict_lru(0).unwrap(), 1);
        assert_eq!(store.cache_stats(now).unwrap().entries, 0);
        // Purge + delete.
        store
            .cache_put(&cache_entry("old", 1, now, "2026-12-10T11:59:59Z", now))
            .unwrap();
        assert_eq!(store.cache_stats(now).unwrap().expired_entries, 1);
        assert_eq!(store.cache_purge_expired(now).unwrap(), 1);
        assert!(!store.cache_delete("old").unwrap());
        // payload_ref rows: eviction removes the row, not evidence.
        store.create_session("sess_C", "audit", "assisted").unwrap();
        store.create_task("task_C", "sess_C").unwrap();
        let ev = store
            .write_evidence("sess_C", None, "ev_KEEPME", b"raw", "h", false, false)
            .unwrap();
        let mut big = cache_entry("big", 10_000, now, "2026-12-11T12:00:00Z", now);
        big.payload_json = None;
        big.payload_ref = Some(ev.id.clone());
        big.evidence_id = Some(ev.id.clone());
        store.cache_put(&big).unwrap();
        assert_eq!(store.cache_evict_lru(0).unwrap(), 1);
        let (row, bytes) = store.read_evidence(&ev.id).unwrap().expect("evidence kept");
        assert_eq!(row.session_id, "sess_C");
        assert_eq!(bytes, b"raw");
    }

    #[test]
    fn migration_0002_to_0003_preserves_data_with_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rustysec.db");
        // Schema-2 fixture: migrate a fresh DB, then rewind the
        // version marker and drop 0003 artifacts to simulate Phase 3.
        {
            let store = Store::open(&path).unwrap();
            store
                .create_session("sess_P3", "audit", "assisted")
                .unwrap();
            store.create_task("task_P3", "sess_P3").unwrap();
            let mut r = row("sess_P3", "task_P3");
            r.est_input_tokens = None;
            r.est_output_tokens = None;
            // Insert through raw SQL without the 0003 columns, as a
            // Phase 3 binary would have.
            store
                .conn
                .execute(
                    "INSERT INTO usage_records(id, session_id, task_id, provider, model,
                        tier, phase, input_tokens, output_tokens, cached_tokens,
                        estimated_cost_usd, estimated, api_calls, latency_ms,
                        routing_reason, created_at)
                     VALUES (?1,'sess_P3','task_P3','p','m','standard','analysis',
                             100,50,0,0.0,0,1,NULL,NULL,'2026-12-10T00:00:00Z')",
                    params![r.id],
                )
                .unwrap();
            store
                .conn
                .execute_batch(
                    // Also rewind 0004 artifacts (Phase 6) so the
                    // fixture is a genuine schema-2 database.
                    "DROP TABLE cache_entries;
                     ALTER TABLE usage_records DROP COLUMN est_input_tokens;
                     ALTER TABLE usage_records DROP COLUMN est_output_tokens;
                     DROP TABLE session_state;
                     DROP TABLE task_summaries;
                     DROP TABLE finding_evidence;
                     DROP TABLE finding_observations;
                     DROP TABLE findings;
                     DROP TABLE memory_items;
                     ALTER TABLE sessions DROP COLUMN project_id;
                     ALTER TABLE sessions DROP COLUMN title;
                     ALTER TABLE sessions DROP COLUMN transcript_mode;
                     ALTER TABLE sessions DROP COLUMN archived;
                     ALTER TABLE tasks DROP COLUMN prompt_redacted;
                     ALTER TABLE tasks DROP COLUMN final_summary_redacted;
                     ALTER TABLE tasks DROP COLUMN started_at;
                     ALTER TABLE tasks DROP COLUMN finished_at;
                     ALTER TABLE audit_events DROP COLUMN prev_hash;
                     ALTER TABLE audit_events DROP COLUMN event_hash;
                     DROP TABLE projects;
                     DELETE FROM schema_migrations WHERE version >= 3;",
                )
                .unwrap();
            assert_eq!(current_version(&store.conn).unwrap(), 2);
        }
        let store = Store::open(&path).unwrap();
        // 0002 fixture now migrates through 0003 to 0004 (Phase 6).
        assert_eq!(
            current_version(&store.conn).unwrap(),
            CURRENT_SCHEMA_VERSION
        );
        assert!(
            path.with_extension("db.bak-2").exists(),
            "pre-migration backup"
        );
        let rows = store.usage_rows(None).unwrap();
        assert_eq!(rows.len(), 1, "Phase 3 data preserved");
        assert_eq!(rows[0].input_tokens, 100);
        assert_eq!(rows[0].est_input_tokens, None, "old rows have no estimate");
        // New columns + cache table usable after upgrade.
        store.insert_usage(&row("sess_P3", "task_P3")).unwrap();
        assert_eq!(
            store.usage_rows(None).unwrap()[1].est_input_tokens,
            Some(2000)
        );
        store
            .cache_put(&cache_entry(
                "k",
                1,
                "2026-12-10T00:00:00Z",
                "2027-01-01T00:00:00Z",
                "2026-12-10T00:00:00Z",
            ))
            .unwrap();
        // Indexes from plan §9.3 exist.
        let mut stmt = store
            .conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='cache_entries'",
            )
            .unwrap();
        let idx: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert!(idx.iter().any(|i| i == "idx_cache_expires"), "{idx:?}");
        assert!(
            idx.iter().any(|i| i == "idx_cache_last_accessed"),
            "{idx:?}"
        );
    }

    #[test]
    fn usage_aggregates_by_phase_task_and_estimator_delta() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("rustysec.db")).unwrap();
        store.create_session("sess_A", "audit", "assisted").unwrap();
        store.create_task("task_1", "sess_A").unwrap();
        store.create_task("task_2", "sess_A").unwrap();
        let mut a = row("sess_A", "task_1"); // analysis, in 1834 est 2000, out 412 est 400
        a.phase = "analysis".into();
        store.insert_usage(&a).unwrap();
        let mut b = row("sess_A", "task_2");
        b.phase = "planning".into();
        b.input_tokens = 100;
        b.est_input_tokens = Some(90); // -10%
        b.output_tokens = 50;
        b.est_output_tokens = Some(50); // 0%
        store.insert_usage(&b).unwrap();
        let mut c = row("sess_A", "task_2");
        c.phase = "planning".into();
        c.estimated = true; // excluded from delta
        c.est_input_tokens = Some(999_999);
        store.insert_usage(&c).unwrap();

        let by_phase = store.usage_by_phase(Some("sess_A")).unwrap();
        assert_eq!(by_phase.len(), 2);
        let planning = by_phase.iter().find(|g| g.key == "planning").unwrap();
        assert_eq!(planning.totals.records, 2);
        assert_eq!(store.usage_by_phase(None).unwrap().len(), 2);
        let by_task = store.usage_by_task("sess_A").unwrap();
        assert_eq!(by_task.len(), 2);
        assert_eq!(
            by_task
                .iter()
                .find(|g| g.key == "task_1")
                .unwrap()
                .totals
                .input_tokens,
            1834
        );
        let delta = store.estimator_delta(Some("sess_A")).unwrap();
        assert_eq!(delta.input_samples, 2);
        // median of (+9.05%, -10%) = -0.47%
        let m = delta.median_input_delta_percent.unwrap();
        assert!((m - -0.475).abs() < 0.01, "{m}");
        assert_eq!(delta.output_samples, 2);
        assert!(
            store
                .estimator_delta(Some("sess_none"))
                .unwrap()
                .median_input_delta_percent
                .is_none()
        );
    }
}
