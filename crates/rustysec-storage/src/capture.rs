//! Phase 11 Wave C storage (deep-hunting plan §6, migration 0006):
//! recording-proxy captures, checked proof binding (verbatim quote
//! must literally occur in the recorded redacted response), and
//! retester results. Promotion to `validated` requires a proof row
//! (DH-10) — enforced in `phase6::set_finding_status` and by
//! `record_validation` writing a validation-source proof row.

use crate::graph::ProofRow;
use crate::{AuditEventRow, StorageError, Store};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn validation(msg: impl Into<String>) -> StorageError {
    StorageError::Validation(msg.into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureRow {
    pub schema_version: String,
    pub id: String,
    pub engagement_id: Option<String>,
    pub session_id: Option<String>,
    pub method: String,
    /// Redacted absolute URL (sensitive query fields masked).
    pub url: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub status: Option<u16>,
    /// forwarded | blocked | error
    pub outcome: String,
    pub block_reason: Option<String>,
    pub request_evidence_id: Option<String>,
    pub response_evidence_id: Option<String>,
    pub request_body_bytes: u64,
    pub response_body_bytes: u64,
    pub request_truncated: bool,
    pub response_truncated: bool,
    pub content_type: Option<String>,
    pub duration_ms: u64,
    pub tls_intercepted: bool,
    pub captured_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct NewCapture {
    pub engagement_id: Option<String>,
    pub session_id: Option<String>,
    pub method: String,
    pub url: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub status: Option<u16>,
    pub outcome: String,
    pub block_reason: Option<String>,
    pub request_evidence_id: Option<String>,
    pub response_evidence_id: Option<String>,
    pub request_body_bytes: u64,
    pub response_body_bytes: u64,
    pub request_truncated: bool,
    pub response_truncated: bool,
    pub content_type: Option<String>,
    pub duration_ms: u64,
    pub tls_intercepted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetestRow {
    pub schema_version: String,
    pub id: String,
    pub finding_id: String,
    pub proof_id: String,
    pub capture_id: Option<String>,
    /// still-vulnerable | fixed | inconclusive
    pub verdict: String,
    pub diff: Value,
    pub created_at: String,
}

const CAPTURE_COLS: &str = "id, engagement_id, session_id, method, url, scheme, host, port, \
    status, outcome, block_reason, request_evidence_id, response_evidence_id, \
    request_body_bytes, response_body_bytes, request_truncated, response_truncated, \
    content_type, duration_ms, tls_intercepted, captured_at";

fn capture_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CaptureRow> {
    Ok(CaptureRow {
        schema_version: "capture/v1".into(),
        id: row.get(0)?,
        engagement_id: row.get(1)?,
        session_id: row.get(2)?,
        method: row.get(3)?,
        url: row.get(4)?,
        scheme: row.get(5)?,
        host: row.get(6)?,
        port: row.get::<_, i64>(7)? as u16,
        status: row.get::<_, Option<i64>>(8)?.map(|v| v as u16),
        outcome: row.get(9)?,
        block_reason: row.get(10)?,
        request_evidence_id: row.get(11)?,
        response_evidence_id: row.get(12)?,
        request_body_bytes: row.get::<_, i64>(13)? as u64,
        response_body_bytes: row.get::<_, i64>(14)? as u64,
        request_truncated: row.get::<_, i64>(15)? != 0,
        response_truncated: row.get::<_, i64>(16)? != 0,
        content_type: row.get(17)?,
        duration_ms: row.get::<_, i64>(18)? as u64,
        tls_intercepted: row.get::<_, i64>(19)? != 0,
        captured_at: row.get(20)?,
    })
}

impl Store {
    fn audit_capture(&self, event_type: &str, detail: Value) -> Result<(), StorageError> {
        crate::insert_audit_conn(
            &self.conn,
            &AuditEventRow {
                id: rustysec_core::new_id("audit"),
                session_id: None,
                task_id: None,
                event_type: event_type.to_string(),
                detail_redacted_json: detail.to_string(),
                created_at: rustysec_core::now_rfc3339(),
            },
        )
    }

    pub fn insert_capture(&self, new: &NewCapture) -> Result<CaptureRow, StorageError> {
        if !matches!(new.outcome.as_str(), "forwarded" | "blocked" | "error") {
            return Err(validation(format!(
                "invalid capture outcome '{}' (forwarded|blocked|error)",
                new.outcome
            )));
        }
        let id = rustysec_core::new_id("cap");
        let now = rustysec_core::now_rfc3339();
        // Defense in depth: URL/reason are redacted again here even
        // though the proxy redacts before constructing the record.
        let url = rustysec_core::redact::redact(&new.url);
        let reason = new
            .block_reason
            .as_ref()
            .map(|r| rustysec_core::redact::redact(r));
        self.conn.execute(
            "INSERT INTO captures(id, engagement_id, session_id, method, url, scheme, host,
                port, status, outcome, block_reason, request_evidence_id, response_evidence_id,
                request_body_bytes, response_body_bytes, request_truncated, response_truncated,
                content_type, duration_ms, tls_intercepted, captured_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
            params![
                id,
                new.engagement_id,
                new.session_id,
                new.method,
                url,
                new.scheme,
                new.host,
                new.port as i64,
                new.status.map(|s| s as i64),
                new.outcome,
                reason,
                new.request_evidence_id,
                new.response_evidence_id,
                new.request_body_bytes as i64,
                new.response_body_bytes as i64,
                new.request_truncated as i64,
                new.response_truncated as i64,
                new.content_type,
                new.duration_ms as i64,
                new.tls_intercepted as i64,
                now
            ],
        )?;
        if new.outcome == "blocked" {
            self.audit_capture(
                "proxy_request_blocked",
                serde_json::json!({
                    "capture_id": id,
                    "method": new.method,
                    "host": new.host,
                    "port": new.port,
                    "reason": reason,
                }),
            )?;
        }
        self.get_capture(&id)
    }

    pub fn get_capture(&self, id_or_prefix: &str) -> Result<CaptureRow, StorageError> {
        let exact = self
            .conn
            .query_row(
                &format!("SELECT {CAPTURE_COLS} FROM captures WHERE id = ?1"),
                params![id_or_prefix],
                capture_from_row,
            )
            .optional()?;
        if let Some(row) = exact {
            return Ok(row);
        }
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {CAPTURE_COLS} FROM captures WHERE id LIKE ?1 ORDER BY captured_at LIMIT 2"
        ))?;
        let rows = stmt.query_map(params![format!("{id_or_prefix}%")], capture_from_row)?;
        let mut found = Vec::new();
        for r in rows {
            found.push(r?);
        }
        match found.len() {
            1 => Ok(found.remove(0)),
            0 => Err(StorageError::NotFound(format!("capture '{id_or_prefix}'"))),
            _ => Err(StorageError::Ambiguous(format!(
                "capture prefix '{id_or_prefix}'"
            ))),
        }
    }

    pub fn list_captures(
        &self,
        engagement_id: Option<&str>,
        limit: u64,
    ) -> Result<Vec<CaptureRow>, StorageError> {
        let limit = limit.clamp(1, 100_000) as i64;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {CAPTURE_COLS} FROM captures
             WHERE (?1 IS NULL OR engagement_id = ?1)
             ORDER BY captured_at DESC, id DESC LIMIT ?2"
        ))?;
        let rows = stmt.query_map(params![engagement_id, limit], capture_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Bind a finding to recorded proof with the deterministic
    /// verbatim-quote check (plan §6.2): the quote must literally
    /// occur in the recorded (redacted) response evidence, must not
    /// itself contain secret patterns (pick a non-secret quote), and
    /// the capture must be a forwarded pair. On success the finding
    /// evidence links are added and coverage follows the finding.
    pub fn bind_proof_checked(
        &mut self,
        finding_id_or_prefix: &str,
        capture_id_or_prefix: &str,
        quote: &str,
    ) -> Result<ProofRow, StorageError> {
        let finding = self.get_finding(finding_id_or_prefix)?;
        let capture = self.get_capture(capture_id_or_prefix)?;
        if capture.outcome != "forwarded" {
            return Err(validation(format!(
                "capture {} outcome is '{}'; only forwarded request/response pairs can be proof",
                capture.id, capture.outcome
            )));
        }
        let quote = quote.trim();
        if quote.chars().count() < 4 {
            return Err(validation("verbatim quote must be at least 4 characters"));
        }
        if quote.chars().count() > 1000 {
            return Err(validation("verbatim quote exceeds 1000 characters"));
        }
        if rustysec_core::redact::redact(quote) != quote || crate::contains_secret_pattern(quote) {
            return Err(validation(
                "verbatim quote contains a secret pattern; choose a non-secret quote from the recorded response (secrets are never stored unredacted)",
            ));
        }
        let response_evidence_id = capture.response_evidence_id.clone().ok_or_else(|| {
            validation(format!(
                "capture {} has no response evidence to check the quote against",
                capture.id
            ))
        })?;
        let (_, response_bytes) = self.read_evidence(&response_evidence_id)?.ok_or_else(|| {
            StorageError::NotFound(format!(
                "response evidence '{response_evidence_id}' (pruned?)"
            ))
        })?;
        if !response_bytes
            .windows(quote.len())
            .any(|w| w == quote.as_bytes())
        {
            return Err(validation(format!(
                "verbatim quote not found in recorded response of capture {}; proof binding refused (deterministic check, plan §6.2)",
                capture.id
            )));
        }
        // Engagement/asset linkage follows the capture/finding.
        let engagement_id = capture
            .engagement_id
            .clone()
            .or_else(|| finding_engagement(self, &finding.id));
        let proof = self.add_proof_with_capture(
            &finding.id,
            engagement_id.as_deref(),
            None,
            capture.request_evidence_id.as_deref(),
            Some(&response_evidence_id),
            Some(quote),
            "proxy",
            Some(&capture.id),
        )?;
        let now = rustysec_core::now_rfc3339();
        for evidence_id in [
            capture.request_evidence_id.as_deref(),
            Some(response_evidence_id.as_str()),
        ]
        .into_iter()
        .flatten()
        {
            self.conn.execute(
                "INSERT OR IGNORE INTO finding_evidence(finding_id, evidence_id, linked_at)
                 VALUES (?1, ?2, ?3)",
                params![finding.id, evidence_id, now],
            )?;
        }
        Ok(proof)
    }

    pub fn get_proof(&self, proof_id_or_prefix: &str) -> Result<ProofRow, StorageError> {
        let rows = self.list_proof_for_prefix(proof_id_or_prefix)?;
        match rows.len() {
            1 => Ok(rows.into_iter().next().unwrap()),
            0 => Err(StorageError::NotFound(format!(
                "proof '{proof_id_or_prefix}'"
            ))),
            _ => Err(StorageError::Ambiguous(format!(
                "proof prefix '{proof_id_or_prefix}'"
            ))),
        }
    }

    fn list_proof_for_prefix(&self, prefix: &str) -> Result<Vec<ProofRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, finding_id, engagement_id, asset_id, request_evidence_id,
                    response_evidence_id, verbatim_quote, captured_at, source, capture_id
             FROM proof WHERE id = ?1 OR id LIKE ?2 ORDER BY captured_at LIMIT 2",
        )?;
        let rows = stmt.query_map(params![prefix, format!("{prefix}%")], |row| {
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
        // Exact match wins over prefix ambiguity.
        if let Some(exact) = out.iter().find(|p| p.id == prefix) {
            return Ok(vec![exact.clone()]);
        }
        Ok(out)
    }

    pub fn record_retest(
        &self,
        finding_id: &str,
        proof_id: &str,
        capture_id: Option<&str>,
        verdict: &str,
        diff: &Value,
    ) -> Result<RetestRow, StorageError> {
        if !matches!(verdict, "still-vulnerable" | "fixed" | "inconclusive") {
            return Err(validation(format!("invalid retest verdict '{verdict}'")));
        }
        let id = rustysec_core::new_id("retest");
        let now = rustysec_core::now_rfc3339();
        let diff_text = crate::graph::redact_json_pub(diff).to_string();
        self.conn.execute(
            "INSERT INTO retests(id, finding_id, proof_id, capture_id, verdict, diff_json, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![id, finding_id, proof_id, capture_id, verdict, diff_text, now],
        )?;
        self.audit_capture(
            "finding_retested",
            serde_json::json!({
                "retest_id": id,
                "finding_id": finding_id,
                "proof_id": proof_id,
                "capture_id": capture_id,
                "verdict": verdict,
            }),
        )?;
        Ok(RetestRow {
            schema_version: "retest/v1".into(),
            id,
            finding_id: finding_id.to_string(),
            proof_id: proof_id.to_string(),
            capture_id: capture_id.map(|s| s.to_string()),
            verdict: verdict.to_string(),
            diff: serde_json::from_str(&diff_text).unwrap_or(Value::Null),
            created_at: now,
        })
    }

    pub fn list_retests(&self, finding_id: &str) -> Result<Vec<RetestRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, finding_id, proof_id, capture_id, verdict, diff_json, created_at
             FROM retests WHERE finding_id = ?1 ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map(params![finding_id], |row| {
            let diff_text: String = row.get(5)?;
            Ok(RetestRow {
                schema_version: "retest/v1".into(),
                id: row.get(0)?,
                finding_id: row.get(1)?,
                proof_id: row.get(2)?,
                capture_id: row.get(3)?,
                verdict: row.get(4)?,
                diff: serde_json::from_str(&diff_text).unwrap_or(Value::Null),
                created_at: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn set_session_engagement(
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

    /// True when the finding has at least one proof row (DH-10).
    pub fn finding_has_proof(&self, finding_id: &str) -> Result<bool, StorageError> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM proof WHERE finding_id = ?1",
            params![finding_id],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }
}

fn finding_engagement(store: &Store, finding_id: &str) -> Option<String> {
    store
        .conn
        .query_row(
            "SELECT engagement_id FROM findings WHERE id = ?1",
            params![finding_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()
        .ok()
        .flatten()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase6::FindingInput;

    fn store_with_capture() -> (tempfile::TempDir, Store, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("rustysec.db")).unwrap();
        let eng = store
            .create_engagement("lab", "hash", None, "lab", "assisted", None)
            .unwrap();
        store.create_session("sess_P", "lab", "assisted").unwrap();
        let req = b"GET http://127.0.0.1:8080/vuln?id=1 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nCookie: [REDACTED]\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nSQL syntax error near 'proof-quote-123'";
        store
            .write_evidence_kind(
                "sess_P",
                None,
                "ev_req",
                req,
                "aa",
                false,
                false,
                "proxy-request",
            )
            .unwrap();
        store
            .write_evidence_kind(
                "sess_P",
                None,
                "ev_resp",
                resp,
                "bb",
                false,
                false,
                "proxy-response",
            )
            .unwrap();
        let capture = store
            .insert_capture(&NewCapture {
                engagement_id: Some(eng.id.clone()),
                session_id: Some("sess_P".into()),
                method: "GET".into(),
                url: "http://127.0.0.1:8080/vuln?id=1&token=[REDACTED]".into(),
                scheme: "http".into(),
                host: "127.0.0.1".into(),
                port: 8080,
                status: Some(200),
                outcome: "forwarded".into(),
                request_evidence_id: Some("ev_req".into()),
                response_evidence_id: Some("ev_resp".into()),
                ..Default::default()
            })
            .unwrap();
        let (finding, _) = store
            .upsert_finding(&FindingInput {
                title: "SQLi in id".into(),
                asset: "http://127.0.0.1:8080/vuln?id".into(),
                severity: "high".into(),
                confidence: "medium".into(),
                status: "unverified".into(),
                source_class: "manual".into(),
                ..Default::default()
            })
            .unwrap();
        (dir, store, capture.id, finding.id)
    }

    #[test]
    fn proof_binding_verbatim_quote_checked_and_promotion_gate() {
        let (_dir, mut store, capture_id, finding_id) = store_with_capture();
        // Promotion before proof: refused (DH-10).
        assert!(
            store
                .set_finding_status(&finding_id, "validated", None, None, false, None)
                .is_err()
        );
        // Wrong quote: refused deterministically.
        let err = store
            .bind_proof_checked(&finding_id, &capture_id, "not in the response")
            .unwrap_err();
        assert!(
            err.to_string().contains("verbatim quote not found"),
            "{err}"
        );
        // Secret-shaped quote: refused.
        assert!(
            store
                .bind_proof_checked(&finding_id, &capture_id, "token=synthetic-secret-123")
                .is_err()
        );
        // Correct quote binds; promotion then succeeds.
        let proof = store
            .bind_proof_checked(&finding_id, &capture_id, "proof-quote-123")
            .unwrap();
        assert_eq!(proof.source, "proxy");
        assert_eq!(proof.capture_id.as_deref(), Some(capture_id.as_str()));
        assert!(store.finding_has_proof(&finding_id).unwrap());
        let row = store
            .set_finding_status(&finding_id, "validated", None, None, false, None)
            .unwrap();
        assert_eq!(row.status, "validated");
        assert!(row.evidence_ids.contains(&"ev_resp".to_string()));
        // Retest record + list.
        let retest = store
            .record_retest(
                &finding_id,
                &proof.id,
                Some(&capture_id),
                "still-vulnerable",
                &serde_json::json!({"quote_present_new": true}),
            )
            .unwrap();
        assert_eq!(retest.verdict, "still-vulnerable");
        assert_eq!(store.list_retests(&finding_id).unwrap().len(), 1);
        assert_eq!(store.get_proof(&proof.id[..12]).unwrap().id, proof.id);
    }

    #[test]
    fn blocked_capture_cannot_be_proof_and_is_audited() {
        let (_dir, mut store, _capture_id, finding_id) = store_with_capture();
        let blocked = store
            .insert_capture(&NewCapture {
                method: "GET".into(),
                url: "http://127.0.0.1:9/admin".into(),
                scheme: "http".into(),
                host: "127.0.0.1".into(),
                port: 9,
                status: Some(403),
                outcome: "blocked".into(),
                block_reason: Some("out of scope".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(
            store
                .bind_proof_checked(&finding_id, &blocked.id, "proof-quote-123")
                .is_err()
        );
        let types = store.audit_event_types("sess_P").unwrap_or_default();
        let _ = types;
        let n: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM audit_events WHERE event_type = 'proxy_request_blocked'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(store.list_captures(None, 10).unwrap().len(), 2);
    }
}
