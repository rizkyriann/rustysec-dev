//! `evidence_slice` tool (Phase 4, plan §8): the sanctioned way to get
//! detail behind a compact envelope. Takes an evidence ID plus an
//! optional line range / substring filter and returns a filtered,
//! redacted, capped envelope — raw output still never enters context
//! wholesale. Access is confined to evidence from the same session;
//! IDs from other sessions are refused (and the refusal is audited by
//! the gate like every blocked call).
//!
//! Fetching bytes is behind [`EvidenceProvider`] so this crate does
//! not depend on storage: the CLI implements it over
//! `Store::read_evidence` (chunk 3) and installs it with
//! `PolicyGate::set_evidence_provider`. Until then the tool is
//! registered/advertised but execution fails with a typed
//! `tool-failed` ("evidence store unavailable") instead of guessing.

use crate::envelope::{Counts, ErrorCode};
use crate::{PreparedCall, RateLimitClass, ScopeCheck, Tool, ToolError, ToolOutcome, ToolSpec};
use rustysec_core::{Mode, RiskClass};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

/// Hard cap on a slice envelope's data, in estimated tokens (plan §8).
pub const SLICE_TOKEN_CAP: u64 = 500;
const SLICE_LINE_CHAR_CAP: usize = 300;
const ALL_MODES: &[Mode] = &[Mode::Learn, Mode::Lab, Mode::BugBounty, Mode::Audit];

/// Raw evidence fetched from the store, with its owning session.
#[derive(Debug, Clone)]
pub struct EvidenceBlob {
    pub session_id: String,
    pub content: Vec<u8>,
}

/// Evidence store access, implemented by the CLI over storage.
pub trait EvidenceProvider: Send + Sync {
    fn fetch(&self, evidence_id: &str) -> Option<EvidenceBlob>;
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SliceArgs {
    pub evidence_id: String,
    #[serde(default = "one")]
    pub start_line: u64,
    #[serde(default = "default_max_lines")]
    pub max_lines: u64,
    #[serde(default)]
    pub contains: Option<String>,
}
fn one() -> u64 {
    1
}
fn default_max_lines() -> u64 {
    50
}

/// Session confinement check (plan §8): evidence may only be sliced
/// by the session that produced it. Pure, so the rule is testable
/// without a store. The error message deliberately does not confirm
/// whether the ID exists in another session.
pub fn check_session(evidence_session_id: &str, current_session_id: &str) -> Result<(), ToolError> {
    if evidence_session_id == current_session_id {
        Ok(())
    } else {
        Err(ToolError {
            code: ErrorCode::Scope,
            message: "evidence is not available in this session".to_string(),
        })
    }
}

/// Slice evidence content into envelope data: line range and/or
/// substring filter, secrets redacted, long lines truncated, total
/// capped at [`SLICE_TOKEN_CAP`] estimated tokens. Counts report
/// matched vs shown; truncation is always disclosed.
pub fn slice_evidence(content: &[u8], args: &SliceArgs) -> (Value, Counts, bool) {
    let text = String::from_utf8_lossy(content);
    let all_lines: Vec<&str> = text.lines().collect();
    let total_lines = all_lines.len() as u64;
    let contains_secret = crate::contains_secret_patterns(&text);

    let mut matched: Vec<(u64, &str)> = Vec::new();
    for (i, line) in all_lines.iter().enumerate() {
        let n = i as u64 + 1;
        if n < args.start_line {
            continue;
        }
        if let Some(needle) = &args.contains
            && !line.contains(needle.as_str())
        {
            continue;
        }
        matched.push((n, line));
    }
    let matched_total = matched.len() as u64;

    let mut lines: Vec<Value> = Vec::new();
    let mut estimated: u64 = 0;
    for (n, line) in matched.iter().take(args.max_lines as usize) {
        let redacted = rustysec_core::redact::truncate(
            &rustysec_core::redact::redact(line),
            SLICE_LINE_CHAR_CAP,
        );
        // Per-line JSON overhead ({"n":…,"text":"…"}) plus the text.
        let line_tokens =
            rustysec_token::estimate_tokens_class(&redacted, rustysec_token::ContentClass::Json)
                + 10;
        if !lines.is_empty() && estimated + line_tokens > SLICE_TOKEN_CAP {
            break;
        }
        estimated += line_tokens;
        lines.push(json!({"n": n, "text": redacted}));
    }
    let shown = lines.len() as u64;
    let data = json!({
        "evidence_id": args.evidence_id,
        "total_lines": total_lines,
        "matched_lines": matched_total,
        "start_line": args.start_line,
        "lines": lines,
    });
    (
        data,
        Counts {
            total: matched_total,
            shown,
            truncated: shown < matched_total,
        },
        contains_secret,
    )
}

pub struct EvidenceSlice;

impl Tool for EvidenceSlice {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "evidence_slice",
            description: "Read a filtered, capped slice of stored evidence from this session by evidence_id.",
            parameters: json!({"type":"object","properties":{
                "evidence_id":{"type":"string"},
                "start_line":{"type":"integer","minimum":1,"default":1},
                "max_lines":{"type":"integer","minimum":1,"maximum":200,"default":50},
                "contains":{"type":"string","maxLength":200}},
                "required":["evidence_id"],"additionalProperties":false}),
            risk_class: RiskClass::ReadOnly,
            allowed_modes: ALL_MODES,
            timeout_default: Duration::from_secs(10),
            timeout_max: Duration::from_secs(60),
            rate_limit_class: RateLimitClass::Local,
        }
    }

    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: SliceArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let valid_id = a.evidence_id.strip_prefix("ev_").is_some_and(|rest| {
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric())
        });
        if !valid_id {
            return Err(ToolError::validation(
                "evidence_id must match ev_[A-Za-z0-9]+",
            ));
        }
        if a.start_line == 0 {
            return Err(ToolError::validation("start_line must be >= 1"));
        }
        if !(1..=200).contains(&a.max_lines) {
            return Err(ToolError::validation("max_lines must be in 1..=200"));
        }
        if let Some(needle) = &a.contains
            && (needle.is_empty() || needle.chars().count() > 200)
        {
            return Err(ToolError::validation("contains must be 1..=200 characters"));
        }
        let target = a.evidence_id.clone();
        Ok(PreparedCall {
            tool: "evidence_slice".to_string(),
            risk_class: RiskClass::ReadOnly,
            target: Some(target),
            canonical_args: args.to_string(),
            normalized_args: serde_json::json!({
                "evidence_id": a.evidence_id,
                "start_line": a.start_line,
                "max_lines": a.max_lines,
                "contains": a.contains,
            }),
            args_redacted: args.clone(),
            // Confinement is session-based, checked at execution
            // against the fetched blob; no filesystem/network scope.
            scope_check: ScopeCheck::None,
            cache_extra: Vec::new(),
            revalidate: false,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| {
                let Some(provider) = &ctx.evidence else {
                    return ToolOutcome::error(
                        ErrorCode::ToolFailed,
                        "evidence store unavailable: evidence_slice is not wired in this run",
                    );
                };
                let Some(blob) = provider.fetch(&a.evidence_id) else {
                    return ToolOutcome::error(
                        ErrorCode::ToolFailed,
                        format!("evidence not found: {}", a.evidence_id),
                    );
                };
                if let Err(e) = check_session(&blob.session_id, &ctx.session_id) {
                    let mut outcome = ToolOutcome::error(e.code, e.message);
                    outcome.status = crate::Status::Blocked;
                    return outcome;
                }
                let (data, counts, secret) = slice_evidence(&blob.content, &a);
                let mut outcome = ToolOutcome::ok(
                    format!(
                        "{} of {} matched lines from {}",
                        counts.shown, counts.total, a.evidence_id
                    ),
                    data,
                    counts,
                    // No new raw evidence: the slice references the
                    // original evidence instead of duplicating it.
                    Vec::new(),
                );
                outcome.evidence_id = Some(a.evidence_id.clone());
                outcome.contains_secret_patterns = secret;
                outcome
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> SliceArgs {
        SliceArgs {
            evidence_id: "ev_TEST123".into(),
            start_line: 1,
            max_lines: 50,
            contains: None,
        }
    }

    #[test]
    fn slice_range_filter_redaction_and_caps() {
        let content: String = (1..=1000)
            .map(|i| {
                if i == 500 {
                    "let api_key = \"supersecretvalue123\"; needle".to_string()
                } else if i % 100 == 0 {
                    format!("line {i} needle")
                } else {
                    format!("line {i} filler filler filler filler")
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        // Filter: only needle lines, secret redacted.
        let mut a = args();
        a.contains = Some("needle".into());
        let (data, counts, secret) = slice_evidence(content.as_bytes(), &a);
        assert_eq!(counts.total, 10);
        assert!(secret);
        let text = data.to_string();
        assert!(!text.contains("supersecretvalue123"), "{text}");
        assert!(text.contains("needle"));
        // Range + token cap: 1000 lines requested, cap binds first.
        let mut a = args();
        a.max_lines = 200;
        let (data, counts, _) = slice_evidence(content.as_bytes(), &a);
        assert_eq!(counts.total, 1000);
        assert!(counts.shown < 200 && counts.truncated, "{counts:?}");
        let est = rustysec_token::estimate_tokens(&data.to_string());
        assert!(est <= SLICE_TOKEN_CAP + 100, "slice estimate {est}");
        // start_line offsets.
        let mut a = args();
        a.start_line = 999;
        let (data, counts, _) = slice_evidence(content.as_bytes(), &a);
        assert_eq!(counts.total, 2);
        assert_eq!(data["lines"][0]["n"], 999);
        // Long lines truncated.
        let long = "x".repeat(5000);
        let (data, _, _) = slice_evidence(long.as_bytes(), &args());
        assert!(data["lines"][0]["text"].as_str().unwrap().chars().count() <= 320);
    }

    #[test]
    fn session_confinement() {
        assert!(check_session("sess_A", "sess_A").is_ok());
        let err = check_session("sess_B", "sess_A").unwrap_err();
        assert_eq!(err.code, ErrorCode::Scope);
        assert!(!err.message.contains("sess_B"), "must not leak owner");
    }
}
