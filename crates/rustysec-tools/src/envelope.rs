//! Compact tool result envelope, exactly `schemas/tool-result.schema.json`
//! (`tool-result/v1`, strict top level). Raw output never lives here.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Error,
    Blocked,
}
impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Error => "error",
            Status::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    Validation,
    Scope,
    ApprovalDenied,
    Timeout,
    ToolMissing,
    ToolFailed,
    ParseFailed,
    RateLimited,
}
impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::Validation => "validation",
            ErrorCode::Scope => "scope",
            ErrorCode::ApprovalDenied => "approval-denied",
            ErrorCode::Timeout => "timeout",
            ErrorCode::ToolMissing => "tool-missing",
            ErrorCode::ToolFailed => "tool-failed",
            ErrorCode::ParseFailed => "parse-failed",
            ErrorCode::RateLimited => "rate-limited",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub total: u64,
    pub shown: u64,
    pub truncated: bool,
}
impl Counts {
    pub fn new(total: u64, shown: u64) -> Self {
        Self {
            total,
            shown,
            truncated: shown < total,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactToolResult {
    pub schema_version: String,
    pub tool: String,
    pub status: Status,
    pub target: Option<String>,
    pub summary: String,
    pub data: Value,
    pub counts: Counts,
    pub evidence_id: Option<String>,
    pub cached: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_age_seconds: Option<u64>,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<i64>,
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
}

impl CompactToolResult {
    pub fn blocked(
        tool: &str,
        target: Option<String>,
        code: ErrorCode,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: "tool-result/v1".into(),
            tool: tool.to_string(),
            status: Status::Blocked,
            target,
            summary: crate::compact_summary(&summary.into()),
            data: serde_json::json!({}),
            counts: Counts::default(),
            evidence_id: None,
            cached: false,
            cache_age_seconds: None,
            duration_ms: 0,
            exit_status: None,
            warnings: Vec::new(),
            error_code: Some(code),
        }
    }

    /// Structural self-check mirroring the JSON Schema conditionals.
    pub fn validate_shape(&self) -> Result<(), String> {
        if self.schema_version != "tool-result/v1" {
            return Err("schema_version must be tool-result/v1".into());
        }
        if self.summary.chars().count() > 500 {
            return Err("summary exceeds 500 chars".into());
        }
        match self.status {
            Status::Ok if self.error_code.is_some() => {
                return Err("ok envelope must not carry error_code".into());
            }
            Status::Error | Status::Blocked if self.error_code.is_none() => {
                return Err("error/blocked envelope requires error_code".into());
            }
            _ => {}
        }
        if self.cached && self.cache_age_seconds.is_none() {
            return Err("cached envelope requires cache_age_seconds".into());
        }
        if let Some(id) = &self.evidence_id {
            let ok = id.strip_prefix("ev_").is_some_and(|rest| {
                !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric())
            });
            if !ok {
                return Err(format!(
                    "evidence_id '{id}' does not match ^ev_[A-Za-z0-9]+$"
                ));
            }
        }
        for w in &self.warnings {
            if w.chars().count() > 300 {
                return Err("warning exceeds 300 chars".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_matches_schema_conditionals() {
        let ok = CompactToolResult {
            schema_version: "tool-result/v1".into(),
            tool: "fs_list".into(),
            status: Status::Ok,
            target: Some(".".into()),
            summary: "3 entries".into(),
            data: serde_json::json!({"entries": []}),
            counts: Counts::new(3, 3),
            evidence_id: Some("ev_01JEXAMPLE".into()),
            cached: false,
            cache_age_seconds: None,
            duration_ms: 5,
            exit_status: None,
            warnings: vec![],
            error_code: None,
        };
        ok.validate_shape().unwrap();
        let v = serde_json::to_value(&ok).unwrap();
        // Strict top level: exactly the schema's property set.
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        for k in &keys {
            assert!(
                [
                    "schema_version",
                    "tool",
                    "status",
                    "target",
                    "summary",
                    "data",
                    "counts",
                    "evidence_id",
                    "cached",
                    "cache_age_seconds",
                    "duration_ms",
                    "exit_status",
                    "warnings",
                    "error_code"
                ]
                .contains(k),
                "unexpected key {k}"
            );
        }
        assert!(v.get("error_code").is_none());
        let blocked = CompactToolResult::blocked(
            "fs_read",
            Some("/etc/passwd".into()),
            ErrorCode::Scope,
            "Blocked: outside roots",
        );
        blocked.validate_shape().unwrap();
        let mut bad = ok.clone();
        bad.cached = true;
        assert!(bad.validate_shape().is_err());
        let mut bad2 = blocked.clone();
        bad2.error_code = None;
        assert!(bad2.validate_shape().is_err());
    }
}
