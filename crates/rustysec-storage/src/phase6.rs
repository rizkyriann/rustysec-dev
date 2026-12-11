//! Phase 6 storage API (plan Step 6.1, §4–§8): projects, session
//! depth, task summaries, findings store, long-term memory, audit
//! hash-chain verification, and data operations (status/check/prune/
//! backup/vacuum). Deterministic Rust only — no LLM, no network.
//!
//! Invariants: text is redacted before persist (SEC-6); memory
//! writes reject residual secret patterns (§6.2); findings dedup by
//! versioned fingerprint and never auto-change status (§5.2);
//! deletion keeps findings/audit/memory per §8.5.

use crate::{
    AUDIT_GENESIS, AuditEventRow, CacheStats, StorageError, Store, ToolExecutionRow,
    audit_event_hash, ensure_dir_0700, insert_audit_conn, set_0600, sha256_hex,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

// ------------------------------------------------------------- rows

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectRow {
    pub id: String,
    pub key_hash: String,
    /// scope | audit-root | manual
    pub kind: String,
    pub name: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRow {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub mode: String,
    pub autonomy: String,
    pub status: String,
    pub scope_hash: Option<String>,
    pub project_id: Option<String>,
    pub title: Option<String>,
    pub transcript_mode: String,
    pub archived: bool,
    pub task_count: u64,
    /// Findings observed in this session (via observations).
    pub findings_count: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRow {
    pub id: String,
    pub session_id: String,
    pub created_at: String,
    pub status: String,
    pub termination_reason: Option<String>,
    pub agent_id: String,
    pub prompt_redacted: Option<String>,
    pub final_summary_redacted: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStateRow {
    pub session_id: String,
    pub schema_version: String,
    pub working_memory_json: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskSummaryRow {
    pub task_id: String,
    pub session_id: String,
    pub summary_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingRow {
    pub id: String,
    pub fingerprint: String,
    pub fingerprint_version: String,
    pub project_id: Option<String>,
    pub source_class: String,
    pub rule_id: Option<String>,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub status: String,
    pub asset: String,
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<f64>,
    pub detail_json: String,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub seen_count: u64,
    pub regressed_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    /// Linked evidence IDs; a link may dangle after evidence pruning
    /// (disclosed, never silently dropped — plan §7.1).
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingObservationRow {
    pub id: String,
    pub finding_id: String,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub tool_execution_id: Option<String>,
    pub severity: String,
    pub observed_at: String,
}

/// Input for [`Store::upsert_finding`]. Only deterministic tool
/// findings and operator-created (`source_class = "manual"`) findings
/// enter the store; model prose never auto-persists (plan §5.1).
#[derive(Debug, Clone)]
pub struct FindingInput {
    pub project_id: Option<String>,
    pub source_class: String,
    pub rule_id: Option<String>,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    /// Initial status for a new row (tool findings: `unverified`,
    /// manual: `candidate`). Ignored on re-observation.
    pub status: String,
    pub asset: String,
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<f64>,
    /// finding/v1 object JSON (redacted again before persist).
    pub detail_json: String,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub tool_execution_id: Option<String>,
    pub evidence_id: Option<String>,
    /// Injectable for tests; `None` = now.
    pub observed_at: Option<String>,
}

impl Default for FindingInput {
    fn default() -> Self {
        Self {
            project_id: None,
            source_class: "manual".into(),
            rule_id: None,
            title: String::new(),
            severity: "medium".into(),
            confidence: "medium".into(),
            status: "candidate".into(),
            asset: String::new(),
            cvss_vector: None,
            cvss_score: None,
            detail_json: "{}".into(),
            session_id: None,
            task_id: None,
            tool_execution_id: None,
            evidence_id: None,
            observed_at: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FindingFilter {
    pub status: Option<String>,
    pub severity: Option<String>,
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    /// Substring match on the normalized asset.
    pub asset_contains: Option<String>,
    /// RFC 3339 lower bound on `last_seen_at`.
    pub since: Option<String>,
    pub limit: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRow {
    pub id: String,
    /// `None` = global (visible to every project).
    pub project_id: Option<String>,
    pub kind: String,
    pub title: String,
    pub body_redacted: String,
    pub tags: Vec<String>,
    /// operator | confirmed-observation
    pub trust: String,
    pub source_session_id: Option<String>,
    pub source_evidence_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub use_count: u64,
}

#[derive(Debug, Clone)]
pub struct MemoryInput {
    pub project_id: Option<String>,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub trust: String,
    pub source_session_id: Option<String>,
    pub source_evidence_id: Option<String>,
    pub expires_at: Option<String>,
}

impl Default for MemoryInput {
    fn default() -> Self {
        Self {
            project_id: None,
            kind: "engagement-fact".into(),
            title: String::new(),
            body: String::new(),
            tags: Vec::new(),
            trust: "operator".into(),
            source_session_id: None,
            source_evidence_id: None,
            expires_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScoredMemory {
    pub memory: MemoryRow,
    pub score: f64,
    pub est_tokens: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DeleteReport {
    pub session_id: String,
    pub tasks: u64,
    pub usage_records: u64,
    pub tool_executions: u64,
    pub approvals: u64,
    pub evidence_rows: u64,
    pub evidence_files_removed: u64,
    /// Findings kept (links nulled) — 0 when `with_findings`.
    pub findings_kept: u64,
    pub findings_deleted: u64,
    pub memory_provenance_nulled: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditVerifyReport {
    pub ok: bool,
    pub events: u64,
    pub chained: u64,
    /// Pre-0004 unchained events (honest boundary, plan §8.3).
    pub pre_chain: u64,
    pub first_break: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DataStatus {
    pub schema_version: i64,
    pub db_bytes: u64,
    pub evidence_bytes: u64,
    pub evidence_count: u64,
    pub cache: CacheStats,
    pub projects: u64,
    pub sessions: u64,
    pub findings: u64,
    pub memory_items: u64,
    pub audit_events: u64,
    pub engagements: u64,
    pub assets: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DataCheckReport {
    pub ok: bool,
    pub integrity: String,
    pub foreign_key_violations: u64,
    pub orphan_evidence_files: Vec<String>,
    pub dangling_evidence_rows: Vec<String>,
    pub permission_drift: Vec<String>,
    pub audit: AuditVerifyReport,
}

/// Dry-run prune set (plan §7.3). `prune_apply` deletes exactly
/// this set. Findings and memory are never pruned.
#[derive(Debug, Clone, Serialize)]
pub struct PrunePlan {
    pub now: String,
    pub evidence_ids: Vec<String>,
    pub evidence_bytes: u64,
    pub audit_ids: Vec<String>,
    pub audit_last_pruned_hash: Option<String>,
    pub session_ids: Vec<String>,
    /// Archived engagements past session retention (Wave A graph
    /// rows follow engagement retention; findings are kept/unlinked).
    pub engagement_ids: Vec<String>,
    pub cache_expired: u64,
    /// Backup files beyond the newest 3.
    pub backup_files: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PruneReport {
    pub evidence_deleted: u64,
    pub evidence_files_removed: u64,
    pub audit_deleted: u64,
    pub sessions_deleted: u64,
    pub engagements_deleted: u64,
    pub cache_deleted: u64,
    pub backups_deleted: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupReport {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    pub schema_version: i64,
}

// ---------------------------------------------------------- helpers

fn validation(msg: impl Into<String>) -> StorageError {
    StorageError::Validation(msg.into())
}

fn count(conn: &Connection, sql: &str) -> Result<u64, StorageError> {
    let n: i64 = conn.query_row(sql, [], |r| r.get(0))?;
    Ok(n as u64)
}

fn audit(
    conn: &Connection,
    event_type: &str,
    detail: serde_json::Value,
) -> Result<(), StorageError> {
    insert_audit_conn(
        conn,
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

/// Days-from-civil (Howard Hinnant's algorithm); no date dependency.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 1460) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn parse_date_part(rfc3339: &str) -> Option<i64> {
    let date = rfc3339.get(..10)?;
    let mut it = date.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    Some(days_from_civil(y, m, d))
}

/// RFC 3339 timestamp `days` before `now` (same time-of-day).
pub fn cutoff_rfc3339(now: &str, days: u64) -> String {
    let Some(day) = parse_date_part(now) else {
        return now.to_string();
    };
    let (y, m, d) = civil_from_days(day - days as i64);
    let time = now.get(10..).unwrap_or("T00:00:00Z");
    format!("{y:04}-{m:02}-{d:02}{time}")
}

fn age_days(now: &str, then: &str) -> f64 {
    match (parse_date_part(now), parse_date_part(then)) {
        (Some(a), Some(b)) => (a - b).max(0) as f64,
        _ => 0.0,
    }
}

// ---------------------------------------------- fingerprint (§5.2)

fn percent_decode_unreserved(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
            && (v.is_ascii_alphanumeric() || matches!(v, b'-' | b'.' | b'_' | b'~'))
        {
            out.push(v as char);
            i += 3;
        } else {
            // Copy one UTF-8 char verbatim.
            let ch_len = s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            out.push_str(&s[i..i + ch_len]);
            i += ch_len;
        }
    }
    out
}

/// Resolve `.`/`..`/duplicate-slash segments. Leading `..` that
/// cannot resolve is kept (relative paths stay distinguishable).
fn normalize_path(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut segs: Vec<String> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if segs.last().is_some_and(|s| s != "..") {
                    segs.pop();
                } else if !absolute {
                    segs.push("..".to_string());
                }
            }
            other => segs.push(percent_decode_unreserved(other)),
        }
    }
    let joined = segs.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

fn normalize_host_port(hostport: &str, scheme: Option<&str>) -> String {
    let hp = hostport.trim().to_ascii_lowercase();
    // IPv6 literal: [::1]:443
    if let Some(rest) = hp.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after.strip_prefix(':');
        let default = matches!(
            (scheme, port),
            (Some("http"), Some("80"))
                | (Some("https"), Some("443"))
                | (None, Some("80") | Some("443"))
        );
        return if port.is_none() || default {
            format!("[{host}]")
        } else {
            format!("[{host}]:{}", port.unwrap_or(""))
        };
    }
    let (host, port) = match hp.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), Some(p.to_string()))
        }
        _ => (hp.clone(), None),
    };
    let host = host.trim_end_matches('.').to_string();
    let default = matches!(
        (scheme, port.as_deref()),
        (Some("http"), Some("80"))
            | (Some("https"), Some("443"))
            | (None, Some("80") | Some("443"))
    );
    match port {
        Some(p) if !default => format!("{host}:{p}"),
        _ => host,
    }
}

/// Normalize an asset for fingerprinting (plan §5.2): lowercase
/// host, default ports and trailing dot stripped, userinfo dropped,
/// path segments resolved, unreserved percent-escapes decoded,
/// repo-relative file paths kept case-sensitive.
pub fn normalize_asset(asset: &str) -> String {
    let a = asset.trim().replace('\\', "/");
    if let Some((scheme, rest)) = a.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        let rest = rest.split('#').next().unwrap_or("");
        let (authority, path_query) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let host = normalize_host_port(authority, Some(&scheme));
        let (path, query) = match path_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_query, None),
        };
        let mut out = format!("{scheme}://{host}{}", normalize_path(path));
        if out.ends_with('/') && normalize_path(path) == "/" {
            out.pop();
        }
        if let Some(q) = query
            && !q.is_empty()
        {
            out.push('?');
            out.push_str(&percent_decode_unreserved(q));
        }
        return out;
    }
    // Host[/path] or file path. A first segment that looks like a
    // host (contains a dot, is localhost, or carries a port) is
    // lowercased; file paths keep their case.
    let a = a.split('#').next().unwrap_or("");
    let (first, rest) = match a.find('/') {
        Some(i) => (&a[..i], &a[i..]),
        None => (a, ""),
    };
    let host_like = first.starts_with('[')
        || first.eq_ignore_ascii_case("localhost")
        || (first.contains('.')
            && first
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            && first
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')));
    if host_like && !first.is_empty() {
        format!(
            "{}{}",
            normalize_host_port(first, None),
            normalize_path(rest)
        )
    } else {
        normalize_path(a)
    }
}

/// Normalize a finding title to its fingerprint key: lowercase,
/// punctuation/space folded, volatile numbers and id-like tokens
/// stripped (plan §5.2).
pub fn normalize_title_key(title: &str) -> String {
    let mut tokens: Vec<String> = Vec::new();
    for raw in title
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
    {
        if raw.is_empty() {
            continue;
        }
        let all_digits = raw.chars().all(|c| c.is_ascii_digit());
        let id_like = raw.len() >= 8
            && raw.chars().all(|c| c.is_ascii_hexdigit())
            && raw.chars().any(|c| c.is_ascii_digit());
        if all_digits || id_like {
            continue;
        }
        tokens.push(raw.to_string());
    }
    tokens.join(" ")
}

pub fn normalize_rule_id(rule: &str) -> String {
    rule.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c == ' ' || c == '_' { '-' } else { c })
        .collect()
}

/// fingerprint/v1 (plan §5.2). Changing normalization later is a
/// migration with re-fingerprinting, never a silent change.
pub fn finding_fingerprint(
    source_class: &str,
    rule_id: Option<&str>,
    asset: &str,
    title: &str,
) -> String {
    sha256_hex(
        format!(
            "fingerprint/v1|{}|{}|{}|{}",
            source_class.trim().to_ascii_lowercase(),
            rule_id.map(normalize_rule_id).unwrap_or_default(),
            normalize_asset(asset),
            normalize_title_key(title)
        )
        .as_bytes(),
    )
}

fn severity_rank(s: &str) -> Option<i64> {
    match s {
        "info" => Some(0),
        "low" => Some(1),
        "medium" => Some(2),
        "high" => Some(3),
        "critical" => Some(4),
        _ => None,
    }
}

fn confidence_rank(s: &str) -> Option<i64> {
    match s {
        "low" => Some(0),
        "medium" => Some(1),
        "high" => Some(2),
        _ => None,
    }
}

const FINDING_STATUSES: &[&str] = &[
    "candidate",
    "unverified",
    "validated",
    "reported",
    "resolved",
    "rejected-false-positive",
];

fn legal_transition(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        (
            "candidate",
            "unverified" | "validated" | "rejected-false-positive"
        ) | ("unverified", "validated" | "rejected-false-positive")
            | ("validated", "reported" | "rejected-false-positive")
            | ("reported", "resolved")
    )
}

// ------------------------------------------------- secret rejection

/// True when `text` carries a secret-shaped pattern (plan §6.2).
/// Memory writes reject on this; the check runs on the original
/// text so redaction cannot launder a secret into memory.
fn at_word_boundary(text: &str, pos: usize) -> bool {
    pos == 0
        || !text[..pos]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Placeholder values that carry no secret: redaction markers
/// (including Markdown-escaped `\[REDACTED\]` as rendered into
/// reports), env references, examples, and masks.
fn is_placeholder_value(raw: &str) -> bool {
    let unescaped: String = raw.chars().filter(|c| *c != '\\').collect();
    let value = unescaped
        .trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}'))
        .trim_start_matches(['"', '\'']);
    value.starts_with('[')
        || value.starts_with('<')
        || value.starts_with("${")
        || value.eq_ignore_ascii_case("example")
        || value.eq_ignore_ascii_case("redacted")
        || value.eq_ignore_ascii_case("[redacted]")
        || value.eq_ignore_ascii_case("<redacted>")
        || (!value.is_empty() && value.chars().all(|c| c == '*' || c == 'x'))
}

pub fn contains_secret_pattern(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("private key-----") {
        return true;
    }
    for prefix in [
        "sk-proj-",
        "sk-ant-",
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "akia",
        "aiza",
    ] {
        let mut idx = 0;
        while let Some(pos) = lower[idx..].find(prefix) {
            let start = idx + pos;
            let after = &lower[start + prefix.len()..];
            let take = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .count();
            // Word boundary: "task-…" / "risk-…" contain "sk-"
            // but are not provider keys.
            if at_word_boundary(&lower, start) && take >= 8 {
                return true;
            }
            idx = start + prefix.len();
        }
    }
    // bearer <token>
    let mut idx = 0;
    while let Some(pos) = lower[idx..].find("bearer ") {
        let after = &lower[idx + pos + 7..];
        let token: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        if token.len() >= 8 && !is_placeholder_value(&token) {
            return true;
        }
        idx += pos + 7;
    }
    // key=value / key: value assignments with secret-ish key names.
    for key in [
        "api_key",
        "apikey",
        "api-key",
        "password",
        "passwd",
        "secret",
        "access_token",
        "auth_token",
        "private_key",
        "client_secret",
    ] {
        let mut idx = 0;
        while let Some(pos) = lower[idx..].find(key) {
            let after = lower[idx + pos + key.len()..].trim_start();
            if let Some(rest) = after.strip_prefix('=').or_else(|| after.strip_prefix(':')) {
                let value = rest.trim_start().trim_matches(|c| c == '"' || c == '\'');
                let take: String = value
                    .chars()
                    .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
                    .collect();
                if take.len() >= 8 && !is_placeholder_value(&take) {
                    return true;
                }
            }
            idx += pos + key.len();
        }
    }
    false
}

// ------------------------------------------------------ retrieval

const STOPWORDS: &[&str] = &[
    // EN
    "the",
    "a",
    "an",
    "and",
    "or",
    "of",
    "to",
    "in",
    "on",
    "for",
    "with",
    "is",
    "are",
    "was",
    "be",
    "this",
    "that",
    "it",
    "as",
    "at",
    "by",
    "from",
    "not",
    "no",
    "yes",
    "do",
    "does",
    "what",
    "which",
    "how",
    "when",
    "where",
    "who",
    "can",
    "should",
    "would",
    "about",
    "into",
    // ID
    "yang",
    "dan",
    "atau",
    "di",
    "ke",
    "dari",
    "untuk",
    "dengan",
    "adalah",
    "ini",
    "itu",
    "tidak",
    "ada",
    "pada",
    "juga",
    "akan",
    "sudah",
    "belum",
    "bisa",
    "apa",
    "bagaimana",
    "kapan",
    "dimana",
    "siapa",
    "tolong",
    "coba",
    "saya",
    "kamu",
    "kita",
    "mereka",
    "dia",
    "nya",
    "lah",
    "kah",
    "pun",
    "per",
    "antara",
    "tentang",
    "seperti",
    "karena",
    "jika",
    "maka",
    "tetapi",
    "namun",
    "agar",
    "supaya",
    "oleh",
    "sebagai",
    "dalam",
    "luar",
];

fn tokenize(text: &str) -> HashSet<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 2 && !STOPWORDS.contains(t))
        .map(|t| t.to_string())
        .collect()
}

// --------------------------------------------------------- projects

const SESSION_SELECT: &str = "SELECT s.id, s.created_at, s.updated_at, s.mode, s.autonomy,
        s.status, s.scope_hash, s.project_id, s.title, s.transcript_mode, s.archived,
        (SELECT COUNT(*) FROM tasks t WHERE t.session_id = s.id),
        (SELECT COUNT(DISTINCT o.finding_id) FROM finding_observations o
          WHERE o.session_id = s.id),
        COALESCE((SELECT SUM(u.input_tokens) FROM usage_records u
          WHERE u.session_id = s.id), 0),
        COALESCE((SELECT SUM(u.output_tokens) FROM usage_records u
          WHERE u.session_id = s.id), 0)
 FROM sessions s";

fn session_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRow> {
    Ok(SessionRow {
        id: row.get(0)?,
        created_at: row.get(1)?,
        updated_at: row.get(2)?,
        mode: row.get(3)?,
        autonomy: row.get(4)?,
        status: row.get(5)?,
        scope_hash: row.get(6)?,
        project_id: row.get(7)?,
        title: row.get(8)?,
        transcript_mode: row.get(9)?,
        archived: row.get::<_, i64>(10)? != 0,
        task_count: row.get::<_, i64>(11)? as u64,
        findings_count: row.get::<_, i64>(12)? as u64,
        input_tokens: row.get::<_, i64>(13)? as u64,
        output_tokens: row.get::<_, i64>(14)? as u64,
    })
}

fn project_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProjectRow> {
    Ok(ProjectRow {
        id: row.get(0)?,
        key_hash: row.get(1)?,
        kind: row.get(2)?,
        name: row.get(3)?,
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

impl Store {
    /// Resolve an exact ID or unique prefix within a whitelisted
    /// table (operator prefix addressing, plan §9).
    pub fn resolve_id(&self, table: &str, prefix: &str) -> Result<String, StorageError> {
        if !matches!(
            table,
            "sessions" | "tasks" | "projects" | "findings" | "memory_items" | "evidence"
        ) {
            return Err(validation(format!("resolve_id: unknown table {table}")));
        }
        let exact: Option<String> = self
            .conn
            .query_row(
                &format!("SELECT id FROM {table} WHERE id = ?1"),
                params![prefix],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = exact {
            return Ok(id);
        }
        let escaped = prefix
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let mut stmt = self.conn.prepare(&format!(
            "SELECT id FROM {table} WHERE id LIKE ?1 ESCAPE '\\' ORDER BY id LIMIT 3"
        ))?;
        let rows = stmt.query_map(params![format!("{escaped}%")], |r| r.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for r in rows {
            ids.push(r?);
        }
        match ids.len() {
            1 => Ok(ids.remove(0)),
            0 => Err(StorageError::NotFound(format!("{table} id {prefix}"))),
            _ => Err(StorageError::Ambiguous(format!(
                "{table} prefix {prefix} matches {}",
                ids.join(", ")
            ))),
        }
    }

    /// Upsert a project by key hash (D6-18). The key itself (scope
    /// path/content, audit root) is never stored — hash only.
    pub fn ensure_project(
        &self,
        key_hash: &str,
        kind: &str,
        name: Option<&str>,
    ) -> Result<ProjectRow, StorageError> {
        if !matches!(kind, "scope" | "audit-root" | "manual") {
            return Err(validation(format!(
                "project kind must be scope|audit-root|manual, got {kind}"
            )));
        }
        if key_hash.trim().is_empty() {
            return Err(validation("project key_hash must not be empty"));
        }
        let now = rustysec_core::now_rfc3339();
        self.conn.execute(
            "INSERT INTO projects(id, key_hash, kind, name, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT(key_hash) DO UPDATE SET
                 name = COALESCE(excluded.name, projects.name),
                 updated_at = CASE WHEN excluded.name IS NOT NULL
                                   THEN excluded.updated_at
                                   ELSE projects.updated_at END",
            params![rustysec_core::new_id("proj"), key_hash, kind, name, now],
        )?;
        let row = self.conn.query_row(
            "SELECT id, key_hash, kind, name, created_at, updated_at
             FROM projects WHERE key_hash = ?1",
            params![key_hash],
            project_from_row,
        )?;
        Ok(row)
    }

    pub fn get_project(&self, id_or_prefix: &str) -> Result<ProjectRow, StorageError> {
        let id = self.resolve_id("projects", id_or_prefix)?;
        Ok(self.conn.query_row(
            "SELECT id, key_hash, kind, name, created_at, updated_at
             FROM projects WHERE id = ?1",
            params![id],
            project_from_row,
        )?)
    }

    pub fn list_projects(&self) -> Result<Vec<ProjectRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, key_hash, kind, name, created_at, updated_at
             FROM projects ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map([], project_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn rename_project(
        &self,
        id_or_prefix: &str,
        name: Option<&str>,
    ) -> Result<ProjectRow, StorageError> {
        let id = self.resolve_id("projects", id_or_prefix)?;
        self.conn.execute(
            "UPDATE projects SET name = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, name, rustysec_core::now_rfc3339()],
        )?;
        self.get_project(&id)
    }

    // ----------------------------------------------------- sessions

    pub fn get_session(&self, id_or_prefix: &str) -> Result<SessionRow, StorageError> {
        let id = self.resolve_id("sessions", id_or_prefix)?;
        Ok(self.conn.query_row(
            &format!("{SESSION_SELECT} WHERE s.id = ?1"),
            params![id],
            session_from_row,
        )?)
    }

    pub fn list_sessions(
        &self,
        include_archived: bool,
        project_id: Option<&str>,
        limit: u64,
    ) -> Result<Vec<SessionRow>, StorageError> {
        let limit = limit.clamp(1, 1000) as i64;
        let sql = format!(
            "{SESSION_SELECT}
             WHERE (?1 = 1 OR s.archived = 0)
               AND (?2 IS NULL OR s.project_id = ?2)
             ORDER BY s.updated_at DESC, s.id DESC LIMIT ?3"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            params![include_archived as i64, project_id, limit],
            session_from_row,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn rename_session(
        &self,
        id_or_prefix: &str,
        title: Option<&str>,
    ) -> Result<SessionRow, StorageError> {
        let id = self.resolve_id("sessions", id_or_prefix)?;
        // Titles are display-only and redacted before persist (§4.1).
        let title = title.map(|t| {
            rustysec_core::redact::redact(t)
                .chars()
                .take(200)
                .collect::<String>()
        });
        self.conn.execute(
            "UPDATE sessions SET title = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, title, rustysec_core::now_rfc3339()],
        )?;
        self.get_session(&id)
    }

    pub fn set_session_archived(
        &self,
        id_or_prefix: &str,
        archived: bool,
    ) -> Result<SessionRow, StorageError> {
        let id = self.resolve_id("sessions", id_or_prefix)?;
        self.conn.execute(
            "UPDATE sessions SET archived = ?2,
                 status = CASE WHEN ?2 = 1 THEN 'archived'
                               WHEN status = 'archived' THEN 'idle'
                               ELSE status END,
                 updated_at = ?3
             WHERE id = ?1",
            params![id, archived as i64, rustysec_core::now_rfc3339()],
        )?;
        self.get_session(&id)
    }

    pub fn set_session_transcript_mode(
        &self,
        id_or_prefix: &str,
        mode: &str,
    ) -> Result<SessionRow, StorageError> {
        if !matches!(mode, "summary" | "full" | "off") {
            return Err(validation(format!(
                "transcript_mode must be summary|full|off, got {mode}"
            )));
        }
        let id = self.resolve_id("sessions", id_or_prefix)?;
        self.conn.execute(
            "UPDATE sessions SET transcript_mode = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, mode, rustysec_core::now_rfc3339()],
        )?;
        self.get_session(&id)
    }

    pub fn set_session_project(
        &self,
        id_or_prefix: &str,
        project_id: Option<&str>,
    ) -> Result<SessionRow, StorageError> {
        let id = self.resolve_id("sessions", id_or_prefix)?;
        self.conn.execute(
            "UPDATE sessions SET project_id = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, project_id, rustysec_core::now_rfc3339()],
        )?;
        self.get_session(&id)
    }

    /// Evidence rows owned by a session (export manifest, plan §4.5).
    pub fn session_evidence(
        &self,
        session_id: &str,
    ) -> Result<Vec<crate::EvidenceRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, tool_execution_id, kind, path, sha256,
                    size_bytes, truncated, contains_secret_patterns, created_at
             FROM evidence WHERE session_id = ?1 ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            Ok(crate::EvidenceRow {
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
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn session_tasks(&self, session_id: &str) -> Result<Vec<TaskRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, created_at, status, termination_reason,
                    agent_id, prompt_redacted, final_summary_redacted,
                    started_at, finished_at
             FROM tasks WHERE session_id = ?1 ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            Ok(TaskRow {
                id: row.get(0)?,
                session_id: row.get(1)?,
                created_at: row.get(2)?,
                status: row.get(3)?,
                termination_reason: row.get(4)?,
                agent_id: row.get(5)?,
                prompt_redacted: row.get(6)?,
                final_summary_redacted: row.get(7)?,
                started_at: row.get(8)?,
                finished_at: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Delete a session per plan §8.5: session/task/usage/tool/
    /// approval rows, WM snapshot, summaries, and evidence files+rows
    /// are removed; findings are kept with observation session links
    /// nulled (unless `with_findings`), memory provenance is nulled,
    /// and audit events — including the chained deletion record —
    /// survive. Evidence files are removed before their rows.
    pub fn delete_session(
        &self,
        id_or_prefix: &str,
        with_findings: bool,
    ) -> Result<DeleteReport, StorageError> {
        let id = self.resolve_id("sessions", id_or_prefix)?;
        let mut report = DeleteReport {
            session_id: id.clone(),
            ..Default::default()
        };
        // Evidence files first (file-then-row, plan §7.3).
        let mut stmt = self
            .conn
            .prepare("SELECT id, path FROM evidence WHERE session_id = ?1")?;
        let ev_rows = stmt.query_map(params![id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut evidence = Vec::new();
        for r in ev_rows {
            evidence.push(r?);
        }
        drop(stmt);
        for (_, rel) in &evidence {
            if std::fs::remove_file(self.data_dir().join(rel)).is_ok() {
                report.evidence_files_removed += 1;
            }
        }
        report.evidence_rows = evidence.len() as u64;

        let tx = self.conn.unchecked_transaction()?;
        let finding_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT finding_id FROM finding_observations
                 WHERE session_id = ?1",
            )?;
            let rows = stmt.query_map(params![id], |r| r.get::<_, String>(0))?;
            let mut v = Vec::new();
            for r in rows {
                v.push(r?);
            }
            v
        };
        if with_findings {
            for fid in &finding_ids {
                tx.execute(
                    "DELETE FROM finding_evidence WHERE finding_id = ?1",
                    params![fid],
                )?;
                tx.execute(
                    "DELETE FROM finding_observations WHERE finding_id = ?1",
                    params![fid],
                )?;
                report.findings_deleted +=
                    tx.execute("DELETE FROM findings WHERE id = ?1", params![fid])? as u64;
            }
        } else {
            report.findings_kept = finding_ids.len() as u64;
            tx.execute(
                "UPDATE finding_observations SET session_id = NULL, task_id = NULL
                 WHERE session_id = ?1",
                params![id],
            )?;
        }
        report.memory_provenance_nulled = tx.execute(
            "UPDATE memory_items SET source_session_id = NULL
             WHERE source_session_id = ?1",
            params![id],
        )? as u64;
        tx.execute(
            "DELETE FROM session_state WHERE session_id = ?1",
            params![id],
        )?;
        tx.execute(
            "DELETE FROM task_summaries WHERE session_id = ?1",
            params![id],
        )?;
        report.tool_executions = tx.execute(
            "DELETE FROM tool_executions WHERE session_id = ?1",
            params![id],
        )? as u64;
        report.approvals =
            tx.execute("DELETE FROM approvals WHERE session_id = ?1", params![id])? as u64;
        tx.execute("DELETE FROM evidence WHERE session_id = ?1", params![id])?;
        report.usage_records = tx.execute(
            "DELETE FROM usage_records WHERE session_id = ?1",
            params![id],
        )? as u64;
        report.tasks = tx.execute("DELETE FROM tasks WHERE session_id = ?1", params![id])? as u64;
        tx.execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
        // Deletion record survives: session_id NULL, deleted id in
        // detail (IDs/counts only, never deleted content, §8.5).
        audit(
            &tx,
            "session_deleted",
            serde_json::json!({
                "deleted_session_id": id,
                "tasks": report.tasks,
                "evidence_rows": report.evidence_rows,
                "findings_kept": report.findings_kept,
                "findings_deleted": report.findings_deleted,
            }),
        )?;
        tx.commit()?;
        Ok(report)
    }

    // ------------------------------------------- state + summaries

    /// Persist the working-memory snapshot (plan §4.3). The schema
    /// version is read from the JSON `schema_version` field when
    /// present, else `working-memory/v1`.
    pub fn save_session_state(
        &self,
        session_id: &str,
        working_memory_json: &str,
    ) -> Result<(), StorageError> {
        let value: serde_json::Value = serde_json::from_str(working_memory_json)
            .map_err(|e| validation(format!("working memory is not valid JSON: {e}")))?;
        let schema = value
            .get("schema_version")
            .and_then(|v| v.as_str())
            .unwrap_or("working-memory/v1")
            .to_string();
        let now = rustysec_core::now_rfc3339();
        self.conn.execute(
            "INSERT INTO session_state(session_id, schema_version,
                    working_memory_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(session_id) DO UPDATE SET
                 schema_version = excluded.schema_version,
                 working_memory_json = excluded.working_memory_json,
                 updated_at = excluded.updated_at",
            params![session_id, schema, working_memory_json, now],
        )?;
        self.conn.execute(
            "UPDATE sessions SET updated_at = ?2 WHERE id = ?1",
            params![session_id, now],
        )?;
        Ok(())
    }

    pub fn load_session_state(
        &self,
        session_id: &str,
    ) -> Result<Option<SessionStateRow>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT session_id, schema_version, working_memory_json, updated_at
                 FROM session_state WHERE session_id = ?1",
                params![session_id],
                |row| {
                    Ok(SessionStateRow {
                        session_id: row.get(0)?,
                        schema_version: row.get(1)?,
                        working_memory_json: row.get(2)?,
                        updated_at: row.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    /// Persist a task summary plus the task's redacted prompt/final
    /// summary and timestamps in one transaction (plan §4.3).
    /// Prompt/final text is redacted here regardless of caller;
    /// length policy (summary cap vs full vs off) is the caller's
    /// transcript-mode decision (D6-2) — pass `None` for `off`.
    #[allow(clippy::too_many_arguments)]
    pub fn save_task_summary(
        &self,
        task_id: &str,
        session_id: &str,
        summary_json: &str,
        prompt: Option<&str>,
        final_summary: Option<&str>,
        started_at: Option<&str>,
        finished_at: Option<&str>,
    ) -> Result<(), StorageError> {
        serde_json::from_str::<serde_json::Value>(summary_json)
            .map_err(|e| validation(format!("task summary is not valid JSON: {e}")))?;
        let prompt = prompt.map(rustysec_core::redact::redact);
        let final_summary = final_summary.map(rustysec_core::redact::redact);
        let now = rustysec_core::now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO task_summaries(task_id, session_id, summary_json, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(task_id) DO UPDATE SET
                 summary_json = excluded.summary_json,
                 created_at = excluded.created_at",
            params![task_id, session_id, summary_json, now],
        )?;
        tx.execute(
            "UPDATE tasks SET
                 prompt_redacted = COALESCE(?2, prompt_redacted),
                 final_summary_redacted = COALESCE(?3, final_summary_redacted),
                 started_at = COALESCE(?4, started_at),
                 finished_at = COALESCE(?5, finished_at)
             WHERE id = ?1",
            params![task_id, prompt, final_summary, started_at, finished_at],
        )?;
        tx.execute(
            "UPDATE sessions SET updated_at = ?2 WHERE id = ?1",
            params![session_id, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Most recent `limit` summaries, oldest-first (resume payload).
    pub fn list_task_summaries(
        &self,
        session_id: &str,
        limit: u64,
    ) -> Result<Vec<TaskSummaryRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT task_id, session_id, summary_json, created_at
             FROM task_summaries WHERE session_id = ?1
             ORDER BY created_at DESC, task_id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![session_id, limit.clamp(1, 1000) as i64], |row| {
            Ok(TaskSummaryRow {
                task_id: row.get(0)?,
                session_id: row.get(1)?,
                summary_json: row.get(2)?,
                created_at: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out.reverse();
        Ok(out)
    }

    // ------------------------------------------------- audit verify

    /// Recompute the audit hash chain (plan §8.3). Detects edited,
    /// deleted, and reordered chained rows; reports the pre-0004
    /// boundary and accepts a prune re-anchor (`audit_pruned` detail
    /// carrying the last pruned hash) as the first link.
    pub fn audit_verify(&self) -> Result<AuditVerifyReport, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, task_id, event_type, detail_redacted_json,
                    created_at, prev_hash, event_hash
             FROM audit_events ORDER BY rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                AuditEventRow {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    task_id: row.get(2)?,
                    event_type: row.get(3)?,
                    detail_redacted_json: row.get(4)?,
                    created_at: row.get(5)?,
                },
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
            ))
        })?;
        let mut events = Vec::new();
        for r in rows {
            events.push(r?);
        }
        // Prune anchors recorded anywhere in the surviving chain.
        let mut anchors: HashSet<String> = HashSet::new();
        anchors.insert(AUDIT_GENESIS.to_string());
        for (row, _, _) in &events {
            if row.event_type == "audit_pruned"
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&row.detail_redacted_json)
                && let Some(h) = v.get("last_pruned_hash").and_then(|h| h.as_str())
            {
                anchors.insert(h.to_string());
            }
        }
        let total = events.len() as u64;
        let mut pre_chain = 0u64;
        let mut chained = 0u64;
        let mut expected_prev: Option<String> = None;
        let mut first_break: Option<String> = None;
        for (row, prev, hash) in &events {
            let (Some(prev), Some(hash)) = (prev, hash) else {
                pre_chain += 1;
                if chained > 0 && first_break.is_none() {
                    first_break = Some(format!(
                        "event {} is unchained after chained events began",
                        row.id
                    ));
                }
                continue;
            };
            chained += 1;
            if first_break.is_none() {
                match &expected_prev {
                    None if !anchors.contains(prev) => {
                        first_break = Some(format!(
                            "event {} prev_hash {prev} is not genesis or a prune anchor",
                            row.id
                        ));
                    }
                    Some(expected) if expected != prev => {
                        first_break = Some(format!(
                            "event {} prev_hash {prev} != previous event_hash {expected} \
                             (row deleted or reordered)",
                            row.id
                        ));
                    }
                    _ => {}
                }
                if first_break.is_none() && audit_event_hash(prev, row) != *hash {
                    first_break = Some(format!("event {} hash mismatch (row edited)", row.id));
                }
            }
            expected_prev = Some(hash.clone());
        }
        Ok(AuditVerifyReport {
            ok: first_break.is_none(),
            events: total,
            chained,
            pre_chain,
            first_break,
        })
    }
}

// --------------------------------------------------------- findings

const FINDING_SELECT: &str = "SELECT id, fingerprint, fingerprint_version, project_id,
        source_class, rule_id, title, severity, confidence, status, asset,
        cvss_vector, cvss_score, detail_json, first_seen_at, last_seen_at,
        seen_count, regressed_at, created_at, updated_at
 FROM findings";

fn finding_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FindingRow> {
    Ok(FindingRow {
        id: row.get(0)?,
        fingerprint: row.get(1)?,
        fingerprint_version: row.get(2)?,
        project_id: row.get(3)?,
        source_class: row.get(4)?,
        rule_id: row.get(5)?,
        title: row.get(6)?,
        severity: row.get(7)?,
        confidence: row.get(8)?,
        status: row.get(9)?,
        asset: row.get(10)?,
        cvss_vector: row.get(11)?,
        cvss_score: row.get(12)?,
        detail_json: row.get(13)?,
        first_seen_at: row.get(14)?,
        last_seen_at: row.get(15)?,
        seen_count: row.get::<_, i64>(16)? as u64,
        regressed_at: row.get(17)?,
        created_at: row.get(18)?,
        updated_at: row.get(19)?,
        evidence_ids: Vec::new(),
    })
}

impl Store {
    fn finding_evidence_ids(
        &self,
        conn: &Connection,
        finding_id: &str,
    ) -> Result<Vec<String>, StorageError> {
        let mut stmt = conn.prepare(
            "SELECT evidence_id FROM finding_evidence
             WHERE finding_id = ?1 ORDER BY linked_at, evidence_id",
        )?;
        let rows = stmt.query_map(params![finding_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn finding_by_id_conn(
        &self,
        conn: &Connection,
        id: &str,
    ) -> Result<Option<FindingRow>, StorageError> {
        let row = conn
            .query_row(
                &format!("{FINDING_SELECT} WHERE id = ?1"),
                params![id],
                finding_from_row,
            )
            .optional()?;
        match row {
            Some(mut f) => {
                f.evidence_ids = self.finding_evidence_ids(conn, &f.id)?;
                Ok(Some(f))
            }
            None => Ok(None),
        }
    }

    pub fn get_finding(&self, id_or_prefix: &str) -> Result<FindingRow, StorageError> {
        let id = self.resolve_id("findings", id_or_prefix)?;
        self.finding_by_id_conn(&self.conn, &id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {id}")))
    }

    pub fn finding_observations(
        &self,
        id_or_prefix: &str,
    ) -> Result<Vec<FindingObservationRow>, StorageError> {
        let id = self.resolve_id("findings", id_or_prefix)?;
        let mut stmt = self.conn.prepare(
            "SELECT id, finding_id, session_id, task_id, tool_execution_id,
                    severity, observed_at
             FROM finding_observations WHERE finding_id = ?1
             ORDER BY observed_at, id",
        )?;
        let rows = stmt.query_map(params![id], |row| {
            Ok(FindingObservationRow {
                id: row.get(0)?,
                finding_id: row.get(1)?,
                session_id: row.get(2)?,
                task_id: row.get(3)?,
                tool_execution_id: row.get(4)?,
                severity: row.get(5)?,
                observed_at: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Upsert a finding by fingerprint (plan §5.2). Returns the row
    /// and whether it is new. Re-observation bumps `seen_count`,
    /// appends an observation, unions evidence links, takes max
    /// severity/confidence (audit-logged on change), sets
    /// `regressed_at` when a resolved finding reappears, and never
    /// auto-changes status.
    pub fn upsert_finding(&self, input: &FindingInput) -> Result<(FindingRow, bool), StorageError> {
        let severity = input.severity.to_ascii_lowercase();
        let confidence = input.confidence.to_ascii_lowercase();
        if severity_rank(&severity).is_none() {
            return Err(validation(format!(
                "severity must be info|low|medium|high|critical, got {}",
                input.severity
            )));
        }
        if confidence_rank(&confidence).is_none() {
            return Err(validation(format!(
                "confidence must be low|medium|high, got {}",
                input.confidence
            )));
        }
        if !FINDING_STATUSES.contains(&input.status.as_str()) {
            return Err(validation(format!(
                "status must be one of {}, got {}",
                FINDING_STATUSES.join("|"),
                input.status
            )));
        }
        // DH-10: a new finding can never be born validated/reported/
        // resolved — promotion requires bound proof (existing rows
        // keep their status on re-observation regardless).
        if !matches!(input.status.as_str(), "candidate" | "unverified") {
            return Err(validation(format!(
                "initial finding status must be candidate|unverified, got {}; promotion to validated requires bound proof (DH-10)",
                input.status
            )));
        }
        if input.title.trim().is_empty() || input.asset.trim().is_empty() {
            return Err(validation("finding title and asset must not be empty"));
        }
        let source = input.source_class.trim().to_ascii_lowercase();
        let title = rustysec_core::redact::redact(input.title.trim());
        let asset = normalize_asset(&input.asset);
        let fingerprint = finding_fingerprint(
            &source,
            input.rule_id.as_deref(),
            &input.asset,
            &input.title,
        );
        let observed = input
            .observed_at
            .clone()
            .unwrap_or_else(rustysec_core::now_rfc3339);
        // Detail: redact, parse, overlay later; non-object JSON is
        // wrapped so detail_json is always an object.
        let redacted_detail = rustysec_core::redact::redact(&input.detail_json);
        let mut detail: serde_json::Map<String, serde_json::Value> =
            match serde_json::from_str::<serde_json::Value>(&redacted_detail) {
                Ok(serde_json::Value::Object(map)) => map,
                Ok(other) => {
                    let mut m = serde_json::Map::new();
                    m.insert("detail".into(), other);
                    m
                }
                Err(_) => {
                    let mut m = serde_json::Map::new();
                    m.insert(
                        "detail_redacted".into(),
                        serde_json::Value::String(redacted_detail),
                    );
                    m
                }
            };

        let tx = self.conn.unchecked_transaction()?;
        let existing = tx
            .query_row(
                &format!("{FINDING_SELECT} WHERE fingerprint = ?1"),
                params![fingerprint],
                finding_from_row,
            )
            .optional()?;
        let (finding_id, is_new) = match &existing {
            None => {
                let id = rustysec_core::new_id("find");
                sync_detail(
                    &mut detail,
                    &id,
                    &input.status,
                    &severity,
                    &confidence,
                    &title,
                    &asset,
                    &source,
                    input.rule_id.as_deref(),
                );
                tx.execute(
                    "INSERT INTO findings(id, fingerprint, fingerprint_version,
                        project_id, source_class, rule_id, title, severity,
                        confidence, status, asset, cvss_vector, cvss_score,
                        detail_json, first_seen_at, last_seen_at, seen_count,
                        regressed_at, created_at, updated_at)
                     VALUES (?1,?2,'fingerprint/v1',?3,?4,?5,?6,?7,?8,?9,?10,
                             ?11,?12,?13,?14,?14,1,NULL,?14,?14)",
                    params![
                        id,
                        fingerprint,
                        input.project_id,
                        source,
                        input.rule_id,
                        title,
                        severity,
                        confidence,
                        input.status,
                        asset,
                        input.cvss_vector,
                        input.cvss_score,
                        serde_json::Value::Object(detail).to_string(),
                        observed
                    ],
                )?;
                (id, true)
            }
            Some(old) => {
                let new_severity = if severity_rank(&severity) > severity_rank(&old.severity) {
                    severity.clone()
                } else {
                    old.severity.clone()
                };
                let new_confidence =
                    if confidence_rank(&confidence) > confidence_rank(&old.confidence) {
                        confidence.clone()
                    } else {
                        old.confidence.clone()
                    };
                // Merge detail: existing keys, overlaid by the new
                // observation, then row fields re-synced.
                let mut merged: serde_json::Map<String, serde_json::Value> =
                    match serde_json::from_str::<serde_json::Value>(&old.detail_json) {
                        Ok(serde_json::Value::Object(map)) => map,
                        _ => serde_json::Map::new(),
                    };
                for (k, v) in detail {
                    merged.insert(k, v);
                }
                sync_detail(
                    &mut merged,
                    &old.id,
                    &old.status,
                    &new_severity,
                    &new_confidence,
                    &old.title,
                    &old.asset,
                    &old.source_class,
                    old.rule_id.as_deref(),
                );
                tx.execute(
                    "UPDATE findings SET
                         seen_count = seen_count + 1,
                         last_seen_at = ?2,
                         severity = ?3, confidence = ?4,
                         project_id = COALESCE(project_id, ?5),
                         cvss_vector = COALESCE(?6, cvss_vector),
                         cvss_score = COALESCE(?7, cvss_score),
                         regressed_at = CASE WHEN status = 'resolved'
                                             THEN ?2 ELSE regressed_at END,
                         detail_json = ?8, updated_at = ?2
                     WHERE id = ?1",
                    params![
                        old.id,
                        observed,
                        new_severity,
                        new_confidence,
                        input.project_id,
                        input.cvss_vector,
                        input.cvss_score,
                        serde_json::Value::Object(merged).to_string()
                    ],
                )?;
                if new_severity != old.severity || new_confidence != old.confidence {
                    audit(
                        &tx,
                        "finding_severity_changed",
                        serde_json::json!({
                            "finding_id": old.id,
                            "severity_from": old.severity,
                            "severity_to": new_severity,
                            "confidence_from": old.confidence,
                            "confidence_to": new_confidence,
                        }),
                    )?;
                }
                (old.id.clone(), false)
            }
        };
        tx.execute(
            "INSERT INTO finding_observations(id, finding_id, session_id,
                    task_id, tool_execution_id, severity, observed_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                rustysec_core::new_id("obs"),
                finding_id,
                input.session_id,
                input.task_id,
                input.tool_execution_id,
                severity,
                observed
            ],
        )?;
        if let Some(ev) = &input.evidence_id {
            tx.execute(
                "INSERT OR IGNORE INTO finding_evidence(finding_id, evidence_id, linked_at)
                 VALUES (?1, ?2, ?3)",
                params![finding_id, ev, observed],
            )?;
        }
        // Keep detail.evidence_ids in sync with the link table.
        let evidence_ids = self.finding_evidence_ids(&tx, &finding_id)?;
        let current = self
            .finding_by_id_conn(&tx, &finding_id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {finding_id}")))?;
        if let Ok(serde_json::Value::Object(mut map)) =
            serde_json::from_str::<serde_json::Value>(&current.detail_json)
        {
            map.insert(
                "evidence_ids".into(),
                serde_json::Value::Array(
                    evidence_ids
                        .iter()
                        .map(|e| serde_json::Value::String(e.clone()))
                        .collect(),
                ),
            );
            tx.execute(
                "UPDATE findings SET detail_json = ?2 WHERE id = ?1",
                params![finding_id, serde_json::Value::Object(map).to_string()],
            )?;
        }
        let row = self
            .finding_by_id_conn(&tx, &finding_id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {finding_id}")))?;
        tx.commit()?;
        Ok((row, is_new))
    }

    pub fn list_findings(&self, filter: &FindingFilter) -> Result<Vec<FindingRow>, StorageError> {
        let mut sql = format!("{FINDING_SELECT} WHERE 1=1");
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        for (clause, value) in [
            ("status =", &filter.status),
            ("severity =", &filter.severity),
            ("project_id =", &filter.project_id),
        ] {
            if let Some(v) = value {
                args.push(v.clone().into());
                sql.push_str(&format!(" AND {clause} ?{}", args.len()));
            }
        }
        if let Some(v) = &filter.session_id {
            args.push(v.clone().into());
            sql.push_str(&format!(
                " AND EXISTS (SELECT 1 FROM finding_observations o
                              WHERE o.finding_id = findings.id AND o.session_id = ?{})",
                args.len()
            ));
        }
        if let Some(v) = &filter.asset_contains {
            args.push(format!("%{}%", v.replace('%', "\\%")).into());
            sql.push_str(&format!(" AND asset LIKE ?{} ESCAPE '\\'", args.len()));
        }
        if let Some(v) = &filter.since {
            args.push(v.clone().into());
            sql.push_str(&format!(" AND last_seen_at >= ?{}", args.len()));
        }
        sql.push_str(
            " ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                        WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC,
                       last_seen_at DESC, id DESC LIMIT ?",
        );
        args.push((filter.limit.unwrap_or(100).clamp(1, 100_000) as i64).into());
        sql.push_str(&args.len().to_string());
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), finding_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            let mut f = r?;
            f.evidence_ids = self.finding_evidence_ids(&self.conn, &f.id)?;
            out.push(f);
        }
        Ok(out)
    }

    /// Status workflow (plan §5.3, D6-6). Illegal jumps are refused
    /// unless `force` with a reason; `validated` requires a bound
    /// proof row (DH-10: proxy proof with verbatim quote, or
    /// validation-engine evidence — `force` does not bypass proof);
    /// `reported`/`resolved` require ≥1 evidence link;
    /// false-positive requires notes. Every change is audit-logged.
    #[allow(clippy::too_many_arguments)]
    pub fn set_finding_status(
        &self,
        id_or_prefix: &str,
        status: &str,
        evidence_id: Option<&str>,
        notes: Option<&str>,
        force: bool,
        reason: Option<&str>,
    ) -> Result<FindingRow, StorageError> {
        if !FINDING_STATUSES.contains(&status) {
            return Err(validation(format!(
                "status must be one of {}, got {status}",
                FINDING_STATUSES.join("|")
            )));
        }
        let id = self.resolve_id("findings", id_or_prefix)?;
        let tx = self.conn.unchecked_transaction()?;
        let old = self
            .finding_by_id_conn(&tx, &id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {id}")))?;
        if old.status != status && !legal_transition(&old.status, status) {
            if !force {
                return Err(validation(format!(
                    "illegal finding status transition {} -> {status} \
                     (use force with a reason to override)",
                    old.status
                )));
            }
            if reason.is_none_or(|r| r.trim().is_empty()) {
                return Err(validation("forced status transition requires a reason"));
            }
        }
        if let Some(ev) = evidence_id {
            tx.execute(
                "INSERT OR IGNORE INTO finding_evidence(finding_id, evidence_id, linked_at)
                 VALUES (?1, ?2, ?3)",
                params![id, ev, rustysec_core::now_rfc3339()],
            )?;
        }
        let evidence_ids = self.finding_evidence_ids(&tx, &id)?;
        if status == "validated" && old.status != "validated" {
            let proof_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM proof WHERE finding_id = ?1",
                params![id],
                |r| r.get(0),
            )?;
            if proof_count == 0 {
                return Err(validation(
                    "status validated requires bound proof (DH-10): bind recorded request/response proof with `rustysec proof bind --finding <id> --capture <id> --quote <verbatim>` or run `rustysec findings validate <id>` for validation-engine evidence; model/operator opinion and bare evidence ids never promote"
                        .to_string(),
                ));
            }
        }
        if matches!(status, "validated" | "reported" | "resolved") && evidence_ids.is_empty() {
            return Err(validation(format!(
                "status {status} requires at least one linked evidence id"
            )));
        }
        let mut detail: serde_json::Map<String, serde_json::Value> =
            match serde_json::from_str::<serde_json::Value>(&old.detail_json) {
                Ok(serde_json::Value::Object(map)) => map,
                _ => serde_json::Map::new(),
            };
        if status == "rejected-false-positive" {
            let notes = notes
                .filter(|n| !n.trim().is_empty())
                .ok_or_else(|| validation("rejected-false-positive requires notes"))?;
            detail.insert(
                "false_positive_notes".into(),
                serde_json::Value::String(rustysec_core::redact::redact(notes)),
            );
        }
        sync_detail(
            &mut detail,
            &old.id,
            status,
            &old.severity,
            &old.confidence,
            &old.title,
            &old.asset,
            &old.source_class,
            old.rule_id.as_deref(),
        );
        detail.insert(
            "evidence_ids".into(),
            serde_json::Value::Array(
                evidence_ids
                    .iter()
                    .map(|e| serde_json::Value::String(e.clone()))
                    .collect(),
            ),
        );
        let now = rustysec_core::now_rfc3339();
        tx.execute(
            "UPDATE findings SET status = ?2, detail_json = ?3, updated_at = ?4,
                 regressed_at = CASE WHEN ?2 = 'unverified' THEN NULL
                                     ELSE regressed_at END
             WHERE id = ?1",
            params![
                id,
                status,
                serde_json::Value::Object(detail).to_string(),
                now
            ],
        )?;
        audit(
            &tx,
            "finding_status_changed",
            serde_json::json!({
                "finding_id": id,
                "from": old.status,
                "to": status,
                "force": force,
                "reason": reason.map(rustysec_core::redact::redact),
            }),
        )?;
        let row = self
            .finding_by_id_conn(&tx, &id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {id}")))?;
        tx.commit()?;
        Ok(row)
    }

    /// Record one validation-engine probe attempt (Phase 10 Wave
    /// C, DX-14): link the probe evidence, append the attempt to
    /// `detail.validation_attempts` (capped), and promote
    /// `candidate|unverified -> validated` only when `promote` is
    /// true (positive deterministic evidence; the caller computes
    /// the verdict in Rust, never from model opinion). A negative
    /// or inconclusive attempt never changes status and never
    /// auto-rejects as false-positive. A positive attempt against
    /// a `resolved` finding sets `regressed_at` and keeps the
    /// status for operator review; `validated|reported` keep
    /// their status. Audit-logged in the same transaction.
    pub fn record_validation(
        &self,
        id_or_prefix: &str,
        evidence_id: &str,
        attempt: &serde_json::Value,
        promote: bool,
    ) -> Result<FindingRow, StorageError> {
        let id = self.resolve_id("findings", id_or_prefix)?;
        let tx = self.conn.unchecked_transaction()?;
        let old = self
            .finding_by_id_conn(&tx, &id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {id}")))?;
        let now = rustysec_core::now_rfc3339();
        tx.execute(
            "INSERT OR IGNORE INTO finding_evidence(finding_id, evidence_id, linked_at)
             VALUES (?1, ?2, ?3)",
            params![id, evidence_id, now],
        )?;
        let evidence_ids = self.finding_evidence_ids(&tx, &id)?;
        let new_status = if promote && matches!(old.status.as_str(), "candidate" | "unverified") {
            "validated"
        } else {
            old.status.as_str()
        };
        let regressed = promote && old.status == "resolved";
        let mut detail: serde_json::Map<String, serde_json::Value> =
            match serde_json::from_str::<serde_json::Value>(&old.detail_json) {
                Ok(serde_json::Value::Object(map)) => map,
                _ => serde_json::Map::new(),
            };
        let mut attempts = detail
            .get("validation_attempts")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut attempt = attempt.clone();
        if let Some(obj) = attempt.as_object_mut() {
            obj.insert("evidence_id".into(), serde_json::json!(evidence_id));
            obj.insert("at".into(), serde_json::json!(now));
            obj.insert("status_from".into(), serde_json::json!(old.status));
            obj.insert("status_to".into(), serde_json::json!(new_status));
        }
        attempts.push(attempt.clone());
        // Cap history: newest 20 attempts.
        if attempts.len() > 20 {
            attempts.drain(..attempts.len() - 20);
        }
        detail.insert(
            "validation_attempts".into(),
            serde_json::Value::Array(attempts),
        );
        sync_detail(
            &mut detail,
            &old.id,
            new_status,
            &old.severity,
            &old.confidence,
            &old.title,
            &old.asset,
            &old.source_class,
            old.rule_id.as_deref(),
        );
        detail.insert(
            "evidence_ids".into(),
            serde_json::Value::Array(
                evidence_ids
                    .iter()
                    .map(|e| serde_json::Value::String(e.clone()))
                    .collect(),
            ),
        );
        tx.execute(
            "UPDATE findings SET status = ?2, detail_json = ?3, updated_at = ?4,
                 regressed_at = CASE WHEN ?5 THEN ?4 ELSE regressed_at END
             WHERE id = ?1",
            params![
                id,
                new_status,
                serde_json::Value::Object(detail).to_string(),
                now,
                regressed as i64
            ],
        )?;
        if promote {
            // DH-10: validation-engine evidence becomes a proof row
            // so every validated finding is proof-bound.
            let proof_id = rustysec_core::new_id("proof");
            tx.execute(
                "INSERT INTO proof(id, finding_id, engagement_id, asset_id,
                    request_evidence_id, response_evidence_id, verbatim_quote,
                    captured_at, source, capture_id)
                 VALUES (?1, ?2, NULL, NULL, NULL, ?3, NULL, ?4, 'validation', NULL)",
                params![proof_id, id, evidence_id, now],
            )?;
            audit(
                &tx,
                "proof_bound",
                serde_json::json!({
                    "proof_id": proof_id,
                    "finding_id": id,
                    "source": "validation",
                }),
            )?;
        }
        audit(
            &tx,
            "finding_validation_recorded",
            serde_json::json!({
                "finding_id": id,
                "evidence_id": evidence_id,
                "promote": promote,
                "status_from": old.status,
                "status_to": new_status,
                "regressed": regressed,
                "class": attempt.get("class").cloned().unwrap_or(serde_json::Value::Null),
                "verdict": attempt.get("verdict").cloned().unwrap_or(serde_json::Value::Null),
            }),
        )?;
        let row = self
            .finding_by_id_conn(&tx, &id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {id}")))?;
        tx.commit()?;
        Ok(row)
    }

    /// Operator merge (plan §5.2): union observations/evidence under
    /// the survivor, delete the other row. Audit-logged.
    pub fn merge_findings(&self, survivor: &str, other: &str) -> Result<FindingRow, StorageError> {
        let survivor_id = self.resolve_id("findings", survivor)?;
        let other_id = self.resolve_id("findings", other)?;
        if survivor_id == other_id {
            return Err(validation("cannot merge a finding into itself"));
        }
        let tx = self.conn.unchecked_transaction()?;
        let keep = self
            .finding_by_id_conn(&tx, &survivor_id)?
            .ok_or_else(|| StorageError::NotFound(survivor_id.clone()))?;
        let drop = self
            .finding_by_id_conn(&tx, &other_id)?
            .ok_or_else(|| StorageError::NotFound(other_id.clone()))?;
        tx.execute(
            "UPDATE finding_observations SET finding_id = ?2 WHERE finding_id = ?1",
            params![other_id, survivor_id],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO finding_evidence(finding_id, evidence_id, linked_at)
             SELECT ?2, evidence_id, linked_at FROM finding_evidence
             WHERE finding_id = ?1",
            params![other_id, survivor_id],
        )?;
        tx.execute(
            "DELETE FROM finding_evidence WHERE finding_id = ?1",
            params![other_id],
        )?;
        // Wave C: proof/retests follow the survivor (FK + DH-10
        // proof must not be lost by a merge).
        tx.execute(
            "UPDATE proof SET finding_id = ?2 WHERE finding_id = ?1",
            params![other_id, survivor_id],
        )?;
        tx.execute(
            "UPDATE retests SET finding_id = ?2 WHERE finding_id = ?1",
            params![other_id, survivor_id],
        )?;
        let severity = if severity_rank(&drop.severity) > severity_rank(&keep.severity) {
            drop.severity.clone()
        } else {
            keep.severity.clone()
        };
        let confidence = if confidence_rank(&drop.confidence) > confidence_rank(&keep.confidence) {
            drop.confidence.clone()
        } else {
            keep.confidence.clone()
        };
        let first = keep.first_seen_at.clone().min(drop.first_seen_at.clone());
        let last = keep.last_seen_at.clone().max(drop.last_seen_at.clone());
        let regressed = match (&keep.regressed_at, &drop.regressed_at) {
            (Some(a), Some(b)) => Some(a.clone().min(b.clone())),
            (a, b) => a.clone().or_else(|| b.clone()),
        };
        let evidence_ids = self.finding_evidence_ids(&tx, &survivor_id)?;
        let mut detail: serde_json::Map<String, serde_json::Value> =
            match serde_json::from_str::<serde_json::Value>(&keep.detail_json) {
                Ok(serde_json::Value::Object(map)) => map,
                _ => serde_json::Map::new(),
            };
        sync_detail(
            &mut detail,
            &keep.id,
            &keep.status,
            &severity,
            &confidence,
            &keep.title,
            &keep.asset,
            &keep.source_class,
            keep.rule_id.as_deref(),
        );
        detail.insert(
            "evidence_ids".into(),
            serde_json::Value::Array(
                evidence_ids
                    .iter()
                    .map(|e| serde_json::Value::String(e.clone()))
                    .collect(),
            ),
        );
        tx.execute(
            "UPDATE findings SET severity = ?2, confidence = ?3,
                 first_seen_at = ?4, last_seen_at = ?5,
                 seen_count = seen_count + ?6, regressed_at = ?7,
                 project_id = COALESCE(project_id, ?8),
                 detail_json = ?9, updated_at = ?10
             WHERE id = ?1",
            params![
                survivor_id,
                severity,
                confidence,
                first,
                last,
                drop.seen_count as i64,
                regressed,
                drop.project_id,
                serde_json::Value::Object(detail).to_string(),
                rustysec_core::now_rfc3339()
            ],
        )?;
        tx.execute("DELETE FROM findings WHERE id = ?1", params![other_id])?;
        audit(
            &tx,
            "finding_merged",
            serde_json::json!({"survivor_id": survivor_id, "merged_id": other_id}),
        )?;
        let row = self
            .finding_by_id_conn(&tx, &survivor_id)?
            .ok_or_else(|| StorageError::NotFound(survivor_id.clone()))?;
        tx.commit()?;
        Ok(row)
    }

    pub fn delete_finding(&self, id_or_prefix: &str) -> Result<FindingRow, StorageError> {
        let id = self.resolve_id("findings", id_or_prefix)?;
        let tx = self.conn.unchecked_transaction()?;
        let row = self
            .finding_by_id_conn(&tx, &id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {id}")))?;
        tx.execute(
            "DELETE FROM finding_evidence WHERE finding_id = ?1",
            params![id],
        )?;
        tx.execute(
            "DELETE FROM finding_observations WHERE finding_id = ?1",
            params![id],
        )?;
        tx.execute("DELETE FROM findings WHERE id = ?1", params![id])?;
        audit(
            &tx,
            "finding_deleted",
            serde_json::json!({"finding_id": id, "fingerprint": row.fingerprint}),
        )?;
        tx.commit()?;
        Ok(row)
    }
}

#[allow(clippy::too_many_arguments)]
fn sync_detail(
    detail: &mut serde_json::Map<String, serde_json::Value>,
    id: &str,
    status: &str,
    severity: &str,
    confidence: &str,
    title: &str,
    asset: &str,
    source_class: &str,
    rule_id: Option<&str>,
) {
    let s = |v: &str| serde_json::Value::String(v.to_string());
    detail.insert("id".into(), s(id));
    detail.insert("status".into(), s(status));
    detail.insert("severity".into(), s(severity));
    detail.insert("confidence".into(), s(confidence));
    detail.insert("title".into(), s(title));
    detail.insert("asset".into(), s(asset));
    detail.insert("source_class".into(), s(source_class));
    match rule_id {
        Some(r) => detail.insert("rule_id".into(), s(r)),
        None => detail.remove("rule_id"),
    };
}

// ----------------------------------------------------------- memory

const MEMORY_KINDS: &[&str] = &[
    "preference",
    "engagement-fact",
    "tech-stack",
    "scope-note",
    "false-positive-note",
    "lesson",
];

const MEMORY_SELECT: &str = "SELECT id, project_id, kind, title, body_redacted, tags_json,
        trust, source_session_id, source_evidence_id, created_at, updated_at,
        expires_at, last_used_at, use_count
 FROM memory_items";

fn memory_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryRow> {
    let tags_json: String = row.get(5)?;
    Ok(MemoryRow {
        id: row.get(0)?,
        project_id: row.get(1)?,
        kind: row.get(2)?,
        title: row.get(3)?,
        body_redacted: row.get(4)?,
        tags: serde_json::from_str(&tags_json).unwrap_or_default(),
        trust: row.get(6)?,
        source_session_id: row.get(7)?,
        source_evidence_id: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
        expires_at: row.get(11)?,
        last_used_at: row.get(12)?,
        use_count: row.get::<_, i64>(13)? as u64,
    })
}

impl Store {
    /// Write a memory item (plan §6.2/§6.3). Body is capped at
    /// 2,000 chars and redacted; a body/title still matching secret
    /// patterns is rejected outright — memory is re-injected into
    /// future prompts, so it must never carry secrets.
    pub fn add_memory(&self, input: &MemoryInput) -> Result<MemoryRow, StorageError> {
        if !MEMORY_KINDS.contains(&input.kind.as_str()) {
            return Err(validation(format!(
                "memory kind must be one of {}, got {}",
                MEMORY_KINDS.join("|"),
                input.kind
            )));
        }
        if !matches!(input.trust.as_str(), "operator" | "confirmed-observation") {
            return Err(validation(format!(
                "memory trust must be operator|confirmed-observation, got {}",
                input.trust
            )));
        }
        if input.title.trim().is_empty() || input.body.trim().is_empty() {
            return Err(validation("memory title and body must not be empty"));
        }
        if contains_secret_pattern(&input.title) || contains_secret_pattern(&input.body) {
            return Err(validation(
                "memory item appears to contain a secret; refusing to store it \
                 (memory must never carry credentials)",
            ));
        }
        let title: String = rustysec_core::redact::redact(input.title.trim())
            .chars()
            .take(200)
            .collect();
        let body: String = rustysec_core::redact::redact(input.body.trim())
            .chars()
            .take(2000)
            .collect();
        let mut tags: Vec<String> = input
            .tags
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        tags.sort();
        tags.dedup();
        let id = rustysec_core::new_id("mem");
        let now = rustysec_core::now_rfc3339();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO memory_items(id, project_id, kind, title, body_redacted,
                    tags_json, trust, source_session_id, source_evidence_id,
                    created_at, updated_at, expires_at, last_used_at, use_count)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10,?11,NULL,0)",
            params![
                id,
                input.project_id,
                input.kind,
                title,
                body,
                serde_json::to_string(&tags).unwrap_or_else(|_| "[]".into()),
                input.trust,
                input.source_session_id,
                input.source_evidence_id,
                now,
                input.expires_at
            ],
        )?;
        // Audit without body/title content (§8.5).
        audit(
            &tx,
            "memory_added",
            serde_json::json!({
                "memory_id": id, "kind": input.kind,
                "project_id": input.project_id, "trust": input.trust,
            }),
        )?;
        let row = tx.query_row(
            &format!("{MEMORY_SELECT} WHERE id = ?1"),
            params![id],
            memory_from_row,
        )?;
        tx.commit()?;
        Ok(row)
    }

    pub fn get_memory(&self, id_or_prefix: &str) -> Result<MemoryRow, StorageError> {
        let id = self.resolve_id("memory_items", id_or_prefix)?;
        Ok(self.conn.query_row(
            &format!("{MEMORY_SELECT} WHERE id = ?1"),
            params![id],
            memory_from_row,
        )?)
    }

    /// List memory visible to `project_id` (that project + global),
    /// or all items when `None`. Expired items are excluded unless
    /// `include_expired`.
    pub fn list_memory(
        &self,
        project_id: Option<&str>,
        include_expired: bool,
        limit: u64,
    ) -> Result<Vec<MemoryRow>, StorageError> {
        let now = rustysec_core::now_rfc3339();
        let mut stmt = self.conn.prepare(&format!(
            "{MEMORY_SELECT}
             WHERE (?1 IS NULL OR project_id = ?1 OR project_id IS NULL)
               AND (?2 = 1 OR expires_at IS NULL OR expires_at > ?3)
             ORDER BY updated_at DESC, id DESC LIMIT ?4"
        ))?;
        let rows = stmt.query_map(
            params![
                project_id,
                include_expired as i64,
                now,
                limit.clamp(1, 1000) as i64
            ],
            memory_from_row,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Hard-delete a memory item; the audit record carries id+kind
    /// only, never the body (plan §8.5).
    pub fn forget_memory(&self, id_or_prefix: &str) -> Result<MemoryRow, StorageError> {
        let row = self.get_memory(id_or_prefix)?;
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM memory_items WHERE id = ?1", params![row.id])?;
        audit(
            &tx,
            "memory_forgotten",
            serde_json::json!({"memory_id": row.id, "kind": row.kind}),
        )?;
        tx.commit()?;
        Ok(row)
    }

    /// Deterministic retrieval (plan §6.4, D6-10): token overlap
    /// (EN+ID stopwords) weighted tag > title > body, same-project
    /// boost, recency decay; capped by items and estimated tokens
    /// (chars/4). Never crosses projects except global items;
    /// expired items are excluded. Returned items get
    /// `use_count`/`last_used_at` updated.
    pub fn retrieve_memory(
        &self,
        project_id: Option<&str>,
        query: &str,
        max_items: u64,
        max_tokens_est: u64,
        min_score: f64,
    ) -> Result<Vec<ScoredMemory>, StorageError> {
        let query_tokens = tokenize(query);
        if query_tokens.is_empty() || max_items == 0 || max_tokens_est == 0 {
            return Ok(Vec::new());
        }
        let now = rustysec_core::now_rfc3339();
        let candidates = self.list_memory(project_id, false, 1000)?;
        let mut scored: Vec<ScoredMemory> = Vec::new();
        for item in candidates {
            let title_tokens = tokenize(&item.title);
            let body_tokens = tokenize(&item.body_redacted);
            let tag_tokens: HashSet<String> = item.tags.iter().flat_map(|t| tokenize(t)).collect();
            let mut weight = 0.0f64;
            for q in &query_tokens {
                weight += if tag_tokens.contains(q) {
                    1.0
                } else if title_tokens.contains(q) {
                    2.0 / 3.0
                } else if body_tokens.contains(q) {
                    1.0 / 3.0
                } else {
                    0.0
                };
            }
            if weight == 0.0 {
                continue;
            }
            let mut score = weight / query_tokens.len() as f64;
            if project_id.is_some() && item.project_id.as_deref() == project_id {
                score += 0.10;
            }
            score += 0.10 / (1.0 + age_days(&now, &item.updated_at) / 180.0);
            let score = score.min(1.0);
            if score < min_score {
                continue;
            }
            let est_tokens = ((item.title.chars().count() + item.body_redacted.chars().count())
                as u64)
                .div_ceil(4)
                + 8;
            scored.push(ScoredMemory {
                memory: item,
                score,
                est_tokens,
            });
        }
        scored.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.memory.updated_at.cmp(&a.memory.updated_at))
                .then_with(|| a.memory.id.cmp(&b.memory.id))
        });
        let mut out: Vec<ScoredMemory> = Vec::new();
        let mut used_tokens = 0u64;
        for item in scored {
            if out.len() as u64 >= max_items {
                break;
            }
            if used_tokens + item.est_tokens > max_tokens_est {
                continue; // a smaller later item may still fit
            }
            used_tokens += item.est_tokens;
            out.push(item);
        }
        if !out.is_empty() {
            let tx = self.conn.unchecked_transaction()?;
            for item in &out {
                tx.execute(
                    "UPDATE memory_items SET use_count = use_count + 1,
                         last_used_at = ?2 WHERE id = ?1",
                    params![item.memory.id, now],
                )?;
            }
            tx.commit()?;
        }
        Ok(out)
    }

    // ------------------------------------------------------ data ops

    pub fn data_status(&self) -> Result<DataStatus, StorageError> {
        let now = rustysec_core::now_rfc3339();
        let (evidence_count, evidence_bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes),0) FROM evidence",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(DataStatus {
            schema_version: crate::current_version(&self.conn)?,
            db_bytes: std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0),
            evidence_bytes: evidence_bytes as u64,
            evidence_count: evidence_count as u64,
            cache: self.cache_stats(&now)?,
            projects: count(&self.conn, "SELECT COUNT(*) FROM projects")?,
            sessions: count(&self.conn, "SELECT COUNT(*) FROM sessions")?,
            findings: count(&self.conn, "SELECT COUNT(*) FROM findings")?,
            memory_items: count(&self.conn, "SELECT COUNT(*) FROM memory_items")?,
            audit_events: count(&self.conn, "SELECT COUNT(*) FROM audit_events")?,
            engagements: count(&self.conn, "SELECT COUNT(*) FROM engagements")?,
            assets: count(&self.conn, "SELECT COUNT(*) FROM assets")?,
        })
    }

    /// Integrity/orphan/permission/audit report (plan §7.5/§7.6).
    /// Reports only — never auto-repairs or auto-deletes.
    pub fn data_check(&self) -> Result<DataCheckReport, StorageError> {
        let integrity: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        let fk_violations = {
            let mut stmt = self.conn.prepare("PRAGMA foreign_key_check")?;
            let rows = stmt.query_map([], |_| Ok(()))?;
            let mut n = 0u64;
            for r in rows {
                r?;
                n += 1;
            }
            n
        };
        // Evidence rows vs files.
        let mut stmt = self.conn.prepare("SELECT id, path FROM evidence")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut known_ids: HashSet<String> = HashSet::new();
        let mut dangling = Vec::new();
        for r in rows {
            let (id, rel) = r?;
            known_ids.insert(id.clone());
            if !self.data_dir().join(&rel).exists() {
                dangling.push(id);
            }
        }
        drop(stmt);
        let mut orphans = Vec::new();
        let evidence_root = self.data_dir().join("evidence");
        collect_orphan_evidence(&evidence_root, &known_ids, &mut orphans);
        orphans.sort();
        dangling.sort();
        // Permission drift (Unix): anything group/other-accessible.
        let mut drift = Vec::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut check = |path: &Path| {
                if let Ok(meta) = std::fs::metadata(path)
                    && meta.permissions().mode() & 0o077 != 0
                {
                    drift.push(path.display().to_string());
                }
            };
            check(&self.data_dir());
            check(&self.path);
            for suffix in ["-wal", "-shm"] {
                check(&PathBuf::from(format!("{}{suffix}", self.path.display())));
            }
            check(&evidence_root);
        }
        let audit = self.audit_verify()?;
        let ok = integrity == "ok"
            && fk_violations == 0
            && orphans.is_empty()
            && dangling.is_empty()
            && drift.is_empty()
            && audit.ok;
        Ok(DataCheckReport {
            ok,
            integrity,
            foreign_key_violations: fk_violations,
            orphan_evidence_files: orphans,
            dangling_evidence_rows: dangling,
            permission_drift: drift,
            audit,
        })
    }

    /// Compute the prune dry-run set (plan §7.3). A retention of 0
    /// days means keep forever for that class; sessions prune only
    /// when `session_days > 0` and only idle/archived ones.
    pub fn prune_plan(
        &self,
        evidence_days: u64,
        audit_days: u64,
        session_days: u64,
        now: &str,
    ) -> Result<PrunePlan, StorageError> {
        let mut evidence_ids = Vec::new();
        let mut evidence_bytes = 0u64;
        if evidence_days > 0 {
            let cutoff = cutoff_rfc3339(now, evidence_days);
            let mut stmt = self.conn.prepare(
                "SELECT id, size_bytes FROM evidence WHERE created_at < ?1
                 ORDER BY created_at, id",
            )?;
            let rows = stmt.query_map(params![cutoff], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?;
            for r in rows {
                let (id, size) = r?;
                evidence_ids.push(id);
                evidence_bytes += size as u64;
            }
        }
        let mut audit_ids = Vec::new();
        let mut audit_last_pruned_hash = None;
        if audit_days > 0 {
            let cutoff = cutoff_rfc3339(now, audit_days);
            let mut stmt = self.conn.prepare(
                "SELECT id, event_hash FROM audit_events WHERE created_at < ?1
                 ORDER BY rowid",
            )?;
            let rows = stmt.query_map(params![cutoff], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })?;
            for r in rows {
                let (id, hash) = r?;
                if hash.is_some() {
                    audit_last_pruned_hash = hash;
                }
                audit_ids.push(id);
            }
        }
        let mut session_ids = Vec::new();
        if session_days > 0 {
            let cutoff = cutoff_rfc3339(now, session_days);
            let mut stmt = self.conn.prepare(
                "SELECT id FROM sessions
                 WHERE updated_at < ?1
                   AND (archived = 1 OR status IN ('idle', 'archived', 'closed'))
                 ORDER BY updated_at, id",
            )?;
            let rows = stmt.query_map(params![cutoff], |r| r.get::<_, String>(0))?;
            for r in rows {
                session_ids.push(r?);
            }
        }
        let mut engagement_ids = Vec::new();
        if session_days > 0 {
            let cutoff = cutoff_rfc3339(now, session_days);
            let mut stmt = self.conn.prepare(
                "SELECT id FROM engagements
                 WHERE status = 'archived' AND updated_at < ?1
                 ORDER BY updated_at, id",
            )?;
            let rows = stmt.query_map(params![cutoff], |r| r.get::<_, String>(0))?;
            for r in rows {
                engagement_ids.push(r?);
            }
        }
        let cache_expired = self.cache_stats(now)?.expired_entries;
        // Backups: keep newest 3 `<db>.bak-*` files.
        let mut backups: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
        let prefix = format!(
            "{}.bak-",
            self.path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default()
        );
        if let Ok(entries) = std::fs::read_dir(self.data_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(&prefix)
                    && let Ok(meta) = entry.metadata()
                {
                    backups.push((
                        meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH),
                        entry.path(),
                    ));
                }
            }
        }
        backups.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let backup_files: Vec<String> = backups
            .into_iter()
            .skip(3)
            .map(|(_, p)| p.display().to_string())
            .collect();
        Ok(PrunePlan {
            now: now.to_string(),
            evidence_ids,
            evidence_bytes,
            audit_ids,
            audit_last_pruned_hash,
            session_ids,
            engagement_ids,
            cache_expired,
            backup_files,
        })
    }

    /// Apply a prune plan: exactly the planned set. Evidence files
    /// go before rows; audit pruning re-anchors the chain with an
    /// `audit_pruned` event carrying the last pruned hash (§8.3).
    /// Findings/memory are never touched.
    pub fn prune_apply(&self, plan: &PrunePlan) -> Result<PruneReport, StorageError> {
        let mut report = PruneReport::default();
        // Evidence: file-then-row. Finding evidence links are left
        // dangling and disclosed, never cascade-deleted (§7.1).
        for id in &plan.evidence_ids {
            if let Some(row) = self.evidence_by_id(id)?
                && std::fs::remove_file(self.data_dir().join(&row.path)).is_ok()
            {
                report.evidence_files_removed += 1;
            }
        }
        {
            let tx = self.conn.unchecked_transaction()?;
            for id in &plan.evidence_ids {
                // tool_executions.evidence_id FK: null the pointer,
                // keep the execution record.
                tx.execute(
                    "UPDATE tool_executions SET evidence_id = NULL
                     WHERE evidence_id = ?1",
                    params![id],
                )?;
                report.evidence_deleted +=
                    tx.execute("DELETE FROM evidence WHERE id = ?1", params![id])? as u64;
            }
            tx.commit()?;
        }
        report.cache_deleted = self.cache_purge_expired(&plan.now)?;
        for path in &plan.backup_files {
            if std::fs::remove_file(path).is_ok() {
                report.backups_deleted += 1;
            }
        }
        // Sessions via the §8.5 path (findings kept, audit survives).
        for id in &plan.session_ids {
            if self.delete_session(id, false).is_ok() {
                report.sessions_deleted += 1;
            }
        }
        // Archived engagements past retention: graph rows deleted,
        // findings/sessions kept with links nulled.
        for id in &plan.engagement_ids {
            let tx = self.conn.unchecked_transaction()?;
            for sql in [
                "UPDATE findings SET engagement_id = NULL, asset_id = NULL WHERE engagement_id = ?1",
                "UPDATE sessions SET engagement_id = NULL WHERE engagement_id = ?1",
                "DELETE FROM proof WHERE engagement_id = ?1",
                "DELETE FROM coverage WHERE engagement_id = ?1",
                "DELETE FROM exploration WHERE engagement_id = ?1",
                "DELETE FROM intents WHERE engagement_id = ?1",
                "DELETE FROM asset_edges WHERE engagement_id = ?1",
                "DELETE FROM assets WHERE engagement_id = ?1",
            ] {
                tx.execute(sql, params![id])?;
            }
            report.engagements_deleted +=
                tx.execute("DELETE FROM engagements WHERE id = ?1", params![id])? as u64;
            tx.commit()?;
        }
        // Audit last, so deletion events above are never in the set.
        if !plan.audit_ids.is_empty() {
            let tx = self.conn.unchecked_transaction()?;
            for id in &plan.audit_ids {
                report.audit_deleted +=
                    tx.execute("DELETE FROM audit_events WHERE id = ?1", params![id])? as u64;
            }
            audit(
                &tx,
                "audit_pruned",
                serde_json::json!({
                    "pruned_events": report.audit_deleted,
                    "last_pruned_hash": plan.audit_last_pruned_hash,
                }),
            )?;
            tx.commit()?;
        }
        audit(
            &self.conn,
            "data_pruned",
            serde_json::json!({
                "evidence_deleted": report.evidence_deleted,
                "audit_deleted": report.audit_deleted,
                "sessions_deleted": report.sessions_deleted,
                "engagements_deleted": report.engagements_deleted,
                "cache_deleted": report.cache_deleted,
                "backups_deleted": report.backups_deleted,
            }),
        )?;
        Ok(report)
    }

    /// Consistent DB copy via `VACUUM INTO` (no extra rusqlite
    /// feature needed, plan §7.4). Refuses to overwrite; output is
    /// 0600. Evidence files are not included — the caller must
    /// disclose that (no silent partial backups).
    pub fn backup_to(&self, path: &Path) -> Result<BackupReport, StorageError> {
        if path.exists() {
            return Err(validation(format!(
                "backup target {} already exists",
                path.display()
            )));
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_dir_0700(parent)?;
        }
        let escaped = path.display().to_string().replace('\'', "''");
        self.conn
            .execute_batch(&format!("VACUUM INTO '{escaped}';"))?;
        set_0600(path);
        let bytes = std::fs::read(path).map_err(|e| StorageError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        Ok(BackupReport {
            path: path.display().to_string(),
            bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            schema_version: crate::current_version(&self.conn)?,
        })
    }

    /// Validate a backup file before restore (plan §7.4):
    /// quick_check + schema version not newer than supported.
    /// Read-only; the file swap itself is the caller's job.
    pub fn validate_backup_file(path: &Path) -> Result<BackupReport, StorageError> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| StorageError::Corrupt {
                path: path.to_path_buf(),
                detail: e.to_string(),
            })?;
        let quick: String = conn
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(|e| StorageError::Corrupt {
                path: path.to_path_buf(),
                detail: e.to_string(),
            })?;
        if quick != "ok" {
            return Err(StorageError::Corrupt {
                path: path.to_path_buf(),
                detail: quick,
            });
        }
        let version = crate::current_version(&conn)?;
        if version > crate::CURRENT_SCHEMA_VERSION {
            return Err(StorageError::NewerDb {
                found: version,
                supported: crate::CURRENT_SCHEMA_VERSION,
            });
        }
        drop(conn);
        let bytes = std::fs::read(path).map_err(|e| StorageError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        Ok(BackupReport {
            path: path.display().to_string(),
            bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            schema_version: version,
        })
    }

    /// VACUUM with size before/after (plan §8.5). No secure-erase
    /// claim is made anywhere.
    pub fn vacuum(&self) -> Result<(u64, u64), StorageError> {
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        let before = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        self.conn.execute_batch("VACUUM;")?;
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        set_0600(&self.path);
        let after = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        Ok((before, after))
    }

    pub fn cache_list(&self, limit: u64) -> Result<Vec<crate::CacheEntry>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT key, kind, tool, target, scope_hash, payload_json,
                    payload_ref, evidence_id, size_bytes, created_at,
                    expires_at, last_accessed_at, hit_count
             FROM cache_entries ORDER BY last_accessed_at DESC, key
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 1000) as i64], |row| {
            Ok(crate::CacheEntry {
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
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn cache_clear(&self) -> Result<u64, StorageError> {
        Ok(self.conn.execute("DELETE FROM cache_entries", [])? as u64)
    }

    // ------------------------------------------------ Phase 8 reporting reads/writes

    /// Tool executions for methodology sections (Phase 8 §6.1).
    /// Empty session list = all executions.
    pub fn tool_executions_for_sessions(
        &self,
        session_ids: &[String],
    ) -> Result<Vec<ToolExecutionRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, task_id, agent_id, tool, risk_class,
                    args_redacted_json, target, scope_verdict, scope_hash,
                    approval_id, status, error_code, duration_ms, exit_status,
                    evidence_id, cached, created_at
             FROM tool_executions ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ToolExecutionRow {
                id: row.get(0)?,
                session_id: row.get(1)?,
                task_id: row.get(2)?,
                agent_id: row.get(3)?,
                tool: row.get(4)?,
                risk_class: row.get(5)?,
                args_redacted_json: row.get(6)?,
                target: row.get(7)?,
                scope_verdict: row.get(8)?,
                scope_hash: row.get(9)?,
                approval_id: row.get(10)?,
                status: row.get(11)?,
                error_code: row.get(12)?,
                duration_ms: row.get::<_, i64>(13)? as u64,
                exit_status: row.get(14)?,
                evidence_id: row.get(15)?,
                cached: row.get::<_, i64>(16)? != 0,
                created_at: row.get(17)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            let row = r?;
            if session_ids.is_empty() || session_ids.contains(&row.session_id) {
                out.push(row);
            }
        }
        Ok(out)
    }

    pub fn audit_event_count(&self) -> Result<u64, StorageError> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM audit_events", [], |r| {
                r.get::<_, i64>(0)
            })? as u64)
    }

    pub fn sessions_for_project(&self, project_id: &str) -> Result<Vec<SessionRow>, StorageError> {
        self.list_sessions(true, Some(project_id), 1000)
    }

    /// Set CVSS vector+computed score (Phase 8 D8-10; score is
    /// computed by the report crate, storage just persists).
    pub fn update_finding_cvss(
        &self,
        id_or_prefix: &str,
        vector: &str,
        score: f64,
    ) -> Result<FindingRow, StorageError> {
        let id = self.resolve_id("findings", id_or_prefix)?;
        let tx = self.conn.unchecked_transaction()?;
        let old = self
            .finding_by_id_conn(&tx, &id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {id}")))?;
        let mut detail: serde_json::Map<String, serde_json::Value> =
            match serde_json::from_str::<serde_json::Value>(&old.detail_json) {
                Ok(serde_json::Value::Object(map)) => map,
                _ => serde_json::Map::new(),
            };
        detail.insert(
            "cvss".into(),
            serde_json::json!({"vector": vector, "score": score}),
        );
        tx.execute(
            "UPDATE findings SET cvss_vector = ?2, cvss_score = ?3,
                    detail_json = ?4, updated_at = ?5 WHERE id = ?1",
            params![
                id,
                vector,
                score,
                serde_json::Value::Object(detail).to_string(),
                rustysec_core::now_rfc3339()
            ],
        )?;
        audit(
            &tx,
            "finding_cvss_set",
            serde_json::json!({"finding_id": id, "vector": vector, "score": score}),
        )?;
        let row = self
            .finding_by_id_conn(&tx, &id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {id}")))?;
        tx.commit()?;
        Ok(row)
    }

    /// Attach an operator citation record (Phase 8 §6.5): appended
    /// to detail `citations` and the finding/v1 `references` list.
    pub fn add_finding_citation(
        &self,
        id_or_prefix: &str,
        citation: serde_json::Value,
    ) -> Result<FindingRow, StorageError> {
        let id = self.resolve_id("findings", id_or_prefix)?;
        let tx = self.conn.unchecked_transaction()?;
        let old = self
            .finding_by_id_conn(&tx, &id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {id}")))?;
        let mut detail: serde_json::Map<String, serde_json::Value> =
            match serde_json::from_str::<serde_json::Value>(&old.detail_json) {
                Ok(serde_json::Value::Object(map)) => map,
                _ => serde_json::Map::new(),
            };
        let mut citations = detail
            .get("citations")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        citations.push(citation.clone());
        detail.insert("citations".into(), serde_json::Value::Array(citations));
        if let Some(url) = citation.get("url").and_then(|v| v.as_str()) {
            let mut refs = detail
                .get("references")
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default();
            if !refs.iter().any(|r| r.as_str() == Some(url)) {
                refs.push(serde_json::Value::String(url.to_string()));
            }
            detail.insert("references".into(), serde_json::Value::Array(refs));
        }
        tx.execute(
            "UPDATE findings SET detail_json = ?2, updated_at = ?3 WHERE id = ?1",
            params![
                id,
                serde_json::Value::Object(detail).to_string(),
                rustysec_core::now_rfc3339()
            ],
        )?;
        audit(
            &tx,
            "finding_citation_added",
            serde_json::json!({"finding_id": id, "citation": citation}),
        )?;
        let row = self
            .finding_by_id_conn(&tx, &id)?
            .ok_or_else(|| StorageError::NotFound(format!("finding {id}")))?;
        tx.commit()?;
        Ok(row)
    }
}

fn collect_orphan_evidence(dir: &Path, known_ids: &HashSet<String>, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_orphan_evidence(&path, known_ids, out);
        } else if let Some(stem) = path.file_stem().map(|s| s.to_string_lossy().to_string())
            && !known_ids.contains(&stem)
        {
            out.push(path.display().to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CacheEntry, UsageRow};

    fn open(dir: &tempfile::TempDir) -> Store {
        Store::open(&dir.path().join("rustysec.db")).unwrap()
    }

    fn audit_row(id: &str, session: Option<&str>, created: &str) -> AuditEventRow {
        AuditEventRow {
            id: id.into(),
            session_id: session.map(|s| s.to_string()),
            task_id: None,
            event_type: "test_event".into(),
            detail_redacted_json: "{\"k\":1}".into(),
            created_at: created.into(),
        }
    }

    #[test]
    fn cutoff_date_math() {
        assert_eq!(
            cutoff_rfc3339("2026-12-10T12:00:00Z", 90),
            "2026-09-11T12:00:00Z"
        );
        assert_eq!(
            cutoff_rfc3339("2024-03-01T00:00:00Z", 1),
            "2024-02-29T00:00:00Z",
            "leap year"
        );
        assert_eq!(
            cutoff_rfc3339("2026-01-01T00:00:00Z", 365),
            "2025-01-01T00:00:00Z"
        );
    }

    #[test]
    fn migration_0003_to_0004_populated_backup_wal_and_chain_genesis() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rustysec.db");
        {
            let store = Store::open(&path).unwrap();
            store.create_session("sess_M", "audit", "assisted").unwrap();
            store.create_task("task_M", "sess_M").unwrap();
            store
                .write_evidence("sess_M", None, "ev_M", b"raw", "h", false, false)
                .unwrap();
            // Rewind to a populated schema-3 database: drop 0004
            // artifacts, then insert pre-chain audit rows the way a
            // Phase 5 binary would have (no hash columns).
            store
                .conn
                .execute_batch(
                    "DROP TABLE proof; DROP TABLE coverage; DROP TABLE exploration;
                     DROP TABLE intents; DROP TABLE asset_edges; DROP TABLE assets;
                     DROP TABLE engagements;
                     ALTER TABLE sessions DROP COLUMN engagement_id;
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
                     DELETE FROM schema_migrations WHERE version >= 4;
                     INSERT INTO audit_events VALUES
                       ('audit_old1','sess_M',NULL,'tool_executed','{}','2026-12-01T00:00:00Z'),
                       ('audit_old2','sess_M',NULL,'approval','{}','2026-12-01T00:01:00Z');",
                )
                .unwrap();
            assert_eq!(crate::current_version(&store.conn).unwrap(), 3);
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(
            crate::current_version(&store.conn).unwrap(),
            crate::CURRENT_SCHEMA_VERSION
        );
        let backup = path.with_extension("db.bak-3");
        assert!(backup.exists(), "pre-migration backup");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // Data intact + new defaults.
        let session = store.get_session("sess_M").unwrap();
        assert_eq!(session.transcript_mode, "summary");
        assert!(!session.archived);
        assert_eq!(session.task_count, 1);
        assert!(store.evidence_by_id("ev_M").unwrap().is_some());
        // WAL journal mode (D6-17).
        let mode: String = store
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        // Migration event is first chained row, genesis prev, and
        // records the pre-chain count honestly.
        let (prev, detail): (String, String) = store
            .conn
            .query_row(
                "SELECT prev_hash, detail_redacted_json FROM audit_events
                 WHERE event_type = 'schema_migrated'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(prev, AUDIT_GENESIS);
        assert!(detail.contains("\"pre_chain_events\":2"), "{detail}");
        let verify = store.audit_verify().unwrap();
        assert!(verify.ok, "{verify:?}");
        assert_eq!(verify.pre_chain, 2);
        assert_eq!(verify.chained, 3); // 0004 genesis + 0005 + 0006 migration events
        // Idempotent reopen.
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(
            crate::current_version(&store.conn).unwrap(),
            crate::CURRENT_SCHEMA_VERSION
        );
        assert!(store.audit_verify().unwrap().ok);
    }

    fn store_with_chain(dir: &tempfile::TempDir) -> Store {
        let store = open(dir);
        store.create_session("sess_A", "audit", "assisted").unwrap();
        for (i, id) in ["audit_1", "audit_2", "audit_3"].iter().enumerate() {
            store
                .insert_audit_event(&audit_row(
                    id,
                    Some("sess_A"),
                    &format!("2026-12-10T00:0{i}:00Z"),
                ))
                .unwrap();
        }
        store
    }

    #[test]
    fn audit_chain_verify_and_tamper_detection() {
        // Honest log verifies; first event chains from genesis.
        let dir = tempfile::tempdir().unwrap();
        let store = store_with_chain(&dir);
        let v = store.audit_verify().unwrap();
        assert!(v.ok && v.chained == 3 && v.pre_chain == 0, "{v:?}");
        let prev: String = store
            .conn
            .query_row(
                "SELECT prev_hash FROM audit_events WHERE id = 'audit_1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(prev, AUDIT_GENESIS);

        // Edit detected.
        let dir = tempfile::tempdir().unwrap();
        let store = store_with_chain(&dir);
        store
            .conn
            .execute(
                "UPDATE audit_events SET detail_redacted_json = '{\"k\":2}'
                 WHERE id = 'audit_2'",
                [],
            )
            .unwrap();
        let v = store.audit_verify().unwrap();
        assert!(!v.ok && v.first_break.unwrap().contains("audit_2"));

        // Deletion detected.
        let dir = tempfile::tempdir().unwrap();
        let store = store_with_chain(&dir);
        store
            .conn
            .execute("DELETE FROM audit_events WHERE id = 'audit_2'", [])
            .unwrap();
        assert!(!store.audit_verify().unwrap().ok);

        // Reorder (swap contents of two rows) detected.
        let dir = tempfile::tempdir().unwrap();
        let store = store_with_chain(&dir);
        store
            .conn
            .execute_batch(
                "UPDATE audit_events SET created_at = 'tmp' WHERE id = 'audit_1';
                 UPDATE audit_events SET created_at = '2026-12-10T00:00:00Z'
                     WHERE id = 'audit_2';
                 UPDATE audit_events SET created_at = '2026-12-10T00:01:00Z'
                     WHERE id = 'audit_1';",
            )
            .unwrap();
        assert!(!store.audit_verify().unwrap().ok);
    }

    #[test]
    fn fingerprint_normalization_goldens() {
        // Asset: case, default port, trailing dot, path resolution,
        // unreserved percent-decoding, fragment/userinfo dropped.
        assert_eq!(
            normalize_asset("HTTPS://User@Example.COM.:443/a/./b/../c//d#frag"),
            "https://example.com/a/c/d"
        );
        assert_eq!(
            normalize_asset("http://example.com:80/%7Euser/%41dmin"),
            "http://example.com/~user/Admin"
        );
        assert_eq!(
            normalize_asset("https://example.com:8443/x/"),
            "https://example.com:8443/x"
        );
        assert_eq!(
            normalize_asset("Example.com:443/login"),
            "example.com/login"
        );
        assert_eq!(
            normalize_asset("src\\Config\\App.rs"),
            "src/Config/App.rs",
            "windows path, case kept"
        );
        assert_eq!(normalize_asset("./repo/../repo/a.txt"), "repo/a.txt");
        assert_eq!(normalize_asset("[::1]:443/x"), "[::1]/x");
        // Title: folding + volatile stripping.
        assert_eq!(
            normalize_title_key("SQL Injection in id=12345 (CVE-2026-9999)!!"),
            "sql injection in id cve"
        );
        assert_eq!(
            normalize_title_key("Generic API Key  deadbeef1234"),
            "generic api key"
        );
        // Same issue, different spellings -> same fingerprint.
        let a = finding_fingerprint(
            "nuclei",
            Some("CVE_2026_1"),
            "https://EXAMPLE.com:443/a/../login",
            "Auth Bypass 42",
        );
        let b = finding_fingerprint(
            "nuclei",
            Some("cve-2026-1"),
            "https://example.com./login",
            "auth-bypass!",
        );
        assert_eq!(a, b);
        // Different tool or asset -> different fingerprint.
        assert_ne!(
            a,
            finding_fingerprint(
                "semgrep",
                Some("cve-2026-1"),
                "example.com/login",
                "auth bypass"
            )
        );
        assert_ne!(
            a,
            finding_fingerprint(
                "nuclei",
                Some("cve-2026-1"),
                "example.com/admin",
                "auth bypass"
            )
        );
    }

    fn finding_input() -> FindingInput {
        FindingInput {
            source_class: "gitleaks".into(),
            rule_id: Some("generic-api-key".into()),
            title: "Generic API key".into(),
            severity: "high".into(),
            confidence: "medium".into(),
            status: "unverified".into(),
            asset: "repo/config.txt".into(),
            detail_json: "{\"schema_version\":\"finding/v1\"}".into(),
            ..Default::default()
        }
    }

    #[test]
    fn finding_dedup_regression_status_rules_and_merge() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        store.create_session("sess_F", "audit", "assisted").unwrap();
        let mut input = finding_input();
        input.session_id = Some("sess_F".into());
        input.evidence_id = Some("ev_1".into());
        let (first, is_new) = store.upsert_finding(&input).unwrap();
        assert!(is_new && first.seen_count == 1);
        assert!(first.id.starts_with("find_"));
        assert_eq!(first.evidence_ids, vec!["ev_1".to_string()]);
        let detail: serde_json::Value = serde_json::from_str(&first.detail_json).unwrap();
        assert_eq!(detail["id"], first.id);
        assert_eq!(detail["status"], "unverified");
        assert_eq!(detail["evidence_ids"][0], "ev_1");

        // Re-observation: same row, max severity, evidence union.
        input.severity = "critical".into();
        input.evidence_id = Some("ev_2".into());
        let (second, is_new) = store.upsert_finding(&input).unwrap();
        assert!(!is_new && second.id == first.id && second.seen_count == 2);
        assert_eq!(second.severity, "critical");
        assert_eq!(second.evidence_ids.len(), 2);
        assert_eq!(store.finding_observations(&first.id).unwrap().len(), 2);
        assert_eq!(
            store
                .list_findings(&FindingFilter::default())
                .unwrap()
                .len(),
            1
        );

        // Status machine: illegal jump refused, force needs reason,
        // FP needs notes, validated needs evidence.
        let mut manual = finding_input();
        manual.source_class = "manual".into();
        manual.rule_id = None;
        manual.title = "Manual issue".into();
        manual.asset = "example.com/x".into();
        manual.status = "candidate".into();
        manual.evidence_id = None;
        manual.session_id = None;
        let (m, _) = store.upsert_finding(&manual).unwrap();
        assert!(
            store
                .set_finding_status(&m.id, "reported", None, None, false, None)
                .is_err(),
            "candidate -> reported illegal"
        );
        assert!(
            store
                .set_finding_status(&m.id, "reported", None, None, true, None)
                .is_err(),
            "force without reason refused"
        );
        assert!(
            store
                .set_finding_status(&m.id, "validated", None, None, false, None)
                .is_err(),
            "validated without evidence refused"
        );
        // DH-10: bare evidence id no longer promotes.
        assert!(
            store
                .set_finding_status(&m.id, "validated", Some("ev_9"), None, false, None)
                .is_err(),
            "validated without proof refused even with evidence"
        );
        store
            .add_proof(&m.id, None, None, None, Some("ev_9"), None, "validation")
            .unwrap();
        let m = store
            .set_finding_status(&m.id, "validated", Some("ev_9"), None, false, None)
            .unwrap();
        assert_eq!(m.status, "validated");
        assert!(
            store
                .set_finding_status(&m.id, "rejected-false-positive", None, None, false, None)
                .is_err(),
            "FP without notes refused"
        );
        let m = store
            .set_finding_status(
                &m.id,
                "rejected-false-positive",
                None,
                Some("synthetic fixture value"),
                false,
                None,
            )
            .unwrap();
        let detail: serde_json::Value = serde_json::from_str(&m.detail_json).unwrap();
        assert_eq!(detail["false_positive_notes"], "synthetic fixture value");

        // Walk first finding to resolved, re-observe -> regressed.
        store
            .add_proof(&first.id, None, None, None, None, None, "adapter")
            .unwrap();
        let f = store
            .set_finding_status(&first.id, "validated", None, None, false, None)
            .unwrap();
        let f = store
            .set_finding_status(&f.id, "reported", None, None, false, None)
            .unwrap();
        let f = store
            .set_finding_status(&f.id, "resolved", None, None, false, None)
            .unwrap();
        assert!(f.regressed_at.is_none());
        let (again, _) = store.upsert_finding(&finding_input()).unwrap();
        assert_eq!(again.status, "resolved", "status never auto-changed");
        assert!(again.regressed_at.is_some(), "regression flagged");

        // Merge unions observations/evidence, deletes other.
        let merged = store.merge_findings(&first.id, &m.id).unwrap();
        assert_eq!(merged.id, first.id);
        assert!(merged.evidence_ids.contains(&"ev_9".to_string()));
        assert_eq!(
            store
                .list_findings(&FindingFilter::default())
                .unwrap()
                .len(),
            1
        );
        assert!(store.get_finding(&m.id).is_err());
        // Filters + prefix resolution.
        let filtered = store
            .list_findings(&FindingFilter {
                status: Some("resolved".into()),
                session_id: Some("sess_F".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(filtered.len(), 1);
        let prefix = &first.id[..10];
        assert_eq!(store.get_finding(prefix).unwrap().id, first.id);
        assert!(store.audit_verify().unwrap().ok);
    }

    #[test]
    fn memory_secret_rejection_retrieval_caps_and_forget() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let proj_a = store.ensure_project("hash-a", "scope", Some("A")).unwrap();
        let proj_b = store.ensure_project("hash-b", "scope", Some("B")).unwrap();
        assert_eq!(
            store.ensure_project("hash-a", "scope", None).unwrap().id,
            proj_a.id,
            "upsert by key_hash"
        );

        // Secret shapes rejected, never stored.
        for body in [
            "key is sk-1234567890abcdef",
            "token ghp_1234567890abcdef",
            "aws AKIA1234567890ABCDEF",
            "Authorization: bearer abcdef123456",
            "api_key = hunter2hunter2",
            "-----BEGIN PRIVATE KEY-----",
        ] {
            let err = store.add_memory(&MemoryInput {
                title: "note".into(),
                body: body.into(),
                ..Default::default()
            });
            assert!(err.is_err(), "should reject: {body}");
        }
        assert_eq!(store.list_memory(None, true, 100).unwrap().len(), 0);
        assert!(contains_secret_pattern(
            "password: correcthorsebatterystaple"
        ));
        assert!(!contains_secret_pattern(
            "password policy requires rotation"
        ));
        assert!(!contains_secret_pattern("api_key = [REDACTED]"));
        // Live Phase 8 false positive: already-redacted finding
        // title, incl. Markdown-escaped brackets as rendered.
        assert!(!contains_secret_pattern(
            "rustysec-verify-hardcoded-api-key: [REDACTED] api_key assignment (live verification fixture rule)"
        ));
        assert!(!contains_secret_pattern(
            r"hardcoded-api-key: \[REDACTED\] api_key assignment"
        ));
        assert!(!contains_secret_pattern("api_key = \\[REDACTED\\]"));
        assert!(!contains_secret_pattern("task-abcdefgh1234 risk-abcdefgh"));
        // Real key-shaped values still block.
        assert!(contains_secret_pattern("api_key = abcdefgh12345678"));
        assert!(contains_secret_pattern("key sk-abcdefgh12345678"));

        let add = |project: Option<String>, title: &str, body: &str, tags: Vec<&str>| {
            store
                .add_memory(&MemoryInput {
                    project_id: project,
                    kind: "false-positive-note".into(),
                    title: title.into(),
                    body: body.into(),
                    tags: tags.iter().map(|s| s.to_string()).collect(),
                    ..Default::default()
                })
                .unwrap()
        };
        let a_item = add(
            Some(proj_a.id.clone()),
            "generic-api-key fixture",
            "generic api key in config is a synthetic fixture value",
            vec!["gitleaks"],
        );
        add(
            Some(proj_b.id.clone()),
            "generic-api-key other project",
            "generic api key elsewhere",
            vec![],
        );
        add(
            None,
            "global preference",
            "operator prefers concise reports",
            vec![],
        );
        let expired = store
            .add_memory(&MemoryInput {
                project_id: Some(proj_a.id.clone()),
                title: "old generic note".into(),
                body: "generic api key expired note".into(),
                expires_at: Some("2000-01-01T00:00:00Z".into()),
                ..Default::default()
            })
            .unwrap();

        // Retrieval: project A + global only, expired excluded.
        let hits = store
            .retrieve_memory(Some(&proj_a.id), "generic api key gitleaks", 8, 600, 0.35)
            .unwrap();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].memory.id, a_item.id);
        assert!(hits[0].score >= 0.35);
        // Use count recorded.
        assert_eq!(store.get_memory(&a_item.id).unwrap().use_count, 1);
        // Expired listed only on request.
        assert!(
            store
                .list_memory(Some(&proj_a.id), false, 100)
                .unwrap()
                .iter()
                .all(|m| m.id != expired.id)
        );
        assert!(
            store
                .list_memory(Some(&proj_a.id), true, 100)
                .unwrap()
                .iter()
                .any(|m| m.id == expired.id)
        );
        // Caps: item cap and token cap both bind.
        for i in 0..5 {
            add(
                Some(proj_a.id.clone()),
                &format!("deploy note {i}"),
                &"deploy pipeline uses blue green rollout ".repeat(10),
                vec!["deploy"],
            );
        }
        let hits = store
            .retrieve_memory(Some(&proj_a.id), "deploy pipeline", 2, 600, 0.1)
            .unwrap();
        assert_eq!(hits.len(), 2, "item cap");
        let hits = store
            .retrieve_memory(Some(&proj_a.id), "deploy pipeline", 8, 60, 0.1)
            .unwrap();
        assert!(hits.len() < 5, "token cap: {}", hits.len());
        assert!(hits.iter().map(|h| h.est_tokens).sum::<u64>() <= 60);
        // Below threshold: nothing injected.
        let hits = store
            .retrieve_memory(Some(&proj_a.id), "quantum chromodynamics", 8, 600, 0.35)
            .unwrap();
        assert!(hits.is_empty());
        // Forget: hard delete, audit without body.
        store.forget_memory(&a_item.id).unwrap();
        assert!(store.get_memory(&a_item.id).is_err());
        let detail: String = store
            .conn
            .query_row(
                "SELECT detail_redacted_json FROM audit_events
                 WHERE event_type = 'memory_forgotten'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!detail.contains("synthetic"), "{detail}");
        assert!(store.audit_verify().unwrap().ok);
    }

    #[test]
    fn session_state_summaries_and_delete_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let proj = store.ensure_project("hash-x", "audit-root", None).unwrap();
        store.create_session("sess_D", "audit", "assisted").unwrap();
        store.create_task("task_D", "sess_D").unwrap();
        store.set_session_project("sess_D", Some(&proj.id)).unwrap();
        store.rename_session("sess_D", Some("lab scan")).unwrap();
        store
            .save_session_state(
                "sess_D",
                "{\"schema_version\":\"working-memory/v1\",\"x\":1}",
            )
            .unwrap();
        let state = store.load_session_state("sess_D").unwrap().unwrap();
        assert_eq!(state.schema_version, "working-memory/v1");
        store
            .save_task_summary(
                "task_D",
                "sess_D",
                "{\"outcome\":\"completed\"}",
                Some("scan with sk-1234567890abcdef inside"),
                Some("done"),
                Some("2026-12-10T00:00:00Z"),
                Some("2026-12-10T00:01:00Z"),
            )
            .unwrap();
        let tasks = store.session_tasks("sess_D").unwrap();
        assert!(
            !tasks[0].prompt_redacted.as_ref().unwrap().contains("sk-"),
            "prompt redacted before persist"
        );
        assert_eq!(store.list_task_summaries("sess_D", 3).unwrap().len(), 1);
        store
            .insert_usage(&UsageRow {
                id: "usage_D".into(),
                session_id: "sess_D".into(),
                task_id: "task_D".into(),
                provider: "p".into(),
                model: "m".into(),
                tier: "standard".into(),
                phase: "analysis".into(),
                input_tokens: 100,
                output_tokens: 50,
                cached_tokens: 0,
                estimated_cost_usd: 0.0,
                estimated: false,
                api_calls: 1,
                latency_ms: None,
                routing_reason: None,
                est_input_tokens: None,
                est_output_tokens: None,
                created_at: "2026-12-10T00:00:00Z".into(),
            })
            .unwrap();
        let ev = store
            .write_evidence("sess_D", None, "ev_D", b"raw", "h", false, false)
            .unwrap();
        let ev_abs = store.data_dir().join(&ev.path);
        let mut input = finding_input();
        input.session_id = Some("sess_D".into());
        input.evidence_id = Some("ev_D".into());
        let (finding, _) = store.upsert_finding(&input).unwrap();
        let mem = store
            .add_memory(&MemoryInput {
                title: "note".into(),
                body: "engagement fact".into(),
                source_session_id: Some("sess_D".into()),
                ..Default::default()
            })
            .unwrap();
        store
            .insert_audit_event(&audit_row(
                "audit_D",
                Some("sess_D"),
                "2026-12-10T00:02:00Z",
            ))
            .unwrap();
        let listed = store.list_sessions(false, Some(&proj.id), 10).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].findings_count, 1);
        assert_eq!(listed[0].input_tokens, 100);

        let report = store.delete_session("sess_D", false).unwrap();
        assert_eq!(report.tasks, 1);
        assert_eq!(report.evidence_files_removed, 1);
        assert_eq!(report.findings_kept, 1);
        assert_eq!(report.memory_provenance_nulled, 1);
        assert!(!ev_abs.exists(), "evidence file removed");
        assert!(store.get_session("sess_D").is_err());
        assert!(store.load_session_state("sess_D").unwrap().is_none());
        // Finding kept, observation link nulled, evidence link kept
        // (dangling, disclosed).
        let kept = store.get_finding(&finding.id).unwrap();
        assert_eq!(kept.evidence_ids, vec!["ev_D".to_string()]);
        assert!(
            store.finding_observations(&finding.id).unwrap()[0]
                .session_id
                .is_none()
        );
        assert!(
            store
                .get_memory(&mem.id)
                .unwrap()
                .source_session_id
                .is_none()
        );
        // Audit survives incl. deletion record; chain still verifies.
        let types = store.audit_event_types("sess_D").unwrap();
        assert!(types.contains(&"test_event".to_string()), "{types:?}");
        let deleted_detail: String = store
            .conn
            .query_row(
                "SELECT detail_redacted_json FROM audit_events
                 WHERE event_type = 'session_deleted'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(deleted_detail.contains("sess_D"));
        assert!(store.audit_verify().unwrap().ok);
        assert!(store.data_check().unwrap().foreign_key_violations == 0);
    }

    #[test]
    fn prune_dry_run_apply_and_audit_reanchor() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let now = "2026-12-10T12:00:00Z";
        store
            .create_session("sess_old", "audit", "assisted")
            .unwrap();
        store.create_task("task_old", "sess_old").unwrap();
        store
            .create_session("sess_new", "audit", "assisted")
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE sessions SET status = 'idle',
                     updated_at = '2026-01-01T00:00:00Z' WHERE id = 'sess_old'",
                [],
            )
            .unwrap();
        let ev = store
            .write_evidence("sess_new", None, "ev_old", b"old", "h", false, false)
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE evidence SET created_at = '2026-01-01T00:00:00Z'
                 WHERE id = 'ev_old'",
                [],
            )
            .unwrap();
        let ev_abs = store.data_dir().join(&ev.path);
        // Old chained audit events + one recent.
        for (id, created) in [
            ("audit_old1", "2025-01-01T00:00:00Z"),
            ("audit_old2", "2025-01-02T00:00:00Z"),
            ("audit_recent", "2026-12-01T00:00:00Z"),
        ] {
            store
                .insert_audit_event(&audit_row(id, None, created))
                .unwrap();
        }
        store
            .cache_put(&CacheEntry {
                key: "expired".into(),
                kind: "tool-output".into(),
                tool: None,
                target: None,
                scope_hash: "s".into(),
                payload_json: Some("{}".into()),
                payload_ref: None,
                evidence_id: None,
                size_bytes: 2,
                created_at: "2026-01-01T00:00:00Z".into(),
                expires_at: "2026-01-02T00:00:00Z".into(),
                last_accessed_at: "2026-01-01T00:00:00Z".into(),
                hit_count: 0,
            })
            .unwrap();
        // Findings/memory are never pruned.
        let (finding, _) = store.upsert_finding(&finding_input()).unwrap();
        let mem = store
            .add_memory(&MemoryInput {
                title: "keep".into(),
                body: "keep me".into(),
                ..Default::default()
            })
            .unwrap();

        let plan = store.prune_plan(90, 365, 180, now).unwrap();
        assert_eq!(plan.evidence_ids, vec!["ev_old".to_string()]);
        assert_eq!(plan.audit_ids.len(), 2);
        assert!(plan.audit_last_pruned_hash.is_some());
        assert_eq!(plan.session_ids, vec!["sess_old".to_string()]);
        assert_eq!(plan.cache_expired, 1);
        // Dry run deleted nothing.
        assert!(ev_abs.exists());
        assert!(store.get_session("sess_old").is_ok());
        assert_eq!(store.data_status().unwrap().audit_events, 4); // 3 seeded + memory_added

        let report = store.prune_apply(&plan).unwrap();
        assert_eq!(report.evidence_deleted, 1);
        assert_eq!(report.audit_deleted, 2);
        assert_eq!(report.sessions_deleted, 1);
        assert_eq!(report.cache_deleted, 1);
        assert!(!ev_abs.exists());
        assert!(store.get_session("sess_old").is_err());
        assert!(store.get_session("sess_new").is_ok());
        assert!(store.get_finding(&finding.id).is_ok(), "findings kept");
        assert!(store.get_memory(&mem.id).is_ok(), "memory kept");
        // Chain verifies across the prune re-anchor.
        let v = store.audit_verify().unwrap();
        assert!(v.ok, "{v:?}");
        let anchor: String = store
            .conn
            .query_row(
                "SELECT detail_redacted_json FROM audit_events
                 WHERE event_type = 'audit_pruned'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(anchor.contains("last_pruned_hash"), "{anchor}");
    }

    #[test]
    fn record_validation_promotion_negative_and_regression() {
        // Phase 10 Wave C (DX-14): promotion only on positive
        // probe evidence; negative never auto-false-positives;
        // positive against resolved sets regressed_at.
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let (row, _) = store.upsert_finding(&finding_input()).unwrap();
        assert_eq!(row.status, "unverified");
        // Negative attempt: evidence linked, status unchanged.
        let row = store
            .record_validation(
                &row.id,
                "ev_probe1",
                &serde_json::json!({"class": "xss-reflected", "verdict": "negative"}),
                false,
            )
            .unwrap();
        assert_eq!(row.status, "unverified");
        assert!(row.evidence_ids.contains(&"ev_probe1".to_string()));
        // Positive attempt: promoted with probe evidence.
        let row = store
            .record_validation(
                &row.id,
                "ev_probe2",
                &serde_json::json!({"class": "xss-reflected", "verdict": "positive"}),
                true,
            )
            .unwrap();
        assert_eq!(row.status, "validated");
        let detail: serde_json::Value = serde_json::from_str(&row.detail_json).unwrap();
        assert_eq!(detail["validation_attempts"].as_array().unwrap().len(), 2);
        assert_eq!(detail["validation_attempts"][1]["status_to"], "validated");
        // Resolved + positive probe: regressed, status kept.
        let row = store
            .set_finding_status(&row.id, "reported", None, None, false, None)
            .unwrap();
        let row = store
            .set_finding_status(&row.id, "resolved", None, None, false, None)
            .unwrap();
        assert!(row.regressed_at.is_none());
        let row = store
            .record_validation(
                &row.id,
                "ev_probe3",
                &serde_json::json!({"class": "xss-reflected", "verdict": "positive"}),
                true,
            )
            .unwrap();
        assert_eq!(row.status, "resolved");
        assert!(row.regressed_at.is_some());
    }

    #[test]
    fn backup_validate_open_roundtrip_and_data_ops() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        store.create_session("sess_B", "learn", "assisted").unwrap();
        let backup_path = dir.path().join("backup.db");
        let report = store.backup_to(&backup_path).unwrap();
        assert_eq!(report.schema_version, crate::CURRENT_SCHEMA_VERSION);
        assert_eq!(report.sha256.len(), 64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&backup_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert!(store.backup_to(&backup_path).is_err(), "no overwrite");
        let validated = Store::validate_backup_file(&backup_path).unwrap();
        assert_eq!(validated.sha256, report.sha256);
        // Opening the backup as a store sees the data.
        let restored = Store::open(&backup_path).unwrap();
        assert!(restored.get_session("sess_B").is_ok());
        drop(restored);
        // Newer-schema backup refused by validation.
        {
            let conn = Connection::open(&backup_path).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES (99, 'x')",
                [],
            )
            .unwrap();
        }
        assert!(matches!(
            Store::validate_backup_file(&backup_path),
            Err(StorageError::NewerDb { found: 99, .. })
        ));

        // data status/check incl. orphan + dangling detection.
        let status = store.data_status().unwrap();
        assert_eq!(status.schema_version, crate::CURRENT_SCHEMA_VERSION);
        assert_eq!(status.sessions, 1);
        assert!(store.data_check().unwrap().ok);
        let orphan_dir = store.data_dir().join("evidence/sess_B");
        std::fs::create_dir_all(&orphan_dir).unwrap();
        std::fs::write(orphan_dir.join("ev_ORPHAN.txt"), b"x").unwrap();
        let check = store.data_check().unwrap();
        assert!(
            !check.ok && check.orphan_evidence_files.len() == 1,
            "{check:?}"
        );
        std::fs::remove_file(orphan_dir.join("ev_ORPHAN.txt")).unwrap();
        let ev = store
            .write_evidence("sess_B", None, "ev_GONE", b"y", "h", false, false)
            .unwrap();
        std::fs::remove_file(store.data_dir().join(&ev.path)).unwrap();
        let check = store.data_check().unwrap();
        assert_eq!(check.dangling_evidence_rows, vec!["ev_GONE".to_string()]);

        let (before, after) = store.vacuum().unwrap();
        assert!(before > 0 && after > 0);
        assert_eq!(store.cache_clear().unwrap(), 0);
        assert!(store.cache_list(10).unwrap().is_empty());
    }

    #[test]
    fn resolve_id_prefix_and_ambiguity() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        store
            .create_session("sess_AAAA1111", "learn", "assisted")
            .unwrap();
        store
            .create_session("sess_AAAA2222", "learn", "assisted")
            .unwrap();
        assert_eq!(
            store.resolve_id("sessions", "sess_AAAA1").unwrap(),
            "sess_AAAA1111"
        );
        assert!(matches!(
            store.resolve_id("sessions", "sess_AAAA"),
            Err(StorageError::Ambiguous(_))
        ));
        assert!(matches!(
            store.resolve_id("sessions", "sess_ZZZZ"),
            Err(StorageError::NotFound(_))
        ));
        assert!(store.resolve_id("usage_records", "x").is_err());
    }
}
