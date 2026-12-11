//! Five read-only, path-confined filesystem tools (D2-3). No write tool
//! exists in Phase 2. Outputs are capped, redacted in the envelope, and raw
//! slices go to evidence via the gate.

use crate::envelope::{Counts, ErrorCode};
use crate::{PreparedCall, RateLimitClass, ScopeCheck, Tool, ToolError, ToolOutcome, ToolSpec};
use rustysec_core::{Mode, RiskClass};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

const ALL_MODES: &[Mode] = &[Mode::Learn, Mode::Lab, Mode::BugBounty, Mode::Audit];
const WORK_MODES: &[Mode] = &[Mode::Lab, Mode::BugBounty, Mode::Audit];

fn spec(
    name: &'static str,
    description: &'static str,
    parameters: Value,
    allowed_modes: &'static [Mode],
) -> ToolSpec {
    ToolSpec {
        name,
        description,
        parameters,
        risk_class: RiskClass::ReadOnly,
        allowed_modes,
        timeout_default: Duration::from_secs(30),
        timeout_max: Duration::from_secs(300),
        rate_limit_class: RateLimitClass::Local,
    }
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: &Value) -> Result<T, ToolError> {
    serde_json::from_value(args.clone())
        .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))
}

fn check_path(path: &str) -> Result<(), ToolError> {
    if path.trim().is_empty() || path.contains('\0') {
        return Err(ToolError::validation("path must be a non-empty string"));
    }
    Ok(())
}

fn cap_raw(mut raw: Vec<u8>, cap: usize) -> (Vec<u8>, bool) {
    if raw.len() > cap {
        raw.truncate(cap);
        (raw, true)
    } else {
        (raw, false)
    }
}

fn missing(path: &Path) -> ToolOutcome {
    ToolOutcome::error(
        ErrorCode::ToolFailed,
        format!("path does not exist: {}", path.display()),
    )
}

fn prepared(
    tool: &'static str,
    target: String,
    args: &Value,
    normalized_args: Value,
    scope_paths: Vec<String>,
    execute: crate::ExecuteFn,
) -> PreparedCall {
    PreparedCall {
        tool: tool.to_string(),
        risk_class: RiskClass::ReadOnly,
        target: Some(target),
        canonical_args: normalized_args.to_string(),
        normalized_args,
        args_redacted: args.clone(),
        scope_check: ScopeCheck::Filesystem(scope_paths),
        cache_extra: Vec::new(),
        revalidate: false,
        auth: None,
        requires_privilege: false,
        execute,
    }
}

// ------------------------------------------------------------------- fs_list

pub struct FsList;
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    #[serde(default = "dot")]
    path: String,
    #[serde(default = "one")]
    max_depth: u64,
    #[serde(default)]
    include_hidden: bool,
}
fn dot() -> String {
    ".".into()
}
fn one() -> u64 {
    1
}

impl Tool for FsList {
    fn spec(&self) -> ToolSpec {
        spec(
            "fs_list",
            "List a directory inside the configured roots (metadata only, capped).",
            json!({"type":"object","properties":{
                "path":{"type":"string","default":"."},
                "max_depth":{"type":"integer","minimum":1,"maximum":3,"default":1},
                "include_hidden":{"type":"boolean","default":false}},
                "additionalProperties":false}),
            ALL_MODES,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: ListArgs = parse_args(args)?;
        check_path(&a.path)?;
        if !(1..=3).contains(&a.max_depth) {
            return Err(ToolError::validation("max_depth must be in 1..=3"));
        }
        let target = a.path.clone();
        Ok(prepared(
            "fs_list",
            target.clone(),
            args,
            serde_json::to_value(&a).unwrap_or_else(|_| args.clone()),
            vec![a.path.clone()],
            Box::new(move |ctx, resolved| {
                let root = &resolved[0];
                if !root.exists() {
                    return missing(root);
                }
                if !root.is_dir() {
                    return ToolOutcome::error(
                        ErrorCode::ToolFailed,
                        format!("not a directory: {}", root.display()),
                    );
                }
                // Filtering depth (plan §8): group by kind/extension
                // with counts, largest/recent highlights, capped
                // entry list; the full listing goes to evidence.
                struct Entry {
                    rel: String,
                    kind: &'static str,
                    size: u64,
                    mtime_nanos: u128,
                }
                let mut all: Vec<Entry> = Vec::new();
                let mut raw = String::new();
                let mut scan_capped = false;
                let mut stack: Vec<(PathBuf, u64)> = vec![(root.clone(), 0)];
                while let Some((dir, depth)) = stack.pop() {
                    let Ok(read) = std::fs::read_dir(&dir) else {
                        continue;
                    };
                    let mut items: Vec<PathBuf> =
                        read.filter_map(|e| e.ok().map(|e| e.path())).collect();
                    items.sort();
                    for path in items {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default();
                        if !a.include_hidden && name.starts_with('.') {
                            continue;
                        }
                        if all.len() >= 5000 {
                            scan_capped = true;
                            break;
                        }
                        let meta = std::fs::symlink_metadata(&path).ok();
                        let kind = match &meta {
                            Some(m) if m.file_type().is_symlink() => "symlink",
                            Some(m) if m.is_dir() => "dir",
                            Some(_) => "file",
                            None => "unknown",
                        };
                        let rel = path
                            .strip_prefix(root)
                            .map(|p| p.to_string_lossy().to_string())
                            .unwrap_or_else(|_| name.clone());
                        raw.push_str(&format!("{kind} {rel}\n"));
                        all.push(Entry {
                            rel,
                            kind,
                            size: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                            mtime_nanos: meta
                                .as_ref()
                                .and_then(|m| m.modified().ok())
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| d.as_nanos())
                                .unwrap_or(0),
                        });
                        if kind == "dir" && depth + 1 < a.max_depth {
                            stack.push((path, depth + 1));
                        }
                    }
                    if scan_capped {
                        break;
                    }
                }
                all.sort_by(|x, y| x.rel.cmp(&y.rel));
                let total = all.len() as u64;
                let mut by_kind: std::collections::BTreeMap<&str, u64> = Default::default();
                let mut by_ext: std::collections::BTreeMap<String, (u64, u64)> = Default::default();
                for e in &all {
                    *by_kind.entry(e.kind).or_default() += 1;
                    if e.kind == "file" {
                        let ext = Path::new(&e.rel)
                            .extension()
                            .map(|x| x.to_string_lossy().to_ascii_lowercase())
                            .unwrap_or_else(|| "(none)".to_string());
                        let slot = by_ext.entry(ext).or_default();
                        slot.0 += 1;
                        slot.1 += e.size;
                    }
                }
                let mut ext_groups: Vec<(String, u64, u64)> =
                    by_ext.into_iter().map(|(k, (c, b))| (k, c, b)).collect();
                ext_groups.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
                let ext_total = ext_groups.len() as u64;
                let by_extension: Vec<Value> = ext_groups
                    .iter()
                    .take(8)
                    .map(|(ext, count, bytes)| {
                        json!({"extension": ext, "count": count, "bytes": bytes})
                    })
                    .collect();
                let mut largest: Vec<&Entry> = all.iter().filter(|e| e.kind == "file").collect();
                largest.sort_by(|x, y| y.size.cmp(&x.size).then(x.rel.cmp(&y.rel)));
                let largest: Vec<Value> = largest
                    .iter()
                    .take(3)
                    .map(|e| json!({"path": e.rel, "size_bytes": e.size}))
                    .collect();
                let mut recent: Vec<&Entry> = all.iter().collect();
                recent.sort_by(|x, y| y.mtime_nanos.cmp(&x.mtime_nanos).then(x.rel.cmp(&y.rel)));
                let recent: Vec<&str> = recent.iter().take(3).map(|e| e.rel.as_str()).collect();
                let entries: Vec<Value> = all
                    .iter()
                    .take(12)
                    .map(|e| json!({"path": e.rel, "kind": e.kind, "size_bytes": e.size}))
                    .collect();
                let shown = entries.len() as u64;
                let files = by_kind.get("file").copied().unwrap_or(0);
                let dirs = by_kind.get("dir").copied().unwrap_or(0);
                let (raw, truncated) = cap_raw(raw.into_bytes(), ctx.capture_cap_bytes);
                let mut outcome = ToolOutcome::ok(
                    format!("{total} entries under {target} ({files} files, {dirs} dirs)"),
                    json!({
                        "entries": entries,
                        "by_kind": by_kind,
                        "by_extension": by_extension,
                        "extension_groups_total": ext_total,
                        "largest": largest,
                        "recent": recent,
                        "scan_capped": scan_capped,
                    }),
                    Counts {
                        total,
                        shown,
                        truncated: shown < total || scan_capped,
                    },
                    raw,
                );
                outcome.raw_truncated = truncated;
                outcome
            }),
        ))
    }
}

// ------------------------------------------------------------------- fs_read

pub struct FsRead;
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReadArgs {
    path: String,
    #[serde(default = "one")]
    start_line: u64,
    #[serde(default = "default_read_lines")]
    max_lines: u64,
}
fn default_read_lines() -> u64 {
    200
}

impl Tool for FsRead {
    fn spec(&self) -> ToolSpec {
        spec(
            "fs_read",
            "Read a line range of a text file inside the roots (max 200 lines).",
            json!({"type":"object","properties":{
                "path":{"type":"string"},
                "start_line":{"type":"integer","minimum":1,"default":1},
                "max_lines":{"type":"integer","minimum":1,"maximum":200,"default":200}},
                "required":["path"],"additionalProperties":false}),
            ALL_MODES,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: ReadArgs = parse_args(args)?;
        check_path(&a.path)?;
        if a.start_line == 0 {
            return Err(ToolError::validation("start_line must be >= 1"));
        }
        if !(1..=200).contains(&a.max_lines) {
            return Err(ToolError::validation("max_lines must be in 1..=200"));
        }
        let target = a.path.clone();
        Ok(prepared(
            "fs_read",
            target.clone(),
            args,
            serde_json::to_value(&a).unwrap_or_else(|_| args.clone()),
            vec![a.path.clone()],
            Box::new(move |ctx, resolved| {
                let path = &resolved[0];
                if !path.exists() {
                    return missing(path);
                }
                if !path.is_file() {
                    return ToolOutcome::error(
                        ErrorCode::ToolFailed,
                        format!("not a file: {}", path.display()),
                    );
                }
                let file = match std::fs::File::open(path) {
                    Ok(f) => f,
                    Err(e) => {
                        return ToolOutcome::error(
                            ErrorCode::ToolFailed,
                            format!("cannot open {}: {e}", path.display()),
                        );
                    }
                };
                let mut reader = BufReader::new(file);
                // Binary detection on the first chunk.
                let head = reader.fill_buf().unwrap_or(&[]).to_vec();
                if head.iter().take(8192).any(|b| *b == 0) {
                    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                    return ToolOutcome::ok(
                        format!("binary file, {size} bytes (content not shown)"),
                        json!({"binary": true, "size_bytes": size}),
                        Counts::new(0, 0),
                        Vec::new(),
                    );
                }
                let mut lines: Vec<Value> = Vec::new();
                let mut raw = String::new();
                let mut total: u64 = 0;
                let mut secret = false;
                let mut byte_cap_hit = false;
                let mut long_line_truncated = false;
                for line in reader.lines() {
                    total += 1;
                    let Ok(line) = line else { break };
                    if total >= a.start_line && (lines.len() as u64) < a.max_lines {
                        if raw.len() + line.len() > 16 * 1024 {
                            byte_cap_hit = true;
                            continue;
                        }
                        if crate::contains_secret_patterns(&line) {
                            secret = true;
                        }
                        raw.push_str(&line);
                        raw.push('\n');
                        // Long-line truncation, disclosed via counts
                        // + warning (plan §8); full line in evidence.
                        if line.chars().count() > 300 {
                            long_line_truncated = true;
                        }
                        lines.push(json!({
                            "n": total,
                            "text": rustysec_core::redact::truncate(
                                &rustysec_core::redact::redact(&line), 300),
                        }));
                    }
                }
                let shown = lines.len() as u64;
                let (raw_bytes, truncated) = cap_raw(raw.into_bytes(), ctx.capture_cap_bytes);
                let mut outcome = ToolOutcome::ok(
                    format!(
                        "lines {}-{} of {total} in {target}",
                        a.start_line,
                        a.start_line + shown.saturating_sub(1)
                    ),
                    json!({
                        "path": target,
                        "total_lines": total,
                        "start_line": a.start_line,
                        "lines": lines,
                        "binary": false,
                    }),
                    Counts {
                        total,
                        shown,
                        truncated: byte_cap_hit
                            || long_line_truncated
                            || a.start_line + shown - 1 < total,
                    },
                    raw_bytes,
                );
                outcome.raw_truncated = truncated;
                outcome.contains_secret_patterns = secret;
                if long_line_truncated {
                    outcome
                        .warnings
                        .push("long lines truncated at 300 chars; full text in evidence".into());
                }
                outcome
            }),
        ))
    }
}

// ----------------------------------------------------------------- fs_search

pub struct FsSearch;
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    #[serde(default = "dot")]
    path: String,
    pattern: String,
    #[serde(default = "default_matches")]
    max_matches: u64,
    #[serde(default = "default_true")]
    case_sensitive: bool,
}
fn default_matches() -> u64 {
    50
}
fn default_true() -> bool {
    true
}

impl Tool for FsSearch {
    fn spec(&self) -> ToolSpec {
        spec(
            "fs_search",
            "Regex-search text files inside the roots; matches redacted, capped at 50.",
            json!({"type":"object","properties":{
                "path":{"type":"string","default":"."},
                "pattern":{"type":"string","maxLength":512},
                "max_matches":{"type":"integer","minimum":1,"maximum":50,"default":50},
                "case_sensitive":{"type":"boolean","default":true}},
                "required":["pattern"],"additionalProperties":false}),
            ALL_MODES,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: SearchArgs = parse_args(args)?;
        check_path(&a.path)?;
        if a.pattern.is_empty() || a.pattern.chars().count() > 512 {
            return Err(ToolError::validation("pattern must be 1..=512 characters"));
        }
        if !(1..=50).contains(&a.max_matches) {
            return Err(ToolError::validation("max_matches must be in 1..=50"));
        }
        let regex = regex::RegexBuilder::new(&a.pattern)
            .case_insensitive(!a.case_sensitive)
            .size_limit(1 << 20)
            .dfa_size_limit(1 << 20)
            .build()
            .map_err(|e| ToolError::validation(format!("invalid regex pattern: {e}")))?;
        let target = a.path.clone();
        Ok(prepared(
            "fs_search",
            target.clone(),
            args,
            serde_json::to_value(&a).unwrap_or_else(|_| args.clone()),
            vec![a.path.clone()],
            Box::new(move |ctx, resolved| {
                let root = &resolved[0];
                if !root.exists() {
                    return missing(root);
                }
                let mut files: Vec<PathBuf> = Vec::new();
                if root.is_file() {
                    files.push(root.clone());
                } else {
                    let mut stack = vec![root.clone()];
                    while let Some(dir) = stack.pop() {
                        let Ok(read) = std::fs::read_dir(&dir) else {
                            continue;
                        };
                        for entry in read.filter_map(|e| e.ok()) {
                            let path = entry.path();
                            let name = entry.file_name().to_string_lossy().to_string();
                            if name == ".git" {
                                continue;
                            }
                            let ft = entry.file_type().ok();
                            if ft.map(|t| t.is_dir()).unwrap_or(false) {
                                if files.len() < 2000 {
                                    stack.push(path);
                                }
                            } else if ft.map(|t| t.is_file()).unwrap_or(false) {
                                files.push(path);
                            }
                            if files.len() >= 2000 {
                                break;
                            }
                        }
                    }
                }
                files.sort();
                // Filtering depth (plan §8): dedup identical lines,
                // group by file with match counts, cap files/lines
                // shown; every match goes to evidence raw.
                struct FileMatches {
                    path: String,
                    count: u64,
                    lines: Vec<Value>,
                }
                let mut grouped: Vec<FileMatches> = Vec::new();
                let mut seen_texts: std::collections::HashSet<String> = Default::default();
                let mut duplicate_lines: u64 = 0;
                let mut raw = String::new();
                let mut total: u64 = 0;
                let mut scanned: u64 = 0;
                let mut secret = false;
                for file in &files {
                    if std::fs::metadata(file).map(|m| m.len()).unwrap_or(0) > 2 * 1024 * 1024 {
                        continue;
                    }
                    let Ok(mut f) = std::fs::File::open(file) else {
                        continue;
                    };
                    let mut buf = Vec::new();
                    if f.read_to_end(&mut buf).is_err() {
                        continue;
                    }
                    if buf.iter().take(8192).any(|b| *b == 0) {
                        continue; // binary
                    }
                    scanned += 1;
                    let text = String::from_utf8_lossy(&buf);
                    let rel = file
                        .strip_prefix(root)
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|_| file.to_string_lossy().to_string());
                    let mut group: Option<FileMatches> = None;
                    for (i, line) in text.lines().enumerate() {
                        if regex.is_match(line) {
                            total += 1;
                            if crate::contains_secret_patterns(line) {
                                secret = true;
                            }
                            raw.push_str(&format!("{rel}:{}:{line}\n", i + 1));
                            let g = group.get_or_insert_with(|| FileMatches {
                                path: rel.clone(),
                                count: 0,
                                lines: Vec::new(),
                            });
                            g.count += 1;
                            let trimmed = line.trim();
                            if !seen_texts.insert(trimmed.to_string()) {
                                duplicate_lines += 1;
                            } else if g.lines.len() < 2 {
                                g.lines.push(json!({
                                    "line": i + 1,
                                    "text": rustysec_core::redact::truncate(
                                        &rustysec_core::redact::redact(trimmed), 120),
                                }));
                            }
                        }
                    }
                    if let Some(g) = group {
                        grouped.push(g);
                    }
                }
                let files_with_matches = grouped.len() as u64;
                grouped.sort_by(|x, y| y.count.cmp(&x.count).then(x.path.cmp(&y.path)));
                let mut shown: u64 = 0;
                let files_shown: Vec<Value> = grouped
                    .iter()
                    .take(6)
                    .map(|g| {
                        // max_matches still bounds total lines shown.
                        let mut lines = Vec::new();
                        for line in &g.lines {
                            if shown < a.max_matches {
                                lines.push(line.clone());
                                shown += 1;
                            }
                        }
                        json!({"path": g.path, "match_count": g.count, "lines": lines})
                    })
                    .collect();
                let (raw_bytes, truncated) = cap_raw(raw.into_bytes(), ctx.capture_cap_bytes);
                let mut outcome = ToolOutcome::ok(
                    format!(
                        "{total} matches in {files_with_matches} files ({scanned} scanned) under {target}"
                    ),
                    json!({
                        "files": files_shown,
                        "files_with_matches": files_with_matches,
                        "files_scanned": scanned,
                        "duplicate_lines": duplicate_lines,
                    }),
                    Counts::new(total, shown),
                    raw_bytes,
                );
                outcome.raw_truncated = truncated;
                outcome.contains_secret_patterns = secret;
                outcome
            }),
        ))
    }
}

// ------------------------------------------------------------------- fs_hash

pub struct FsHash;
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HashArgs {
    path: String,
}

impl Tool for FsHash {
    fn spec(&self) -> ToolSpec {
        spec(
            "fs_hash",
            "SHA-256 hash and size of a file inside the roots.",
            json!({"type":"object","properties":{"path":{"type":"string"}},
                "required":["path"],"additionalProperties":false}),
            ALL_MODES,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: HashArgs = parse_args(args)?;
        check_path(&a.path)?;
        let target = a.path.clone();
        Ok(prepared(
            "fs_hash",
            target.clone(),
            args,
            serde_json::to_value(&a).unwrap_or_else(|_| args.clone()),
            vec![a.path.clone()],
            Box::new(move |_ctx, resolved| {
                use sha2::{Digest, Sha256};
                let path = &resolved[0];
                if !path.is_file() {
                    return missing(path);
                }
                let mut file = match std::fs::File::open(path) {
                    Ok(f) => f,
                    Err(e) => {
                        return ToolOutcome::error(
                            ErrorCode::ToolFailed,
                            format!("cannot open {}: {e}", path.display()),
                        );
                    }
                };
                let mut hasher = Sha256::new();
                let mut size: u64 = 0;
                let mut buf = [0u8; 64 * 1024];
                loop {
                    match file.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            hasher.update(&buf[..n]);
                            size += n as u64;
                        }
                        Err(e) => {
                            return ToolOutcome::error(
                                ErrorCode::ToolFailed,
                                format!("cannot read {}: {e}", path.display()),
                            );
                        }
                    }
                }
                let digest: String = hasher
                    .finalize()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                ToolOutcome::ok(
                    format!("sha256 {digest} ({size} bytes) for {target}"),
                    json!({"path": target, "sha256": digest, "size_bytes": size}),
                    Counts::new(1, 1),
                    format!("{digest}  {target}\n").into_bytes(),
                )
            }),
        ))
    }
}

// ------------------------------------------------------------------- fs_diff

pub struct FsDiff;
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DiffArgs {
    path_a: String,
    path_b: String,
    #[serde(default = "default_hunks")]
    max_hunk_lines: u64,
}
fn default_hunks() -> u64 {
    300
}

fn read_text_capped(path: &Path) -> Result<Vec<String>, Box<ToolOutcome>> {
    if !path.is_file() {
        return Err(Box::new(missing(path)));
    }
    let bytes = std::fs::read(path).map_err(|e| {
        Box::new(ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("cannot read {}: {e}", path.display()),
        ))
    })?;
    if bytes.iter().take(8192).any(|b| *b == 0) {
        return Err(Box::new(ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("binary file, diff not shown: {}", path.display()),
        )));
    }
    Ok(String::from_utf8_lossy(&bytes)
        .lines()
        .map(|s| s.to_string())
        .collect())
}

/// Line diff via LCS with a size guard; falls back to prefix/suffix trim.
fn diff_lines(a: &[String], b: &[String]) -> Vec<(char, String)> {
    let (n, m) = (a.len(), b.len());
    if n.saturating_mul(m) > 4_000_000 {
        let mut out = Vec::new();
        let mut i = 0;
        while i < n && i < m && a[i] == b[i] {
            i += 1;
        }
        let mut j = 0;
        while j < n - i && j < m - i && a[n - 1 - j] == b[m - 1 - j] {
            j += 1;
        }
        for line in &a[i..n - j] {
            out.push(('-', line.clone()));
        }
        for line in &b[i..m - j] {
            out.push(('+', line.clone()));
        }
        return out;
    }
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(('-', a[i].clone()));
            i += 1;
        } else {
            out.push(('+', b[j].clone()));
            j += 1;
        }
    }
    while i < n {
        out.push(('-', a[i].clone()));
        i += 1;
    }
    while j < m {
        out.push(('+', b[j].clone()));
        j += 1;
    }
    out
}

impl Tool for FsDiff {
    fn spec(&self) -> ToolSpec {
        spec(
            "fs_diff",
            "Unified-diff summary of two text files inside the roots (capped).",
            json!({"type":"object","properties":{
                "path_a":{"type":"string"},"path_b":{"type":"string"},
                "max_hunk_lines":{"type":"integer","minimum":1,"maximum":300,"default":300}},
                "required":["path_a","path_b"],"additionalProperties":false}),
            WORK_MODES,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: DiffArgs = parse_args(args)?;
        check_path(&a.path_a)?;
        check_path(&a.path_b)?;
        if !(1..=300).contains(&a.max_hunk_lines) {
            return Err(ToolError::validation("max_hunk_lines must be in 1..=300"));
        }
        let target = format!("{}..{}", a.path_a, a.path_b);
        Ok(prepared(
            "fs_diff",
            target,
            args,
            serde_json::to_value(&a).unwrap_or_else(|_| args.clone()),
            vec![a.path_a.clone(), a.path_b.clone()],
            Box::new(move |ctx, resolved| {
                let lines_a = match read_text_capped(&resolved[0]) {
                    Ok(v) => v,
                    Err(e) => return *e,
                };
                let lines_b = match read_text_capped(&resolved[1]) {
                    Ok(v) => v,
                    Err(e) => return *e,
                };
                let diff = diff_lines(&lines_a, &lines_b);
                let added = diff.iter().filter(|(c, _)| *c == '+').count() as u64;
                let removed = diff.iter().filter(|(c, _)| *c == '-').count() as u64;
                let mut hunks: Vec<String> = Vec::new();
                let mut raw = String::new();
                let mut secret = false;
                for (sign, line) in &diff {
                    raw.push(*sign);
                    raw.push_str(line);
                    raw.push('\n');
                    if crate::contains_secret_patterns(line) {
                        secret = true;
                    }
                    // Filtering cap (plan §8): at most 30 hunk lines
                    // in the envelope however large the request; the
                    // full diff is in evidence.
                    if (hunks.len() as u64) < a.max_hunk_lines.min(30) {
                        hunks.push(format!(
                            "{sign}{}",
                            rustysec_core::redact::truncate(
                                &rustysec_core::redact::redact(line),
                                300
                            )
                        ));
                    }
                }
                let shown = hunks.len() as u64;
                let (raw_bytes, truncated) = cap_raw(raw.into_bytes(), ctx.capture_cap_bytes);
                let mut outcome = ToolOutcome::ok(
                    format!("+{added} -{removed} lines"),
                    json!({
                        "added": added,
                        "removed": removed,
                        "files": [{
                            "path_a": a.path_a, "path_b": a.path_b,
                            "added": added, "removed": removed,
                        }],
                        "hunks": hunks,
                    }),
                    Counts::new(added + removed, shown),
                    raw_bytes,
                );
                outcome.raw_truncated = truncated;
                outcome.contains_secret_patterns = secret;
                outcome
            }),
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::policy::{DenyAll, GateConfig, MemoryAuditSink, PolicyGate};
    use crate::registry::phase2_registry;
    use rustysec_core::Autonomy;
    use std::collections::BTreeMap;

    pub fn gate_for(root: &Path, mode: Mode) -> PolicyGate {
        let roots = crate::scope::canonicalize_roots(&[root.to_path_buf()]).unwrap();
        PolicyGate::new(
            phase2_registry(),
            GateConfig {
                mode,
                autonomy: Autonomy::Assisted,
                permissions: BTreeMap::from([
                    ("read-only".into(), "auto".into()),
                    ("shell-template".into(), "approval".into()),
                ]),
                roots,
                scope: None,
                require_scope_for_network_active: true,
                default_timeout: Duration::from_secs(30),
                max_timeout: Duration::from_secs(300),
                capture_cap_bytes: 1024 * 1024,
                rate_limit_per_target_per_minute: 0,
                rate_limit_global_per_minute: 0,
                session_id: "sess_TEST".into(),
                preapproved_classes: vec![],
            },
            Box::new(MemoryAuditSink::default()),
            Box::new(MemoryAuditSink::default()),
        )
    }

    #[test]
    fn fs_tools_happy_path_and_redaction() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("app.rs"),
            "fn main() {}\nlet api_key = \"supersecretvalue123\";\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("other.rs"), "fn main() {}\nlet x = 1;\n").unwrap();
        let mut gate = gate_for(dir.path(), Mode::Audit);
        gate.set_task("task_TEST");
        let mut deny = DenyAll;

        let out = gate.process("fs_list", "{}", &mut deny, 0);
        assert_eq!(out.envelope.status, crate::Status::Ok);
        assert!(out.envelope.evidence_id.is_some());
        out.envelope.validate_shape().unwrap();

        let out = gate.process("fs_read", r#"{"path":"app.rs"}"#, &mut deny, 0);
        assert_eq!(out.envelope.status, crate::Status::Ok);
        let text = out.envelope.data.to_string();
        assert!(!text.contains("supersecretvalue123"), "{text}");
        assert!(
            out.envelope
                .warnings
                .iter()
                .any(|w| w.contains("secret patterns"))
        );

        let out = gate.process("fs_search", r#"{"pattern":"api_key"}"#, &mut deny, 0);
        assert_eq!(out.envelope.counts.total, 1);
        assert!(
            !out.envelope
                .data
                .to_string()
                .contains("supersecretvalue123")
        );

        let out = gate.process("fs_hash", r#"{"path":"app.rs"}"#, &mut deny, 0);
        assert_eq!(out.envelope.data["sha256"].as_str().unwrap().len(), 64);

        let out = gate.process(
            "fs_diff",
            r#"{"path_a":"app.rs","path_b":"other.rs"}"#,
            &mut deny,
            0,
        );
        assert_eq!(out.envelope.data["added"], 1);
        assert_eq!(out.envelope.data["removed"], 1);
        assert!(
            !out.envelope
                .data
                .to_string()
                .contains("supersecretvalue123")
        );
    }

    #[test]
    fn validation_and_scope_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let mut gate = gate_for(dir.path(), Mode::Audit);
        gate.set_task("task_TEST");
        let mut deny = DenyAll;
        for (tool, args) in [
            ("fs_read", r#"{"path":"/etc/passwd"}"#),
            ("fs_read", r#"{"path":"../outside"}"#),
            ("fs_read", r#"{"path":"x","bogus":1}"#),
            ("fs_read", r#"{"path":"x","max_lines":9999}"#),
            ("fs_search", r#"{"pattern":"[unclosed"}"#),
            ("nope_tool", "{}"),
            ("fs_list", "not json"),
        ] {
            let out = gate.process(tool, args, &mut deny, 0);
            assert_eq!(out.envelope.status, crate::Status::Blocked, "{tool} {args}");
            out.envelope.validate_shape().unwrap();
        }
        // Learn mode cannot use fs_diff / shell_template.
        let mut learn = gate_for(dir.path(), Mode::Learn);
        learn.set_task("task_TEST");
        let out = learn.process("fs_diff", r#"{"path_a":"a","path_b":"b"}"#, &mut deny, 0);
        assert_eq!(out.envelope.status, crate::Status::Blocked);
    }
    #[test]
    fn filtering_depth_large_outputs_stay_capped_with_counts() {
        // Plan §8 envelope targets (approx): fs_list ≤300, fs_search
        // ≤500, fs_diff ≤500 est. tokens for the data payload.
        let dir = tempfile::tempdir().unwrap();
        for i in 0..300 {
            let ext = ["rs", "md", "toml", "txt"][i % 4];
            std::fs::write(
                dir.path().join(format!("file{i:03}.{ext}")),
                format!("needle common line\nunique {i}\n"),
            )
            .unwrap();
        }
        let mut gate = gate_for(dir.path(), Mode::Audit);
        gate.set_task("task_TEST");
        let mut deny = DenyAll;

        let out = gate.process("fs_list", "{}", &mut deny, 0);
        assert_eq!(out.envelope.counts.total, 300);
        assert!(out.envelope.counts.truncated);
        assert!(out.envelope.data["entries"].as_array().unwrap().len() <= 12);
        assert_eq!(out.envelope.data["by_kind"]["file"], 300);
        let ext_sum: u64 = out.envelope.data["by_extension"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["count"].as_u64().unwrap())
            .sum();
        assert_eq!(ext_sum, 300, "extension groups account for every file");
        let est = rustysec_token::estimate_tokens(&out.envelope.data.to_string());
        assert!(est <= 450, "fs_list data estimate {est} over ~300 target");
        assert!(
            out.envelope.evidence_id.is_some(),
            "full listing to evidence"
        );

        let out = gate.process("fs_search", r#"{"pattern":"needle"}"#, &mut deny, 0);
        assert_eq!(out.envelope.counts.total, 300);
        assert_eq!(out.envelope.data["files_with_matches"], 300);
        assert!(out.envelope.data["files"].as_array().unwrap().len() <= 6);
        assert!(out.envelope.counts.shown <= 12);
        assert!(out.envelope.counts.truncated);
        assert_eq!(
            out.envelope.data["duplicate_lines"], 299,
            "identical lines deduped"
        );
        let est = rustysec_token::estimate_tokens(&out.envelope.data.to_string());
        assert!(est <= 500, "fs_search data estimate {est} over target");

        // fs_diff: 500 changed lines, hunks capped at 30.
        let a: String = (0..500).map(|i| format!("old {i}\n")).collect();
        let b: String = (0..500).map(|i| format!("new {i}\n")).collect();
        std::fs::write(dir.path().join("a.txt"), a).unwrap();
        std::fs::write(dir.path().join("b.txt"), b).unwrap();
        let out = gate.process(
            "fs_diff",
            r#"{"path_a":"a.txt","path_b":"b.txt","max_hunk_lines":300}"#,
            &mut deny,
            0,
        );
        assert_eq!(out.envelope.data["added"], 500);
        assert_eq!(out.envelope.data["removed"], 500);
        assert!(out.envelope.data["hunks"].as_array().unwrap().len() <= 30);
        assert!(out.envelope.counts.truncated);
        let est = rustysec_token::estimate_tokens(&out.envelope.data.to_string());
        assert!(est <= 750, "fs_diff data estimate {est} over ~500 target");
    }
}
