//! Tool-output cache integration point (Phase 4, plan §9).
//!
//! The policy gate consults a [`ToolCache`] only **after** scope
//! validation and the approval decision, so a cached result can never
//! bypass either; denied/out-of-scope calls are never served from
//! cache and never populate it. Persistence lives behind the trait:
//! this crate must not depend on storage, so the CLI implements
//! `ToolCache` over SQLite `cache_entries` (chunk 3) and tests use an
//! in-memory double.
//!
//! Keys come from `rustysec_token::cache_key` over kind, tool +
//! filter version, normalized args, target, scope hash, mode, and
//! content hashes of what the result depends on — any change is a
//! different key, i.e. a miss (content invalidation before TTL).

use rustysec_token::CacheKind;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Tool/filter version component of every cache key. Bump when
/// filtering output shapes change so old envelopes are never served
/// under new semantics (plan §9.4 version invalidation).
pub const TOOL_FILTER_VERSION: &str = "phase5-filter-v1";

/// A stored envelope as returned by the cache backend.
#[derive(Debug, Clone)]
pub struct CachedEnvelope {
    /// Serialized `tool-result/v1` envelope (redacted, `cached=false`
    /// as stored; the gate flips the disclosure fields on serve).
    pub payload_json: String,
    /// RFC 3339 UTC creation time, for `cache_age_seconds`.
    pub created_at: String,
    pub evidence_id: Option<String>,
}

/// An envelope to store. Mirrors storage `CacheEntry` field-for-field
/// (minus hit/recency bookkeeping the backend owns) so the CLI
/// adapter is a straight mapping.
#[derive(Debug, Clone)]
pub struct CacheStoreEntry {
    pub key: String,
    pub kind: CacheKind,
    pub tool: String,
    pub target: Option<String>,
    pub scope_hash: String,
    pub payload_json: String,
    pub evidence_id: Option<String>,
    pub size_bytes: u64,
    pub created_at: String,
    pub expires_at: String,
}

/// Cache backend. Implementations must only return live (unexpired)
/// entries from `get`; expiry/TTL enforcement is the backend's job
/// (storage `cache_get` does it). Errors are swallowed by the gate:
/// a broken cache degrades to a miss, never to a failed tool call.
pub trait ToolCache: Send {
    fn get(&mut self, key: &str) -> Option<CachedEnvelope>;
    fn put(&mut self, entry: CacheStoreEntry);
    fn delete(&mut self, key: &str);
    /// Record a served hit (hit count + recency for LRU).
    fn touch(&mut self, key: &str, now_rfc3339: &str);
}

/// Gate-side cache settings, derived from config `[cache]` by the CLI.
#[derive(Debug, Clone)]
pub struct CacheSettings {
    /// Master switch (`cache.enabled && cache.tool_output_enabled`).
    pub enabled: bool,
    /// `--no-cache`: bypass read and write for the run (plan §9.4).
    pub bypass: bool,
    /// TTL for passive fs reads (config `passive_ttl_hours`, 24).
    pub passive_ttl_hours: u64,
    /// TTL for shell-template (git) reads (config `active_ttl_hours`, 2).
    pub active_ttl_hours: u64,
    /// Mode string separating keys across modes (D4-10).
    pub mode: String,
}

impl Default for CacheSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            bypass: false,
            passive_ttl_hours: 24,
            active_ttl_hours: 2,
            mode: "audit".to_string(),
        }
    }
}

impl CacheSettings {
    pub fn active(&self) -> bool {
        self.enabled && !self.bypass
    }
    fn ttl_hours(&self, tool: &str) -> u64 {
        // Phase 5 classes (D5-12): active network 2h, passive/local 24h.
        if matches!(
            tool,
            "shell_template"
                | "httpx_probe"
                | "nuclei_scan"
                | "nmap_scan"
                | "katana_crawl"
                | "ffuf_discover"
                | "whatweb_fingerprint"
                | "js_analyze"
                | "param_discover"
        ) {
            self.active_ttl_hours
        } else {
            self.passive_ttl_hours
        }
    }
}

/// Which cache kind a tool's result is stored under, or `None` when
/// the tool is never cached. `evidence_slice` is deliberately absent:
/// slices are cheap, session-confined, and must reflect the evidence
/// store as it is now.
pub fn cache_kind_for(tool: &str) -> Option<CacheKind> {
    match tool {
        "fs_hash" => Some(CacheKind::FileHash),
        "fs_list"
        | "fs_read"
        | "fs_search"
        | "fs_diff"
        | "shell_template"
        | "gitleaks_scan"
        | "semgrep_scan"
        | "subfinder_enum"
        | "httpx_probe"
        | "nuclei_scan"
        | "nmap_scan"
        | "katana_crawl"
        | "ffuf_discover"
        | "whatweb_fingerprint"
        | "trivy_scan"
        | "archive_urls"
        | "cert_mining"
        | "dns_resolve"
        | "js_analyze"
        | "param_discover" => Some(CacheKind::ToolOutput),
        _ => None,
    }
}

/// Everything needed to look up / store one call, computed by the gate
/// after scope+approval from the resolved (confined) paths.
#[derive(Debug, Clone)]
pub struct CachePlan {
    pub key: String,
    pub kind: CacheKind,
    pub scope_hash: String,
    pub ttl_hours: u64,
}

/// Compute the cache plan for a call, or `None` when uncacheable:
/// unknown tool, secret-bearing args, or content hashes unavailable
/// (e.g. target missing — the execution error must not be cached).
pub fn plan_for_call(
    settings: &CacheSettings,
    tool: &str,
    args: &Value,
    target: Option<&str>,
    scope_hash: &str,
    resolved_paths: &[PathBuf],
    roots: &[PathBuf],
) -> Option<CachePlan> {
    plan_for_call_extra(
        settings,
        tool,
        args,
        target,
        scope_hash,
        resolved_paths,
        roots,
        &[],
    )
}

/// Phase 5 variant carrying tool-version / template / rules hashes.
#[allow(clippy::too_many_arguments)]
pub fn plan_for_call_extra(
    settings: &CacheSettings,
    tool: &str,
    args: &Value,
    target: Option<&str>,
    scope_hash: &str,
    resolved_paths: &[PathBuf],
    roots: &[PathBuf],
    extra_hashes: &[String],
) -> Option<CachePlan> {
    let kind = cache_kind_for(tool)?;
    // Live-test fix: canonicalize path spellings (".", "./", relative,
    // absolute) to the resolved in-scope path so semantically
    // identical calls share a key. Defaults were filled by prepare();
    // key ordering is canonicalized by cache_key. Pattern text is
    // deliberately NOT rewritten: regex whitespace/alternation order
    // can change semantics.
    let mut normalized = args.clone();
    if let Some(obj) = normalized.as_object_mut() {
        for (i, field) in ["path", "path_a", "path_b"].iter().enumerate() {
            if obj.contains_key(*field) {
                let idx = if *field == "path_b" {
                    1
                } else {
                    i.min(resolved_paths.len().saturating_sub(1))
                };
                if let Some(resolved) = resolved_paths.get(idx) {
                    obj.insert(
                        field.to_string(),
                        Value::String(resolved.display().to_string()),
                    );
                }
            }
        }
    }
    let canonical_target = resolved_paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join("..");
    let target = if canonical_target.is_empty() {
        target
    } else {
        Some(canonical_target.as_str())
    };
    let mut hashes = content_hashes_for(tool, resolved_paths, roots).unwrap_or_default();
    if hashes.is_empty() && extra_hashes.is_empty() {
        return None;
    }
    hashes.extend(extra_hashes.iter().cloned());
    let hash_refs: Vec<&str> = hashes.iter().map(|h| h.as_str()).collect();
    let key = rustysec_token::cache_key(
        kind,
        tool,
        TOOL_FILTER_VERSION,
        &normalized,
        target,
        scope_hash,
        &settings.mode,
        &hash_refs,
    )?;
    Some(CachePlan {
        key,
        kind,
        scope_hash: scope_hash.to_string(),
        ttl_hours: settings.ttl_hours(tool),
    })
}

/// Content hashes the result depends on (plan §9.1):
/// - file tools (`fs_read`/`fs_hash`): SHA-256 of file content;
/// - `fs_diff`: both files;
/// - `fs_list`/`fs_search`: directory metadata hash (recursive
///   name/size/mtime, capped) — content edits that change size or
///   mtime invalidate; a same-size same-mtime rewrite is the known
///   residual, bounded by TTL;
/// - `shell_template` (git): HEAD + index + worktree metadata hash,
///   read from `.git` files directly, no shell execution.
pub fn content_hashes_for(
    tool: &str,
    resolved_paths: &[PathBuf],
    roots: &[PathBuf],
) -> Option<Vec<String>> {
    match tool {
        "fs_read" | "fs_hash" => Some(vec![file_content_hash(resolved_paths.first()?)?]),
        "fs_diff" => {
            let mut out = Vec::new();
            for path in resolved_paths {
                out.push(file_content_hash(path)?);
            }
            Some(out)
        }
        "fs_list" | "fs_search" => {
            let path = resolved_paths.first()?;
            if path.is_file() {
                Some(vec![file_content_hash(path)?])
            } else {
                Some(vec![dir_metadata_hash(path)?])
            }
        }
        "shell_template" => {
            let path = resolved_paths.first()?;
            let worktree = crate::shell::git_worktree_root(path, roots)?;
            Some(vec![git_state_hash(&worktree)?])
        }
        // Trivy is local-content like gitleaks/semgrep (DX-17);
        // the DB version/age component arrives via extra_hashes.
        "gitleaks_scan" | "semgrep_scan" | "trivy_scan" => {
            let path = resolved_paths.first()?;
            if path.is_file() {
                Some(vec![file_content_hash(path)?])
            } else {
                Some(vec![dir_metadata_hash(path)?])
            }
        }
        // Network adapters: version/scope/template hashes arrive via
        // extra_hashes; no local content dependency.
        "subfinder_enum"
        | "httpx_probe"
        | "nuclei_scan"
        | "nmap_scan"
        | "katana_crawl"
        | "ffuf_discover"
        | "whatweb_fingerprint" => Some(Vec::new()),
        _ => None,
    }
}

/// Streaming SHA-256 of a file's content.
pub fn file_content_hash(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(hex(&hasher.finalize()))
}

const DIR_HASH_MAX_ENTRIES: usize = 5000;

/// Hash of recursive directory metadata: relative path, kind, size,
/// mtime. Deterministic (sorted), capped; hitting the cap is folded
/// into the hash so capped and uncapped states never collide.
pub fn dir_metadata_hash(root: &Path) -> Option<String> {
    if !root.is_dir() {
        return None;
    }
    let mut lines: Vec<String> = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut capped = false;
    while let Some(dir) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut items: Vec<PathBuf> = read.filter_map(|e| e.ok().map(|e| e.path())).collect();
        items.sort();
        for path in items {
            if lines.len() >= DIR_HASH_MAX_ENTRIES {
                capped = true;
                break;
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name == ".git" {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path).ok()?;
            let rel = path
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| name.clone());
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let kind = if meta.file_type().is_symlink() {
                "symlink"
            } else if meta.is_dir() {
                "dir"
            } else {
                "file"
            };
            lines.push(format!(
                "{rel}\u{1f}{kind}\u{1f}{}\u{1f}{mtime}",
                meta.len()
            ));
            if kind == "dir" {
                stack.push(path);
            }
        }
        if capped {
            break;
        }
    }
    lines.sort();
    let mut hasher = Sha256::new();
    hasher.update(b"rustysec-dir-meta/v1");
    if capped {
        hasher.update("\u{1f}capped".as_bytes());
    }
    for line in &lines {
        hasher.update((line.len() as u64).to_be_bytes());
        hasher.update(line.as_bytes());
    }
    Some(hex(&hasher.finalize()))
}

/// Git state hash without executing git: `.git/HEAD`, the ref it
/// points at (loose or packed), the index file bytes (staged state),
/// and worktree metadata (unstaged changes move size/mtime). A
/// `.git` file (worktree/submodule gitdir pointer) is followed.
pub fn git_state_hash(worktree: &Path) -> Option<String> {
    let git_entry = worktree.join(".git");
    let git_dir = if git_entry.is_dir() {
        git_entry
    } else {
        let text = std::fs::read_to_string(&git_entry).ok()?;
        let rel = text.trim().strip_prefix("gitdir:")?.trim();
        let candidate = PathBuf::from(rel);
        if candidate.is_absolute() {
            candidate
        } else {
            worktree.join(candidate)
        }
    };
    let mut hasher = Sha256::new();
    hasher.update(b"rustysec-git-state/v1");
    let head = std::fs::read_to_string(git_dir.join("HEAD")).unwrap_or_default();
    hasher.update(head.trim().as_bytes());
    if let Some(reference) = head.trim().strip_prefix("ref:") {
        let reference = reference.trim();
        if let Ok(sha) = std::fs::read_to_string(git_dir.join(reference)) {
            hasher.update(sha.trim().as_bytes());
        } else if let Ok(packed) = std::fs::read_to_string(git_dir.join("packed-refs")) {
            for line in packed.lines() {
                if line.ends_with(reference) {
                    hasher.update(line.trim().as_bytes());
                }
            }
        }
    }
    // Index bytes capture staged state exactly.
    if let Ok(index) = std::fs::read(git_dir.join("index")) {
        hasher.update((index.len() as u64).to_be_bytes());
        hasher.update(&index);
    }
    // Worktree metadata captures unstaged edits/untracked files.
    if let Some(meta) = dir_metadata_hash(worktree) {
        hasher.update(meta.as_bytes());
    }
    Some(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ------------------------------------------------------------ time utils
// Small RFC 3339 <-> epoch conversions so the gate can stamp entries
// and disclose cache age without a time dependency in this crate.

pub fn now_epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format epoch seconds as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339(epoch_seconds: u64) -> String {
    let days = (epoch_seconds / 86_400) as i64;
    let secs = epoch_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Parse an RFC 3339 UTC timestamp (`...Z`, optional fractional
/// seconds) to epoch seconds. Returns None on anything else; callers
/// treat that as age-unknown rather than guessing.
pub fn parse_rfc3339(text: &str) -> Option<u64> {
    let text = text.trim();
    let (date, rest) = text.split_once('T')?;
    let time = rest.strip_suffix('Z')?;
    let time = time.split('.').next()?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut t = time.split(':');
    let hour: u64 = t.next()?.parse().ok()?;
    let minute: u64 = t.next()?.parse().ok()?;
    let second: u64 = t.next()?.parse().ok()?;
    if t.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    Some(days as u64 * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Age of an entry created at `created_at`, in seconds, relative to
/// `now_epoch`. Clock skew (created in the future) clamps to 0.
pub fn cache_age_seconds(created_at: &str, now_epoch: u64) -> Option<u64> {
    let created = parse_rfc3339(created_at)?;
    Some(now_epoch.saturating_sub(created))
}

// Howard Hinnant's civil-date algorithms (public domain formulas).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((month + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_roundtrip_and_age() {
        for epoch in [0u64, 1_700_000_000, 1_796_000_000, 4_102_444_800] {
            let text = format_rfc3339(epoch);
            assert_eq!(parse_rfc3339(&text), Some(epoch), "{text}");
        }
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            parse_rfc3339("2026-12-10T12:00:00.500Z"),
            parse_rfc3339("2026-12-10T12:00:00Z")
        );
        assert_eq!(parse_rfc3339("not a time"), None);
        assert_eq!(parse_rfc3339("2026-13-01T00:00:00Z"), None);
        let created = format_rfc3339(1_700_000_000);
        assert_eq!(cache_age_seconds(&created, 1_700_003_600), Some(3600));
        assert_eq!(
            cache_age_seconds(&created, 1_699_000_000),
            Some(0),
            "skew clamps"
        );
    }

    #[test]
    fn content_invalidation_changes_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.rs");
        std::fs::write(&file, "fn main() {}\n").unwrap();
        let settings = CacheSettings::default();
        let args = serde_json::json!({"path": "a.rs"});
        let roots = vec![dir.path().to_path_buf()];
        let plan = |tool: &str| {
            plan_for_call(
                &settings,
                tool,
                &args,
                Some("a.rs"),
                "scope",
                std::slice::from_ref(&file),
                &roots,
            )
            .expect("cacheable")
            .key
        };
        let before = plan("fs_read");
        assert_eq!(before, plan("fs_read"), "unchanged content, same key");
        std::fs::write(&file, "fn main() { changed(); }\n").unwrap();
        assert_ne!(before, plan("fs_read"), "content change must miss");
        // fs_hash stores under the file-hash kind, different key space.
        assert_ne!(plan("fs_hash"), plan("fs_read"));
        assert_eq!(
            plan_for_call(
                &settings,
                "fs_hash",
                &args,
                Some("a.rs"),
                "scope",
                std::slice::from_ref(&file),
                &roots
            )
            .unwrap()
            .kind,
            CacheKind::FileHash
        );
        // Missing target / secret args / uncacheable tool: no plan.
        assert!(
            plan_for_call(
                &settings,
                "fs_read",
                &args,
                Some("nope"),
                "scope",
                &[dir.path().join("nope")],
                &roots
            )
            .is_none()
        );
        assert!(
            plan_for_call(
                &settings,
                "fs_read",
                &serde_json::json!({"api_key": "x"}),
                Some("a.rs"),
                "scope",
                std::slice::from_ref(&file),
                &roots
            )
            .is_none()
        );
        assert!(
            plan_for_call(
                &settings,
                "evidence_slice",
                &args,
                None,
                "scope",
                &[],
                &roots
            )
            .is_none()
        );
    }

    #[test]
    fn semantically_identical_search_args_share_cache_key() {
        // Live-test regression: repeat fs_search with omitted defaults
        // and a different path spelling must hit the same entry.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "let key = 1;\n").unwrap();
        let settings = CacheSettings::default();
        let roots = vec![dir.path().to_path_buf()];
        let registry = crate::registry::phase2_registry();
        let key_for = |args: serde_json::Value| {
            let prepared = registry.get("fs_search").unwrap().prepare(&args).unwrap();
            plan_for_call(
                &settings,
                "fs_search",
                &prepared.normalized_args,
                prepared.target.as_deref(),
                "scope",
                std::slice::from_ref(&dir.path().to_path_buf()),
                &roots,
            )
            .expect("cacheable")
            .key
        };
        let omitted = key_for(serde_json::json!({"pattern": "key"}));
        let explicit = key_for(serde_json::json!({
            "path": "./",
            "pattern": "key",
            "max_matches": 50,
            "case_sensitive": true
        }));
        let absolute = key_for(serde_json::json!({
            "path": dir.path().display().to_string(),
            "pattern": "key"
        }));
        assert_eq!(omitted, explicit);
        assert_eq!(omitted, absolute);
    }

    #[test]
    fn phase5_cache_classes_and_version_invalidation() {
        let settings = CacheSettings::default();
        let args = serde_json::json!({"targets": ["www.example.com"]});
        let plan = |tool: &str, extra: &[String]| {
            plan_for_call_extra(
                &settings,
                tool,
                &args,
                Some("1 target(s)"),
                "scopehash",
                &[],
                &[],
                extra,
            )
            .expect("cacheable")
        };
        let v1 = plan("httpx_probe", &["httpx@1.6.0".to_string()]);
        assert_eq!(v1.ttl_hours, 2, "active network TTL");
        let v2 = plan("httpx_probe", &["httpx@1.7.0".to_string()]);
        assert_ne!(v1.key, v2.key, "tool version change invalidates");
        let passive = plan("subfinder_enum", &["subfinder@2.6.0".to_string()]);
        assert_eq!(passive.ttl_hours, 24, "passive TTL");
        let nuclei = plan(
            "nuclei_scan",
            &["nuclei@3.3.0".to_string(), "templates-a".to_string()],
        );
        let nuclei2 = plan(
            "nuclei_scan",
            &["nuclei@3.3.0".to_string(), "templates-b".to_string()],
        );
        assert_ne!(nuclei.key, nuclei2.key, "template hash invalidates");
        assert_eq!(nuclei.ttl_hours, 2);
        // Phase 10 Wave B classes (DX-17): ffuf/whatweb active
        // network 2h; trivy local-content 24h + DB component key.
        for tool in ["ffuf_discover", "whatweb_fingerprint"] {
            let plan = plan(tool, &[format!("{tool}@1.0.0")]);
            assert_eq!(plan.ttl_hours, 2, "{tool} active-network TTL");
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("go.mod");
        std::fs::write(&file, "module fixture\n").unwrap();
        let trivy_plan = |db: &str| {
            plan_for_call_extra(
                &settings,
                "trivy_scan",
                &serde_json::json!({"path": "go.mod"}),
                Some("go.mod"),
                "scopehash",
                std::slice::from_ref(&file),
                std::slice::from_ref(&dir.path().to_path_buf()),
                &["trivy@0.58.1".to_string(), db.to_string()],
            )
            .expect("cacheable")
        };
        assert_eq!(trivy_plan("trivy-db@a@1").ttl_hours, 24);
        assert_ne!(
            trivy_plan("trivy-db@a@1").key,
            trivy_plan("trivy-db@b@2").key,
            "DB version/age change invalidates"
        );
        let before = trivy_plan("trivy-db@a@1").key;
        std::fs::write(&file, "module fixture\nrequire example v1.0\n").unwrap();
        assert_ne!(
            before,
            trivy_plan("trivy-db@a@1").key,
            "local content change invalidates"
        );
    }

    #[test]
    fn dir_and_git_hashes_track_changes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "one").unwrap();
        let h1 = dir_metadata_hash(dir.path()).unwrap();
        assert_eq!(h1, dir_metadata_hash(dir.path()).unwrap());
        std::fs::write(dir.path().join("b.txt"), "two").unwrap();
        assert_ne!(h1, dir_metadata_hash(dir.path()).unwrap());

        // Fake .git layout: HEAD + loose ref + index.
        let git = dir.path().join(".git");
        std::fs::create_dir_all(git.join("refs/heads")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(git.join("refs/heads/main"), "abc123\n").unwrap();
        std::fs::write(git.join("index"), b"index-v1").unwrap();
        let g1 = git_state_hash(dir.path()).unwrap();
        std::fs::write(git.join("refs/heads/main"), "def456\n").unwrap();
        assert_ne!(
            g1,
            git_state_hash(dir.path()).unwrap(),
            "HEAD move invalidates"
        );
        let g2 = git_state_hash(dir.path()).unwrap();
        std::fs::write(git.join("index"), b"index-v2").unwrap();
        assert_ne!(
            g2,
            git_state_hash(dir.path()).unwrap(),
            "staged change invalidates"
        );
    }
}
