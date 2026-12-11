//! Cache-key computation (Phase 4, D4-9/D4-10, plan §9.1).
//!
//! Key = SHA-256 over a canonical, versioned, length-prefixed encoding
//! of kind, tool + version, normalized typed args, target, scope hash,
//! mode, and relevant content hashes. Any component change = different
//! key = miss. Secret-bearing args make a call uncacheable: secrets are
//! never used as key material (plan §9.1, SEC-6).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Cache namespaces (plan §9.3). Fingerprint/analysis are schema-ready;
/// their producers arrive in Phases 5/8 (D4-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CacheKind {
    ToolOutput,
    FileHash,
    Fingerprint,
    Analysis,
}

impl CacheKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CacheKind::ToolOutput => "tool-output",
            CacheKind::FileHash => "file-hash",
            CacheKind::Fingerprint => "fingerprint",
            CacheKind::Analysis => "analysis",
        }
    }
}

/// Canonical JSON: object keys sorted recursively, no insignificant
/// whitespace. Two arg objects differing only in key order canonicalize
/// identically.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let inner: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        canonical_json(&map[*k])
                    )
                })
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", inner.join(","))
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn key_name_is_secret(key: &str) -> bool {
    let k = key.to_ascii_lowercase().replace('-', "_");
    k == "api_key"
        || k == "apikey"
        || k == "authorization"
        || k == "auth"
        || k == "token"
        || k.ends_with("_token")
        || k.contains("password")
        || k.contains("passwd")
        || k.contains("secret")
        || k.contains("credential")
        || k == "private_key"
        || k.ends_with("_private_key")
}

/// True when any object key at any depth names a secret. Such args must
/// never be hashed into a cache key or stored; the call is uncacheable.
/// Key names only — values are not inspected, and innocuous names like
/// `token_budget` / `max_tokens` do not match.
pub fn args_contain_secret(value: &Value) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| key_name_is_secret(k) || args_contain_secret(v)),
        Value::Array(items) => items.iter().any(args_contain_secret),
        _ => false,
    }
}

/// Compute the cache key, or `None` when the args are secret-bearing
/// (uncacheable). `content_hashes` are treated as a set (sorted before
/// hashing). `target`/`scope_hash`/`mode` separate otherwise-identical
/// calls across scopes and modes (D4-10).
#[allow(clippy::too_many_arguments)]
pub fn cache_key(
    kind: CacheKind,
    tool: &str,
    tool_version: &str,
    args: &Value,
    target: Option<&str>,
    scope_hash: &str,
    mode: &str,
    content_hashes: &[&str],
) -> Option<String> {
    if args_contain_secret(args) {
        return None;
    }
    let mut hashes: Vec<&str> = content_hashes.to_vec();
    hashes.sort_unstable();
    let fields: Vec<String> = vec![
        "rustysec-cache-key/v1".to_string(),
        kind.as_str().to_string(),
        tool.to_string(),
        tool_version.to_string(),
        canonical_json(args),
        target.unwrap_or("").to_string(),
        scope_hash.to_string(),
        mode.to_string(),
        hashes.join(","),
    ];
    let mut hasher = Sha256::new();
    for field in &fields {
        // Length-prefix each field so field boundaries are unambiguous.
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key(args: &Value) -> Option<String> {
        cache_key(
            CacheKind::ToolOutput,
            "fs_read",
            "1",
            args,
            Some("src/main.rs"),
            "scopehash-a",
            "audit",
            &["hash1", "hash2"],
        )
    }

    #[test]
    fn key_stability_and_arg_order() {
        let a = json!({"path": "src/main.rs", "range": {"start": 1, "end": 9}});
        let b = json!({"range": {"end": 9, "start": 1}, "path": "src/main.rs"});
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(key(&a), key(&b));
        let k = key(&a).unwrap();
        assert_eq!(k.len(), 64);
        assert!(k.chars().all(|c| c.is_ascii_hexdigit()));
        // Content-hash order does not matter (set semantics).
        let reordered = cache_key(
            CacheKind::ToolOutput,
            "fs_read",
            "1",
            &a,
            Some("src/main.rs"),
            "scopehash-a",
            "audit",
            &["hash2", "hash1"],
        );
        assert_eq!(key(&a), reordered);
    }

    #[test]
    fn scope_mode_version_and_content_separation() {
        let args = json!({"path": "src/main.rs"});
        let base = key(&args).unwrap();
        let variants = [
            cache_key(
                CacheKind::ToolOutput,
                "fs_read",
                "1",
                &args,
                Some("src/main.rs"),
                "scopehash-b",
                "audit",
                &["hash1", "hash2"],
            ),
            cache_key(
                CacheKind::ToolOutput,
                "fs_read",
                "1",
                &args,
                Some("src/main.rs"),
                "scopehash-a",
                "learn",
                &["hash1", "hash2"],
            ),
            cache_key(
                CacheKind::ToolOutput,
                "fs_read",
                "2",
                &args,
                Some("src/main.rs"),
                "scopehash-a",
                "audit",
                &["hash1", "hash2"],
            ),
            cache_key(
                CacheKind::ToolOutput,
                "fs_read",
                "1",
                &args,
                Some("src/other.rs"),
                "scopehash-a",
                "audit",
                &["hash1", "hash2"],
            ),
            cache_key(
                CacheKind::ToolOutput,
                "fs_read",
                "1",
                &args,
                Some("src/main.rs"),
                "scopehash-a",
                "audit",
                &["hash1", "hash3"],
            ),
            cache_key(
                CacheKind::FileHash,
                "fs_read",
                "1",
                &args,
                Some("src/main.rs"),
                "scopehash-a",
                "audit",
                &["hash1", "hash2"],
            ),
            cache_key(
                CacheKind::ToolOutput,
                "fs_list",
                "1",
                &args,
                Some("src/main.rs"),
                "scopehash-a",
                "audit",
                &["hash1", "hash2"],
            ),
        ];
        for v in variants {
            assert_ne!(v.unwrap(), base);
        }
    }

    #[test]
    fn secret_bearing_args_are_uncacheable() {
        for args in [
            json!({"api_key": "x"}),
            json!({"headers": {"Authorization": "Bearer x"}}),
            json!({"nested": [{"password": "x"}]}),
            json!({"auth_token": "x"}),
            json!({"client_secret": "x"}),
        ] {
            assert!(args_contain_secret(&args), "{args}");
            assert_eq!(key(&args), None, "{args}");
        }
        // Innocuous token-adjacent names stay cacheable.
        for args in [
            json!({"token_budget": 100}),
            json!({"max_tokens": 5}),
            json!({"path": "a.rs"}),
        ] {
            assert!(!args_contain_secret(&args), "{args}");
            assert!(key(&args).is_some(), "{args}");
        }
    }
}
