//! In-memory LRU parse cache (Phase 4, D4-9, plan §9): skill and
//! instruction files are parsed once per (path, mtime, content hash)
//! and reused within a run. Generic over the parsed value so the
//! skills/context crates own their types; this crate stays free of
//! their dependencies. Process-local only — nothing here is persisted,
//! and a changed file (new mtime or hash) is a different key, so stale
//! parses cannot be served.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Cache key for a parsed file: path + mtime + content hash. Any
/// component change is a miss. `mtime_nanos` is the file's modified
/// time as nanoseconds since the Unix epoch (0 when unknown, in which
/// case the content hash alone distinguishes versions).
pub fn parse_cache_key(path: &str, mtime_nanos: u128, content_hash: &str) -> String {
    format!("{path}\u{1f}{mtime_nanos}\u{1f}{content_hash}")
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseCacheStats {
    pub entries: u64,
    pub capacity: u64,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

/// Bounded LRU cache. `get` promotes the entry to most-recently-used;
/// `insert` past capacity evicts the least-recently-used entry.
/// Capacity 0 disables storage (every lookup misses, inserts drop).
pub struct ParseCache<V> {
    capacity: usize,
    map: HashMap<String, V>,
    /// Keys oldest-first.
    order: VecDeque<String>,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl<V> ParseCache<V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            map: HashMap::new(),
            order: VecDeque::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    pub fn get(&mut self, key: &str) -> Option<&V> {
        if self.map.contains_key(key) {
            self.hits += 1;
            self.promote(key);
            self.map.get(key)
        } else {
            self.misses += 1;
            None
        }
    }

    /// Look up without recording a hit/miss or changing recency.
    pub fn peek(&self, key: &str) -> Option<&V> {
        self.map.get(key)
    }

    pub fn insert(&mut self, key: String, value: V) {
        if self.capacity == 0 {
            return;
        }
        if self.map.insert(key.clone(), value).is_some() {
            self.promote(&key);
            return;
        }
        self.order.push_back(key);
        while self.map.len() > self.capacity {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if self.map.remove(&oldest).is_some() {
                self.evictions += 1;
            }
        }
    }

    /// Get-or-parse: on a miss, run `parse`, store, and return the
    /// stored value. The parse closure runs at most once per key
    /// while the entry survives. Requires capacity >= 1 (a reference
    /// into the cache is returned); capacity 0 is only meaningful
    /// for the `get`/`insert` pair.
    pub fn get_or_insert_with(&mut self, key: String, parse: impl FnOnce() -> V) -> &V {
        if self.map.contains_key(&key) {
            self.hits += 1;
            self.promote(&key);
        } else {
            self.misses += 1;
            assert!(self.capacity > 0, "get_or_insert_with needs capacity >= 1");
            let value = parse();
            self.insert(key.clone(), value);
        }
        self.map.get(&key).expect("entry just inserted")
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    pub fn stats(&self) -> ParseCacheStats {
        ParseCacheStats {
            entries: self.map.len() as u64,
            capacity: self.capacity as u64,
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
        }
    }

    fn promote(&mut self, key: &str) {
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
            self.order.push_back(key.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_changes_with_mtime_or_hash() {
        let a = parse_cache_key("skills/x/SKILL.md", 100, "hash1");
        assert_ne!(a, parse_cache_key("skills/x/SKILL.md", 101, "hash1"));
        assert_ne!(a, parse_cache_key("skills/x/SKILL.md", 100, "hash2"));
        assert_ne!(a, parse_cache_key("skills/y/SKILL.md", 100, "hash1"));
        assert_eq!(a, parse_cache_key("skills/x/SKILL.md", 100, "hash1"));
    }

    #[test]
    fn lru_eviction_and_stats() {
        let mut cache: ParseCache<u32> = ParseCache::new(2);
        cache.insert("a".into(), 1);
        cache.insert("b".into(), 2);
        assert_eq!(cache.get("a"), Some(&1)); // promote a; b is now LRU
        assert_eq!(cache.get("missing"), None);
        cache.insert("c".into(), 3); // evicts b
        assert_eq!(cache.peek("b"), None);
        assert_eq!(cache.peek("a"), Some(&1));
        assert_eq!(cache.peek("c"), Some(&3));
        let stats = cache.stats();
        assert_eq!(
            (stats.entries, stats.hits, stats.misses, stats.evictions),
            (2, 1, 1, 1)
        );
        // Re-insert updates in place without eviction.
        cache.insert("a".into(), 10);
        assert_eq!(cache.peek("a"), Some(&10));
        assert_eq!(cache.stats().entries, 2);
    }

    #[test]
    fn get_or_insert_parses_once_and_zero_capacity_disables_insert() {
        let mut cache: ParseCache<String> = ParseCache::new(4);
        let mut parses = 0;
        for _ in 0..3 {
            let v = cache.get_or_insert_with("k".into(), || {
                parses += 1;
                "parsed".to_string()
            });
            assert_eq!(v, "parsed");
        }
        assert_eq!(parses, 1);
        assert_eq!(cache.stats().hits, 2);

        let mut disabled: ParseCache<u32> = ParseCache::new(0);
        disabled.insert("a".into(), 1);
        assert_eq!(disabled.get("a"), None);
        assert_eq!(disabled.stats().entries, 0);
    }
}
