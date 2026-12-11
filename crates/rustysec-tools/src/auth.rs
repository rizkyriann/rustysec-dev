//! Phase 10 Wave A auth-session vault (expansion plan §5.1, DX-12/13).
//!
//! Operator-supplied cookie/header material lives in one 0600 TOML
//! file per profile under `<data_dir>/auth/` (dir 0700) — never in
//! SQLite (keeps secrets out of DB backups/exports), never in
//! config.toml, never in argv/chat/model context/logs. A profile is
//! bound to a scope hash + host allowlist with a mandatory expiry;
//! mismatch or expiry fails closed before approval (policy gate).
//!
//! The only consumers of the secret values are the adapters, at exec
//! time, through [`AuthMaterial::write_header_file`] (0600 temp file,
//! deleted with the adapter temp dir) or — for later waves whose
//! tools have no file channel — the crate-private header pairs.
//! Everything else sees the label, kind, expiry, and a hash prefix.
//!
//! Encryption at rest is 0600 + disk encryption in v1 (consistent
//! with the Phase 6 deferral); a passphrase vault remains an open
//! question in the plan, not silently assumed.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DEFAULT_TTL_HOURS: u64 = 12;
pub const MAX_TTL_HOURS: u64 = 7 * 24;
const MAX_HEADERS: usize = 16;
const MAX_HEADER_VALUE_BYTES: usize = 8192;
const MAX_INPUT_BYTES: usize = 64 * 1024;

/// Headers that must never be operator-injected: they would let a
/// profile rewrite request routing/framing for every adapter.
const DENIED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-authorization",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    Cookie,
    Header,
    Mixed,
}
impl AuthKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthKind::Cookie => "cookie",
            AuthKind::Header => "header",
            AuthKind::Mixed => "cookie+header",
        }
    }
}

/// One stored header. Values are secret: `Debug` is hand-written to
/// redact, and the fields are crate-private so only adapters (same
/// crate) can reach them, only at exec time.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredHeader {
    pub(crate) name: String,
    pub(crate) value: String,
}
impl std::fmt::Debug for StoredHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Even the header name stays out of logs (plan §5.1: the
        // model/log surface is label + kind + expiry only).
        write!(f, "StoredHeader([REDACTED])")
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredProfile {
    label: String,
    scope_hash: String,
    hosts: Vec<String>,
    created_at_epoch: u64,
    expires_at_epoch: u64,
    headers: Vec<StoredHeader>,
}

/// Non-secret profile metadata: the only shape list/show/doctor,
/// envelopes, audit events, and the model ever see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthProfileMeta {
    pub label: String,
    pub kind: AuthKind,
    pub scope_hash: String,
    pub hosts: Vec<String>,
    pub created_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub header_count: usize,
    /// First 12 hex of the profile hash (label+scope+material).
    pub hash_prefix: String,
}

impl AuthProfileMeta {
    pub fn expired(&self, now_epoch: u64) -> bool {
        now_epoch >= self.expires_at_epoch
    }
    /// Model-visible label, e.g.
    /// `auth profile: dvwa-lab (cookie, expires in 3h)`.
    pub fn model_label(&self, now_epoch: u64) -> String {
        format!(
            "auth profile: {} ({}, {})",
            self.label,
            self.kind.as_str(),
            expiry_phrase(self.expires_at_epoch, now_epoch)
        )
    }
}

pub fn expiry_phrase(expires_at_epoch: u64, now_epoch: u64) -> String {
    if now_epoch >= expires_at_epoch {
        return "expired".to_string();
    }
    let secs = expires_at_epoch - now_epoch;
    if secs >= 48 * 3600 {
        format!("expires in {}d", secs / (24 * 3600))
    } else if secs >= 3600 {
        format!("expires in {}h", secs / 3600)
    } else if secs >= 60 {
        format!("expires in {}m", secs / 60)
    } else {
        format!("expires in {secs}s")
    }
}

fn kind_of(headers: &[StoredHeader]) -> AuthKind {
    let cookie = headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("cookie"));
    let other = headers
        .iter()
        .any(|h| !h.name.eq_ignore_ascii_case("cookie"));
    match (cookie, other) {
        (true, true) => AuthKind::Mixed,
        (true, false) => AuthKind::Cookie,
        _ => AuthKind::Header,
    }
}

fn profile_hash(stored: &StoredProfile) -> String {
    let mut material = String::new();
    material.push_str(&stored.label);
    material.push('\u{1f}');
    material.push_str(&stored.scope_hash);
    for h in &stored.headers {
        material.push('\u{1f}');
        material.push_str(&h.name.to_ascii_lowercase());
        material.push(':');
        material.push_str(&h.value);
    }
    crate::sha256_hex(material.as_bytes())
}

fn meta_of(stored: &StoredProfile) -> AuthProfileMeta {
    AuthProfileMeta {
        label: stored.label.clone(),
        kind: kind_of(&stored.headers),
        scope_hash: stored.scope_hash.clone(),
        hosts: stored.hosts.clone(),
        created_at_epoch: stored.created_at_epoch,
        expires_at_epoch: stored.expires_at_epoch,
        header_count: stored.headers.len(),
        hash_prefix: profile_hash(stored)[..12].to_string(),
    }
}

/// Resolved auth material for one run. Opaque outside this crate:
/// adapters write it to a 0600 header file; the gate validates the
/// binding; everyone else gets label/kind/expiry/hash-prefix.
#[derive(Clone)]
pub struct AuthMaterial {
    stored: StoredProfile,
    hash: String,
}

impl std::fmt::Debug for AuthMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AuthMaterial(label={}, kind={}, hash={}…, headers=[REDACTED])",
            self.stored.label,
            kind_of(&self.stored.headers).as_str(),
            &self.hash[..12]
        )
    }
}

impl AuthMaterial {
    pub fn meta(&self) -> AuthProfileMeta {
        meta_of(&self.stored)
    }
    pub fn label(&self) -> &str {
        &self.stored.label
    }
    pub fn kind(&self) -> AuthKind {
        kind_of(&self.stored.headers)
    }
    pub fn hash_prefix(&self) -> &str {
        &self.hash[..12]
    }
    /// Cache-key component (DX-17): a different session is a
    /// different surface. The full hash is key material only; it is
    /// hashed again into the cache key and never printed.
    pub fn cache_key_component(&self) -> String {
        format!("auth@{}", self.hash)
    }
    pub fn model_label(&self, now_epoch: u64) -> String {
        self.meta().model_label(now_epoch)
    }
    /// Envelope/audit-safe auth disclosure block.
    pub fn disclosure(&self, now_epoch: u64) -> serde_json::Value {
        serde_json::json!({
            "profile": self.stored.label,
            "kind": self.kind().as_str(),
            "hash_prefix": self.hash_prefix(),
            "expires_at": crate::cache::format_rfc3339(self.stored.expires_at_epoch),
            "expiry": expiry_phrase(self.stored.expires_at_epoch, now_epoch),
        })
    }

    /// Binding check (DX-12): scope hash must match, profile must be
    /// unexpired, and every target host must be allowlisted. Called
    /// by the policy gate after the scope verdict and before
    /// approval, and by the CLI before any provider call.
    pub fn validate_binding(
        &self,
        scope_hash: &str,
        targets: &[String],
        now_epoch: u64,
    ) -> Result<(), String> {
        if now_epoch >= self.stored.expires_at_epoch {
            return Err(format!(
                "auth profile '{}' expired at {}; re-add it with `rustysec auth add`",
                self.stored.label,
                crate::cache::format_rfc3339(self.stored.expires_at_epoch)
            ));
        }
        if self.stored.scope_hash != scope_hash {
            return Err(format!(
                "auth profile '{}' is bound to a different scope (hash {}…); refusing to use it under this scope",
                self.stored.label,
                &self.stored.scope_hash[..12.min(self.stored.scope_hash.len())]
            ));
        }
        for target in targets {
            let Some(host) = crate::scope::target_host(target) else {
                return Err(format!(
                    "auth profile '{}': cannot determine host of target '{target}'",
                    self.stored.label
                ));
            };
            if !self
                .stored
                .hosts
                .iter()
                .any(|allowed| host_allowed(allowed, &host))
            {
                return Err(format!(
                    "auth profile '{}' is not allowlisted for host '{host}' (allowlist: {})",
                    self.stored.label,
                    self.stored.hosts.join(", ")
                ));
            }
        }
        Ok(())
    }

    /// Write the 0600 header file adapters consume via `-H <file>`
    /// (DX-13). Caller owns the directory (adapter temp dir, 0700,
    /// deleted on drop). The path — never the contents — may appear
    /// in argv.
    pub fn write_header_file(&self, dir: &Path) -> Result<PathBuf, String> {
        let path = dir.join("auth-headers.txt");
        let mut body = String::new();
        for h in &self.stored.headers {
            body.push_str(&h.name);
            body.push_str(": ");
            body.push_str(&h.value);
            body.push('\n');
        }
        write_secret_file(&path, body.as_bytes())?;
        Ok(path)
    }

    /// Header pairs for adapters with no file channel (Wave B/C:
    /// ffuf/dalfox). Crate-private on purpose: argv use must redact
    /// the values from audit/evidence/envelope (DX-13) and scrub
    /// tool output with [`AuthMaterial::scrub`].
    pub(crate) fn header_pairs(&self) -> Vec<(&str, &str)> {
        self.stored
            .headers
            .iter()
            .map(|h| (h.name.as_str(), h.value.as_str()))
            .collect()
    }

    /// Remove every trace of the material from tool output before
    /// persistence: exact header values, individual cookie pair
    /// values, then the generic redaction corpus.
    pub fn scrub(&self, text: &str) -> String {
        let mut out = text.to_string();
        for h in &self.stored.headers {
            out = rustysec_core::redact::redact_exact(&out, &h.value);
            if h.name.eq_ignore_ascii_case("cookie") {
                for pair in h.value.split(';') {
                    if let Some((_, v)) = pair.trim().split_once('=') {
                        let v = v.trim();
                        if v.len() >= 4 {
                            out = rustysec_core::redact::redact_exact(&out, v);
                        }
                    }
                }
            }
        }
        rustysec_core::redact::redact(&out)
    }

    pub fn scrub_bytes(&self, bytes: &[u8]) -> Vec<u8> {
        self.scrub(&String::from_utf8_lossy(bytes)).into_bytes()
    }
}

/// Session-loss heuristic (plan §5.1): a login redirect, a 401, or a
/// login-titled page while an auth profile was injected. Disclosed
/// as heuristic wherever reported; never proof of a clean result.
pub fn session_lost_heuristic(status: u64, location: &str, title: &str, url: &str) -> bool {
    if status == 401 {
        return true;
    }
    let loc = location.to_ascii_lowercase();
    if (300..400).contains(&status)
        && (loc.contains("/login") || loc.contains("login.php") || loc.contains("/signin"))
    {
        return true;
    }
    let t = title.to_ascii_lowercase();
    let u = url.to_ascii_lowercase();
    (t.contains("login") || t.contains("sign in"))
        && (u.contains("/login") || u.contains("login.php") || u.contains("/signin"))
}

fn host_allowed(allowed: &str, host: &str) -> bool {
    let allowed = allowed.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    if let Some(suffix) = allowed.strip_prefix("*.") {
        host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        allowed == host
    }
}

/// Validate a profile label: it becomes a filename and is
/// model-visible, so keep it boring.
pub fn validate_label(label: &str) -> Result<(), String> {
    let ok = !label.is_empty()
        && label.len() <= 64
        && label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && label
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric());
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid auth profile label '{label}': use 1-64 chars of [a-z0-9-_], starting alphanumeric"
        ))
    }
}

/// Validate/normalize one allowlist host entry (exact host/IP or
/// `*.suffix`; no port — binding is per host, scope governs ports).
pub fn validate_host_entry(raw: &str) -> Result<String, String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let bare = s.strip_prefix("*.").unwrap_or(&s);
    if bare.is_empty()
        || bare.contains([':', '/', '@', ' ', '\t'])
        || crate::scope::target_host(bare).as_deref() != Some(bare)
    {
        return Err(format!(
            "invalid auth host allowlist entry '{raw}': use a hostname, IP, or *.suffix (no port/scheme)"
        ));
    }
    Ok(s)
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '!' | '#'
                        | '$'
                        | '%'
                        | '&'
                        | '\''
                        | '*'
                        | '+'
                        | '-'
                        | '.'
                        | '^'
                        | '_'
                        | '`'
                        | '|'
                        | '~'
                )
        })
}

/// Parse operator header material from stdin/file text. Accepted
/// shapes, one per line (`#` comments and blanks ignored):
/// - `Name: value` header lines (incl. `Cookie: a=b; c=d`)
/// - a bare cookie string `a=b; c=d` (becomes the Cookie header)
///
/// Values never appear in error messages.
pub fn parse_header_input(text: &str) -> Result<Vec<StoredHeader>, String> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "auth material too large ({} bytes, cap {MAX_INPUT_BYTES})",
            text.len()
        ));
    }
    let mut headers: Vec<StoredHeader> = Vec::new();
    for (i, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = match line.split_once(':') {
            Some((n, v)) if valid_header_name(n.trim()) && !n.contains('=') => {
                (n.trim().to_string(), v.trim().to_string())
            }
            _ if line.contains('=') => ("Cookie".to_string(), line.to_string()),
            _ => {
                return Err(format!(
                    "auth material line {} is neither a 'Name: value' header nor a cookie string",
                    i + 1
                ));
            }
        };
        if DENIED_HEADERS.iter().any(|d| name.eq_ignore_ascii_case(d)) {
            return Err(format!(
                "auth material line {}: header '{name}' may not be injected (routing/framing headers are denied)",
                i + 1
            ));
        }
        if value.is_empty() || value.len() > MAX_HEADER_VALUE_BYTES {
            return Err(format!(
                "auth material line {}: value empty or over {MAX_HEADER_VALUE_BYTES} bytes",
                i + 1
            ));
        }
        if value.chars().any(|c| c.is_control()) {
            return Err(format!(
                "auth material line {}: control characters in value (header injection refused)",
                i + 1
            ));
        }
        // Later lines replace earlier ones for the same header.
        headers.retain(|h| !h.name.eq_ignore_ascii_case(&name));
        headers.push(StoredHeader { name, value });
        if headers.len() > MAX_HEADERS {
            return Err(format!("auth material has more than {MAX_HEADERS} headers"));
        }
    }
    if headers.is_empty() {
        return Err("auth material is empty: provide a cookie string or 'Name: value' lines via stdin or --from-file".into());
    }
    Ok(headers)
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("cannot set permissions on {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// Create/truncate a secret file with 0600 from the first byte
/// (no world-readable window), refusing symlinks.
fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write secret material through symlink {}",
            path.display()
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    file.sync_all().ok();
    set_mode(path, 0o600)
}

/// The vault: `<data_dir>/auth/<label>.toml`, dir 0700, files 0600.
#[derive(Debug, Clone)]
pub struct AuthVault {
    dir: PathBuf,
}

impl AuthVault {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.join("auth"),
        }
    }
    pub fn dir(&self) -> &Path {
        &self.dir
    }
    fn profile_path(&self, label: &str) -> PathBuf {
        self.dir.join(format!("{label}.toml"))
    }

    fn ensure_dir(&self) -> Result<(), String> {
        if let Ok(meta) = std::fs::symlink_metadata(&self.dir)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "auth vault dir {} is a symlink; refusing",
                self.dir.display()
            ));
        }
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| format!("cannot create auth vault dir {}: {e}", self.dir.display()))?;
        set_mode(&self.dir, 0o700)
    }

    /// Store a new profile. Refuses overwrite unless `replace`.
    /// Expiry is mandatory: `ttl_hours` in 1..=168 (default 12).
    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &self,
        label: &str,
        header_input: &str,
        scope_hash: &str,
        hosts: &[String],
        ttl_hours: u64,
        replace: bool,
        now_epoch: u64,
    ) -> Result<AuthProfileMeta, String> {
        validate_label(label)?;
        if !(1..=MAX_TTL_HOURS).contains(&ttl_hours) {
            return Err(format!(
                "auth expiry must be 1..={MAX_TTL_HOURS} hours (got {ttl_hours}); expiry is mandatory"
            ));
        }
        if scope_hash.is_empty() {
            return Err("auth profile requires a scope hash binding".into());
        }
        if hosts.is_empty() {
            return Err("auth profile requires at least one allowlisted host".into());
        }
        let mut normalized_hosts: Vec<String> = hosts
            .iter()
            .map(|h| validate_host_entry(h))
            .collect::<Result<_, _>>()?;
        normalized_hosts.sort();
        normalized_hosts.dedup();
        let headers = parse_header_input(header_input)?;
        self.ensure_dir()?;
        let path = self.profile_path(label);
        if path.exists() && !replace {
            return Err(format!(
                "auth profile '{label}' already exists; pass --replace to overwrite it"
            ));
        }
        let stored = StoredProfile {
            label: label.to_string(),
            scope_hash: scope_hash.to_string(),
            hosts: normalized_hosts,
            created_at_epoch: now_epoch,
            expires_at_epoch: now_epoch + ttl_hours * 3600,
            headers,
        };
        let text =
            toml::to_string(&stored).map_err(|e| format!("cannot serialize auth profile: {e}"))?;
        // Atomic-ish: write temp 0600 in the vault dir, then rename.
        let tmp = self
            .dir
            .join(format!(".{label}.tmp-{}", std::process::id()));
        write_secret_file(&tmp, text.as_bytes())?;
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("cannot store auth profile '{label}': {e}")
        })?;
        set_mode(&path, 0o600)?;
        Ok(meta_of(&stored))
    }

    fn load_stored(&self, label: &str) -> Result<StoredProfile, String> {
        validate_label(label)?;
        let path = self.profile_path(label);
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|_| format!("auth profile '{label}' not found"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "auth profile '{label}' is a symlink; refusing to load"
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(format!(
                    "auth profile '{label}' file permissions are too open (must be 0600); refusing to load"
                ));
            }
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read auth profile '{label}': {e}"))?;
        let stored: StoredProfile = toml::from_str(&text)
            .map_err(|_| format!("auth profile '{label}' file is corrupt; re-add it"))?;
        if stored.label != label || stored.headers.is_empty() {
            return Err(format!("auth profile '{label}' file is corrupt; re-add it"));
        }
        Ok(stored)
    }

    pub fn meta(&self, label: &str) -> Result<AuthProfileMeta, String> {
        Ok(meta_of(&self.load_stored(label)?))
    }

    /// All profiles' metadata, sorted by label. Corrupt/loose files
    /// are reported as errors by name only (never contents).
    pub fn list(&self) -> Result<Vec<AuthProfileMeta>, String> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut labels = Vec::new();
        for entry in
            std::fs::read_dir(&self.dir).map_err(|e| format!("cannot read auth vault dir: {e}"))?
        {
            let entry = entry.map_err(|e| format!("cannot read auth vault dir: {e}"))?;
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(label) = name.strip_suffix(".toml")
                && validate_label(label).is_ok()
            {
                labels.push(label.to_string());
            }
        }
        labels.sort();
        labels.iter().map(|l| self.meta(l)).collect()
    }

    /// Resolve material for a run. Binding/expiry are validated
    /// separately ([`AuthMaterial::validate_binding`]) because the
    /// target set is known only per call; the CLI also pre-checks.
    pub fn load(&self, label: &str) -> Result<AuthMaterial, String> {
        let stored = self.load_stored(label)?;
        let hash = profile_hash(&stored);
        Ok(AuthMaterial { stored, hash })
    }

    /// Delete the material. Returns false when absent.
    pub fn forget(&self, label: &str) -> Result<bool, String> {
        validate_label(label)?;
        let path = self.profile_path(label);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("cannot delete auth profile '{label}': {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "synthetic-session-value-0001";
    const SCOPE_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn vault() -> (tempfile::TempDir, AuthVault) {
        let dir = tempfile::tempdir().unwrap();
        let vault = AuthVault::new(dir.path());
        (dir, vault)
    }

    #[test]
    fn add_list_show_forget_and_permissions() {
        let (_dir, vault) = vault();
        let meta = vault
            .add(
                "dvwa-lab",
                &format!("PHPSESSID={SECRET}; security=low\n"),
                SCOPE_HASH,
                &["127.0.0.1".into()],
                12,
                false,
                1_000_000,
            )
            .unwrap();
        assert_eq!(meta.kind, AuthKind::Cookie);
        assert_eq!(meta.expires_at_epoch, 1_000_000 + 12 * 3600);
        assert_eq!(
            meta.model_label(1_000_000),
            "auth profile: dvwa-lab (cookie, expires in 12h)"
        );
        // Metadata/debug never carry the secret or header names.
        assert!(!format!("{meta:?}").contains(SECRET));
        let material = vault.load("dvwa-lab").unwrap();
        assert!(!format!("{material:?}").contains(SECRET));
        assert!(!format!("{material:?}").contains("PHPSESSID"));
        assert!(!material.disclosure(1_000_000).to_string().contains(SECRET));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(vault.dir()).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(vault.dir().join("dvwa-lab.toml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
        // Overwrite refused without replace; list shows meta only.
        assert!(
            vault
                .add(
                    "dvwa-lab",
                    "a=b",
                    SCOPE_HASH,
                    &["127.0.0.1".into()],
                    1,
                    false,
                    0
                )
                .is_err()
        );
        assert_eq!(vault.list().unwrap().len(), 1);
        assert!(vault.forget("dvwa-lab").unwrap());
        assert!(!vault.forget("dvwa-lab").unwrap());
        assert!(vault.load("dvwa-lab").is_err());
        assert!(vault.list().unwrap().is_empty());
    }

    #[test]
    fn binding_expiry_and_host_allowlist_fail_closed() {
        let (_dir, vault) = vault();
        vault
            .add(
                "lab",
                &format!("Authorization: Bearer {SECRET}\nX-Custom: value-1234\n"),
                SCOPE_HASH,
                &["*.example.com".into(), "127.0.0.1".into()],
                1,
                false,
                1_000,
            )
            .unwrap();
        let m = vault.load("lab").unwrap();
        assert_eq!(m.kind(), AuthKind::Header);
        assert!(
            m.validate_binding(SCOPE_HASH, &["https://app.example.com/x".into()], 1_100)
                .is_ok()
        );
        assert!(
            m.validate_binding(SCOPE_HASH, &["127.0.0.1:8080".into()], 1_100)
                .is_ok()
        );
        // Apex is not covered by *.example.com; other hosts refused.
        assert!(
            m.validate_binding(SCOPE_HASH, &["example.com".into()], 1_100)
                .is_err()
        );
        assert!(
            m.validate_binding(SCOPE_HASH, &["evil.com".into()], 1_100)
                .is_err()
        );
        // Scope mismatch and expiry are hard errors.
        assert!(
            m.validate_binding("bbbb", &["127.0.0.1".into()], 1_100)
                .is_err()
        );
        assert!(
            m.validate_binding(SCOPE_HASH, &["127.0.0.1".into()], 1_000 + 3600)
                .is_err()
        );
        // TTL bounds: mandatory, max 7d.
        assert!(
            vault
                .add(
                    "x",
                    "a=b",
                    SCOPE_HASH,
                    &["h.example.com".into()],
                    0,
                    false,
                    0
                )
                .is_err()
        );
        assert!(
            vault
                .add(
                    "x",
                    "a=b",
                    SCOPE_HASH,
                    &["h.example.com".into()],
                    169,
                    false,
                    0
                )
                .is_err()
        );
    }

    #[test]
    fn header_input_parsing_and_injection_refusal() {
        let headers =
            parse_header_input("# comment\nCookie: a=1; b=2\nX-Api-Key: k-1234\n").unwrap();
        assert_eq!(headers.len(), 2);
        let bare = parse_header_input("PHPSESSID=abc; security=low").unwrap();
        assert_eq!(bare[0].name, "Cookie");
        for bad in [
            "",
            "Host: evil.example.com",
            "Content-Length: 5",
            "not a header at all",
            "X-Test: ok\rInjected: nope",
        ] {
            assert!(parse_header_input(bad).is_err(), "accepted: {bad:?}");
        }
        // Errors never echo values.
        let err = parse_header_input(&format!("Host: {SECRET}")).unwrap_err();
        assert!(!err.contains(SECRET));
    }

    #[test]
    fn header_file_and_scrub() {
        let (dir, vault) = vault();
        vault
            .add(
                "lab",
                &format!("PHPSESSID={SECRET}; security=low"),
                SCOPE_HASH,
                &["127.0.0.1".into()],
                12,
                false,
                0,
            )
            .unwrap();
        let m = vault.load("lab").unwrap();
        let path = m.write_header_file(dir.path()).unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(
            body.contains(SECRET),
            "header file is the one secret channel"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let scrubbed = m.scrub(&format!(
            "echo PHPSESSID={SECRET} security=low Cookie: x={SECRET}"
        ));
        assert!(!scrubbed.contains(SECRET), "{scrubbed}");
        assert!(session_lost_heuristic(
            302,
            "/login.php",
            "",
            "http://127.0.0.1:8080/"
        ));
        assert!(session_lost_heuristic(
            401,
            "",
            "",
            "http://127.0.0.1:8080/"
        ));
        assert!(!session_lost_heuristic(
            200,
            "",
            "DVWA",
            "http://127.0.0.1:8080/"
        ));
    }

    #[test]
    fn loose_permissions_and_bad_labels_refused() {
        let (_dir, vault) = vault();
        assert!(validate_label("../evil").is_err());
        assert!(validate_label("UPPER").is_err());
        assert!(validate_host_entry("example.com:8080").is_err());
        assert!(validate_host_entry("https://example.com").is_err());
        vault
            .add("lab", "a=b", SCOPE_HASH, &["127.0.0.1".into()], 1, false, 0)
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = vault.dir().join("lab.toml");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(vault.load("lab").is_err());
        }
    }
}
