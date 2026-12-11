//! Shared types for RustySec: config model, IDs, redaction, time helpers.
//! No network/process I/O in this crate (Phase 1 plan §3.1).

pub mod config;
pub mod coverage;
pub mod redact;

use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub use config::Config;

/// Model routing tier (PRD §11.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Cheap,
    Standard,
    Strong,
}
impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Cheap => "cheap",
            Tier::Standard => "standard",
            Tier::Strong => "strong",
        }
    }
}
impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl FromStr for Tier {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "cheap" => Ok(Tier::Cheap),
            "standard" => Ok(Tier::Standard),
            "strong" => Ok(Tier::Strong),
            other => Err(format!(
                "invalid tier '{other}' (expected cheap|standard|strong)"
            )),
        }
    }
}

/// Operation mode (PRD §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Learn,
    Lab,
    BugBounty,
    Audit,
}
impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Learn => "learn",
            Mode::Lab => "lab",
            Mode::BugBounty => "bug-bounty",
            Mode::Audit => "audit",
        }
    }
}
impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl FromStr for Mode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "learn" => Ok(Mode::Learn),
            "lab" => Ok(Mode::Lab),
            "bug-bounty" => Ok(Mode::BugBounty),
            "audit" => Ok(Mode::Audit),
            other => Err(format!(
                "invalid mode '{other}' (expected learn|lab|bug-bounty|audit)"
            )),
        }
    }
}

/// Autonomy level (PRD §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Autonomy {
    Manual,
    Assisted,
    Autonomous,
}
impl Autonomy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Autonomy::Manual => "manual",
            Autonomy::Assisted => "assisted",
            Autonomy::Autonomous => "autonomous",
        }
    }
}
impl fmt::Display for Autonomy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl FromStr for Autonomy {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "manual" => Ok(Autonomy::Manual),
            "assisted" => Ok(Autonomy::Assisted),
            "autonomous" => Ok(Autonomy::Autonomous),
            other => Err(format!(
                "invalid autonomy '{other}' (expected manual|assisted|autonomous)"
            )),
        }
    }
}

/// Tool risk class (PRD §14.5). Canonical slugs match config permissions
/// and the skill-metadata schema (`shell-template`, not `shell`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RiskClass {
    ReadOnly,
    NetworkPassive,
    NetworkActive,
    Intrusive,
    FilesystemWrite,
    ShellTemplate,
}
impl RiskClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskClass::ReadOnly => "read-only",
            RiskClass::NetworkPassive => "network-passive",
            RiskClass::NetworkActive => "network-active",
            RiskClass::Intrusive => "intrusive",
            RiskClass::FilesystemWrite => "filesystem-write",
            RiskClass::ShellTemplate => "shell-template",
        }
    }
    pub fn all() -> [RiskClass; 6] {
        [
            RiskClass::ReadOnly,
            RiskClass::NetworkPassive,
            RiskClass::NetworkActive,
            RiskClass::Intrusive,
            RiskClass::FilesystemWrite,
            RiskClass::ShellTemplate,
        ]
    }
    /// Classes that can never be pre-approved by flag/session blanket.
    pub fn never_preapprovable(&self) -> bool {
        matches!(self, RiskClass::Intrusive | RiskClass::FilesystemWrite)
    }
}
impl fmt::Display for RiskClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl FromStr for RiskClass {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "read-only" => Ok(RiskClass::ReadOnly),
            "network-passive" => Ok(RiskClass::NetworkPassive),
            "network-active" => Ok(RiskClass::NetworkActive),
            "intrusive" => Ok(RiskClass::Intrusive),
            "filesystem-write" => Ok(RiskClass::FilesystemWrite),
            "shell-template" => Ok(RiskClass::ShellTemplate),
            other => Err(format!(
                "invalid risk class '{other}' (expected read-only|network-passive|network-active|intrusive|filesystem-write|shell-template)"
            )),
        }
    }
}

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn random_u128() -> u128 {
    // Prefer OS randomness; fall back to time/pid/counter mixing.
    {
        use std::io::Read;
        let mut buf = [0u8; 16];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                return u128::from_le_bytes(buf);
            }
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut x = nanos
        ^ ((std::process::id() as u128) << 64)
        ^ (COUNTER.fetch_add(1, Ordering::Relaxed) as u128).wrapping_mul(0x9E3779B97F4A7C15);
    // xorshift128-ish mixing
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x
}

/// ULID-style prefixed opaque ID, e.g. `sess_01J...` (plan D-11).
/// 48-bit millisecond timestamp + 80 bits of randomness, Crockford base32.
pub fn new_id(prefix: &str) -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
        & ((1u64 << 48) - 1);
    let rand = random_u128() & ((1u128 << 80) - 1);
    let value: u128 = ((millis as u128) << 80) | rand;
    let mut out = String::with_capacity(prefix.len() + 27);
    out.push_str(prefix);
    out.push('_');
    for i in (0..26).rev() {
        let idx = ((value >> (i * 5)) & 31) as usize;
        out.push(CROCKFORD[idx] as char);
    }
    out
}

/// Current UTC time as RFC 3339 (storage format, PRD §17.2).
pub fn now_rfc3339() -> String {
    let now = time::OffsetDateTime::now_utc();
    now.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Validate a `YYYY-MM-DD` date; returns it unchanged when valid.
pub fn validate_date(s: &str) -> Result<String, String> {
    let fmt = time::macros::format_description!("[year]-[month]-[day]");
    time::Date::parse(s, &fmt)
        .map(|_| s.to_string())
        .map_err(|_| format!("invalid date '{s}' (expected YYYY-MM-DD)"))
}

/// Local calendar date (YYYY-MM-DD) for an RFC 3339 UTC timestamp.
/// Falls back to the UTC date when the local offset cannot be determined.
pub fn local_date_of(rfc3339: &str) -> String {
    if let Ok(dt) =
        time::OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339)
    {
        let offset = time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC);
        let local = dt.to_offset(offset);
        let fmt = time::macros::format_description!("[year]-[month]-[day]");
        if let Ok(s) = local.format(&fmt) {
            return s;
        }
    }
    rfc3339.chars().take(10).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_prefixed_and_unique() {
        let a = new_id("sess");
        let b = new_id("sess");
        assert!(a.starts_with("sess_"));
        assert_eq!(a.len(), 5 + 26);
        assert_ne!(a, b);
        assert!(a[5..].chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn enum_parsing() {
        assert_eq!("standard".parse::<Tier>().unwrap(), Tier::Standard);
        assert!("huge".parse::<Tier>().is_err());
        assert_eq!("bug-bounty".parse::<Mode>().unwrap(), Mode::BugBounty);
        assert_eq!("assisted".parse::<Autonomy>().unwrap(), Autonomy::Assisted);
        assert_eq!(
            "shell-template".parse::<RiskClass>().unwrap(),
            RiskClass::ShellTemplate
        );
        assert!("shell".parse::<RiskClass>().is_err());
    }

    #[test]
    fn dates() {
        assert!(validate_date("2026-12-10").is_ok());
        assert!(validate_date("2026-13-40").is_err());
        assert!(validate_date("10/12/2026").is_err());
        assert_eq!(local_date_of("2026-12-10T05:00:00Z").len(), 10);
        assert!(now_rfc3339().ends_with('Z'));
    }
}
