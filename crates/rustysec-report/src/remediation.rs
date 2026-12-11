//! Deterministic remediation mapping (Phase 8, D8-11) and citation
//! version matching (§6.5). Versioned in code, reviewed like code;
//! never model-generated in the deterministic path.

/// (key prefix or CWE, remediation incl. verification step)
const TABLE: &[(&str, &str)] = &[
    (
        "generic-api-key",
        "Rotate the exposed credential immediately, remove it from source and history, and load secrets from the environment or a secret manager. Verify: re-run the secret scan and confirm the old credential is rejected by the provider.",
    ),
    (
        "hardcoded-secret",
        "Rotate the exposed credential immediately, remove it from source and history, and load secrets from the environment or a secret manager. Verify: re-run the secret scan and confirm the old credential is rejected by the provider.",
    ),
    (
        "CWE-798",
        "Remove hard-coded credentials, rotate any exposed secret, and inject credentials via environment/secret manager. Verify: secret scan is clean and the old credential no longer authenticates.",
    ),
    (
        "CWE-259",
        "Remove hard-coded passwords, rotate exposed credentials, and use a secret manager. Verify: secret scan is clean and old passwords are rejected.",
    ),
    (
        "CWE-79",
        "Contextually encode untrusted output and avoid unsafe DOM sinks; add a Content-Security-Policy as defense in depth. Verify: the reproduction payload renders as inert text.",
    ),
    (
        "CWE-89",
        "Use parameterized queries/prepared statements for all database access; never concatenate input into SQL. Verify: injection payloads in the reproduction no longer alter query results.",
    ),
    (
        "CWE-352",
        "Require anti-CSRF tokens (or SameSite cookies plus origin checks) on state-changing requests. Verify: cross-site forged requests are rejected.",
    ),
    (
        "CWE-22",
        "Canonicalize paths and confine file access to the intended root; reject traversal sequences. Verify: ../ payloads cannot escape the root.",
    ),
    (
        "CWE-78",
        "Avoid shell invocation with user input; use argument-array execution with an allowlist. Verify: metacharacter payloads are treated as literal arguments.",
    ),
    (
        "CWE-918",
        "Allowlist outbound destinations, block private/metadata ranges, and re-validate redirects. Verify: requests to internal addresses are refused.",
    ),
    (
        "CWE-200",
        "Remove the sensitive data from the response/log and review adjacent endpoints for the same exposure. Verify: the data no longer appears for unauthenticated or low-privilege users.",
    ),
    (
        "CWE-327",
        "Replace the broken/risky cryptographic algorithm with a current standard construction and rotate affected keys. Verify: configuration/code no longer references the weak algorithm.",
    ),
    (
        "missing-security-header",
        "Add the missing security response header with a restrictive value and confirm it on all routes. Verify: re-probe shows the header present.",
    ),
    (
        "tls",
        "Disable obsolete TLS versions/ciphers, enable TLS 1.2+ with strong ciphers, and renew/replace weak certificates. Verify: re-scan shows only strong protocol/cipher combinations.",
    ),
];

/// Resolve remediation from rule id prefix or CWE ids.
pub fn remediation_for(rule_id: Option<&str>, cwe_ids: &[String]) -> Option<&'static str> {
    if let Some(rule) = rule_id {
        let rule_l = rule.to_ascii_lowercase();
        for (key, text) in TABLE {
            if rule_l.contains(&key.to_ascii_lowercase()) {
                return Some(text);
            }
        }
    }
    for cwe in cwe_ids {
        for (key, text) in TABLE {
            if key.eq_ignore_ascii_case(cwe) {
                return Some(text);
            }
        }
    }
    None
}

/// Deterministic version-range match for citations (§6.5).
/// Supports `<`, `<=`, `>`, `>=`, `=` prefixes and comma-separated
/// ranges. Returns None when either side is not parseable —
/// "match not determined", never guessed.
pub fn version_matches(version: &str, range: &str) -> Option<bool> {
    let v = parse_version(version)?;
    for part in range.split(',') {
        let part = part.trim();
        let (op, rhs) = if let Some(r) = part.strip_prefix("<=") {
            ("<=", r)
        } else if let Some(r) = part.strip_prefix(">=") {
            (">=", r)
        } else if let Some(r) = part.strip_prefix('<') {
            ("<", r)
        } else if let Some(r) = part.strip_prefix('>') {
            (">", r)
        } else if let Some(r) = part.strip_prefix('=') {
            ("=", r)
        } else {
            ("=", part)
        };
        let r = parse_version(rhs.trim())?;
        let ok = match op {
            "<" => v < r,
            "<=" => v <= r,
            ">" => v > r,
            ">=" => v >= r,
            _ => v == r,
        };
        if !ok {
            return Some(false);
        }
    }
    Some(true)
}

fn parse_version(s: &str) -> Option<Vec<u64>> {
    let s = s.trim().trim_start_matches('v');
    if s.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for p in s.split('.') {
        let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() || digits.len() != p.len() {
            return None;
        }
        parts.push(digits.parse().ok()?);
    }
    while parts.len() < 3 {
        parts.push(0);
    }
    Some(parts)
}

/// Extract a trailing version token from an asset string
/// (e.g. "Apache/2.4.49", "nginx 1.18.0"), if present.
pub fn asset_version(asset: &str) -> Option<String> {
    for token in asset.split(|c: char| c.is_whitespace() || c == '/' || c == ':' || c == '(') {
        let t = token.trim_matches(|c| c == ')' || c == ',' || c == ';');
        if t.chars().filter(|c| *c == '.').count() >= 1
            && t.chars().next().is_some_and(|c| c.is_ascii_digit())
            && parse_version(t).is_some()
        {
            return Some(t.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_by_rule_and_cwe() {
        assert!(remediation_for(Some("generic-api-key"), &[]).is_some());
        assert!(remediation_for(None, &["CWE-79".into()]).is_some());
        assert!(remediation_for(Some("unknown-rule"), &[]).is_none());
    }

    #[test]
    fn version_range_matching() {
        assert_eq!(version_matches("2.4.49", "<2.4.50"), Some(true));
        assert_eq!(version_matches("2.4.50", "<2.4.50"), Some(false));
        assert_eq!(version_matches("1.18.0", ">=1.0,<1.19"), Some(true));
        assert_eq!(version_matches("abc", "<2.0"), None);
        assert_eq!(version_matches("2.4.49", "not-a-range"), None);
    }

    #[test]
    fn asset_version_extraction() {
        assert_eq!(asset_version("Apache/2.4.49 (Unix)"), Some("2.4.49".into()));
        assert_eq!(asset_version("https://app.example.com"), None);
    }
}
