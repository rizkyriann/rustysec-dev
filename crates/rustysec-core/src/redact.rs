//! Deterministic secret redaction (SEC-6, plan §10). Applied to logs, errors,
//! `config show`, and provider error bodies. Cannot be disabled in Phase 1.

pub const MASK: &str = "[REDACTED]";

/// Replace every occurrence of an exact known secret value.
pub fn redact_exact(text: &str, secret: &str) -> String {
    if secret.len() < 4 {
        return text.to_string();
    }
    text.replace(secret, MASK)
}

const PREFIXES: &[&str] = &[
    "sk-proj-",
    "sk-ant-",
    "sk-",
    "ghp_",
    "gho_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "AKIA",
    "AIza",
    "-----BEGIN",
];

fn is_secret_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '+' | '=')
}

/// Redact common secret shapes: provider keys, bearer tokens, key=value
/// assignments, and PEM private-key blocks.
pub fn redact(text: &str) -> String {
    let mut out = redact_pem(text);
    out = redact_cookie_headers(&out);
    out = redact_assignments(&out);
    out = redact_bearer(&out);
    for prefix in PREFIXES {
        if *prefix == "-----BEGIN" {
            continue; // handled by redact_pem
        }
        out = redact_prefixed(&out, prefix);
    }
    out
}

fn redact_pem(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        if let Some(start) = rest.find("-----BEGIN") {
            if rest[start..].contains("PRIVATE KEY-----") {
                out.push_str(&rest[..start]);
                let after = &rest[start..];
                if let Some(end) = after.find("-----END") {
                    if let Some(close) = after[end..].find("-----") {
                        let total = end + close + 5;
                        out.push_str(MASK);
                        rest = &after[total..];
                        continue;
                    }
                }
                out.push_str(MASK);
                break;
            }
        }
        out.push_str(rest);
        break;
    }
    out
}

fn redact_prefixed(text: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + prefix.len()..];
        let take: usize = after
            .chars()
            .take_while(|c| is_secret_char(*c))
            .map(|c| c.len_utf8())
            .sum();
        // Only redact when the suffix looks like a real token, to avoid
        // mangling ordinary words that merely start with a prefix.
        if take >= 8 {
            out.push_str(MASK);
            rest = &after[take..];
        } else {
            out.push_str(prefix);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn redact_bearer(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut idx = 0;
    while let Some(pos) = lower[idx..].find("bearer ") {
        let start = idx + pos;
        let val_start = start + "bearer ".len();
        let take: usize = text[val_start..]
            .chars()
            .take_while(|c| is_secret_char(*c))
            .map(|c| c.len_utf8())
            .sum();
        if take >= 8 {
            out.push_str(&text[idx..val_start]);
            out.push_str(MASK);
            idx = val_start + take;
        } else {
            out.push_str(&text[idx..val_start]);
            idx = val_start;
        }
    }
    out.push_str(&text[idx..]);
    out
}

/// Phase 10 Wave A (DX-12): `Cookie:` / `Set-Cookie:` header values
/// are session material. Redact the whole value to end-of-line (or
/// closing quote), including every `name=value;` pair — the generic
/// assignment redactor would stop at the first `;` and leak the rest.
fn redact_cookie_headers(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut idx = 0;
    loop {
        // Earliest cookie/set-cookie header start at or after idx,
        // at a word boundary (start, whitespace, quote, or `{`/`[`).
        let mut best: Option<(usize, usize)> = None; // (pos, value_start)
        for name in ["set-cookie", "cookie"] {
            let mut search = idx;
            while let Some(pos) = lower[search..].find(name) {
                let abs = search + pos;
                let boundary = abs == 0
                    || matches!(
                        text.as_bytes()[abs - 1],
                        b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b'{' | b'[' | b','
                    );
                let after = abs + name.len();
                let tail = &text[after..];
                let trimmed = tail.trim_start_matches([' ', '\t', '"', '\'']);
                if boundary && (trimmed.starts_with(':') || trimmed.starts_with('=')) {
                    let value_start = text.len() - trimmed.len() + 1;
                    if best.map(|(b, _)| abs < b).unwrap_or(true) {
                        best = Some((abs, value_start));
                    }
                    break;
                }
                search = abs + name.len();
                if search >= text.len() {
                    break;
                }
            }
        }
        let Some((_pos, value_start)) = best else {
            out.push_str(&text[idx..]);
            break;
        };
        // Skip spaces after the separator, then redact to EOL/quote.
        let rest = &text[value_start..];
        let spaces = rest.len() - rest.trim_start_matches([' ', '\t', '"', '\'']).len();
        let val_begin = value_start + spaces;
        let val = &text[val_begin..];
        let end_rel = val.find(['\n', '\r', '"']).unwrap_or(val.len());
        if end_rel == 0 {
            out.push_str(&text[idx..val_begin]);
            idx = val_begin;
            continue;
        }
        out.push_str(&text[idx..val_begin]);
        out.push_str(MASK);
        idx = val_begin + end_rel;
    }
    out
}

const ASSIGN_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "auth_token",
    "password",
    "passwd",
    "private_key",
    "client_secret",
    "secret",
    "token",
    "authorization",
    "x-api-key",
    "x-auth-token",
    "cookie",
    "set-cookie",
];

fn redact_assignments(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut idx = 0;
    'outer: while idx < text.len() {
        // Find earliest assignment-key occurrence at or after idx.
        let mut best: Option<(usize, usize)> = None; // (pos, key_len)
        for key in ASSIGN_KEYS {
            if let Some(pos) = lower[idx..].find(key) {
                let abs = idx + pos;
                if best.map(|(b, _)| abs < b).unwrap_or(true) {
                    best = Some((abs, key.len()));
                }
            }
        }
        let Some((pos, key_len)) = best else {
            out.push_str(&text[idx..]);
            break;
        };
        // Expect optional spaces/quotes then '=' or ':' then a value.
        let after_key = pos + key_len;
        let tail = &text[after_key..];
        let trimmed = tail.trim_start_matches([' ', '\t', '"', '\'']);
        let skipped = tail.len() - trimmed.len();
        if trimmed.starts_with('=') || trimmed.starts_with(':') {
            let val_part = trimmed[1..].trim_start_matches([' ', '\t', '"', '\'']);
            let val_offset = text.len() - val_part.len();
            // Do not redact env-var *names* (api_key_env = "RUSTYSEC_API_KEY")
            // or obvious placeholders.
            let key_text = &lower[pos..after_key];
            let take: usize = val_part
                .chars()
                .take_while(|c| is_secret_char(*c))
                .map(|c| c.len_utf8())
                .sum();
            let value = &val_part[..take];
            let looks_like_env_name = value
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                && value.contains('_');
            if key_text == "api_key" && lower[after_key..].starts_with("_env") {
                out.push_str(&text[idx..after_key]);
                idx = after_key;
                continue 'outer;
            }
            if take >= 4 && !looks_like_env_name {
                // `Authorization: Bearer <token>`: redact the token too.
                let mut end = val_offset + take;
                if value.eq_ignore_ascii_case("bearer") {
                    let rest = &text[end..];
                    let spaces = rest.len() - rest.trim_start().len();
                    let tok: usize = rest[spaces..]
                        .chars()
                        .take_while(|c| is_secret_char(*c))
                        .map(|c| c.len_utf8())
                        .sum();
                    end += spaces + tok;
                }
                out.push_str(&text[idx..val_offset]);
                out.push_str(MASK);
                idx = end;
                continue 'outer;
            }
            let _ = skipped;
        }
        out.push_str(&text[idx..after_key]);
        idx = after_key;
    }
    out
}

/// Truncate to at most `max` chars (on a char boundary), noting truncation.
pub fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut s: String = text.chars().take(max).collect();
    s.push_str("…[truncated]");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_provider_keys() {
        let s = redact("key is sk-proj-abcdef1234567890XYZ and sk-1234567890abcdef");
        assert!(!s.contains("abcdef1234567890"), "{s}");
        assert!(s.contains(MASK));
    }

    #[test]
    fn redacts_bearer_and_assignments() {
        let s = redact("Authorization: Bearer abcdef1234567890");
        assert!(!s.contains("abcdef1234567890"), "{s}");
        let s = redact("api_key = \"supersecretvalue123\"");
        assert!(!s.contains("supersecretvalue123"), "{s}");
        let s = redact("password: hunter2hunter2");
        assert!(!s.contains("hunter2"), "{s}");
    }

    #[test]
    fn redacts_cookie_and_set_cookie_headers() {
        // Every pair after the first `;` must go too (DX-12 corpus).
        let s = redact("Cookie: PHPSESSID=synthetic-session-1; security=low; theme=dark");
        assert!(!s.contains("synthetic-session-1"), "{s}");
        assert!(!s.contains("security=low"), "{s}");
        assert!(s.contains(MASK), "{s}");
        let s = redact("set-cookie: session=synthetic-session-2; Path=/; HttpOnly\nnext line");
        assert!(!s.contains("synthetic-session-2"), "{s}");
        assert!(s.contains("next line"), "{s}");
        let s = redact(r#"{"Cookie": "PHPSESSID=synthetic-session-3; security=low"}"#);
        assert!(!s.contains("synthetic-session-3"), "{s}");
        assert!(!s.contains("security=low"), "{s}");
        // Ordinary prose mentioning cookies is untouched.
        assert_eq!(redact("the cookie jar is empty"), "the cookie jar is empty");
    }

    #[test]
    fn keeps_env_var_names_and_normal_text() {
        let s = redact("api_key_env = \"RUSTYSEC_API_KEY\"");
        assert!(s.contains("RUSTYSEC_API_KEY"), "{s}");
        assert_eq!(redact("hello world"), "hello world");
    }

    #[test]
    fn redacts_pem_and_exact() {
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIabc123\n-----END PRIVATE KEY----- done";
        let s = redact(pem);
        assert!(!s.contains("MIIabc123"), "{s}");
        assert!(s.contains("done"));
        assert_eq!(
            redact_exact("token=abc12345 end", "abc12345"),
            format!("token={MASK} end")
        );
    }
}
