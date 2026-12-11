//! Restricted YAML frontmatter parser (Phase 3 step 3.2 spike outcome).
//!
//! `serde_yaml` is archived/unmaintained (deprecated 0.9.34, 2024) and is
//! rejected for a security tool; maintained forks add supply-chain surface
//! for a deliberately small contract. This parser accepts exactly the
//! documented frontmatter subset — top-level scalars, flow/block string
//! lists, one nested map (`safety`), comments, quoted strings, integers,
//! booleans — and errors clearly, with line numbers, on anything else
//! (anchors/aliases, custom tags, block scalars, tabs, duplicate keys).
//! Frontmatter block is capped at 16 KiB; there is no expansion mechanism
//! to abuse (no anchors), so billion-laughs class attacks do not exist.

use crate::Issue;
use std::io::Read;
use std::path::Path;

pub const FRONTMATTER_CAP_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    List(Vec<String>),
    Map(Vec<(String, Value, usize)>),
}

#[derive(Debug, Clone)]
pub struct ParsedFrontmatter {
    /// (key, value, 1-based line in file)
    pub fields: Vec<(String, Value, usize)>,
    /// Byte offset where the body starts in the full text.
    pub body_offset: usize,
}

impl ParsedFrontmatter {
    pub fn get(&self, key: &str) -> Option<(&Value, usize)> {
        self.fields
            .iter()
            .find(|(k, _, _)| k == key)
            .map(|(_, v, line)| (v, *line))
    }
}

fn is_key_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'
}

/// Strip a trailing ` # comment` outside quotes.
fn strip_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for i in 0..bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1] == b' ') => {
                return s[..i].trim_end();
            }
            _ => {}
        }
    }
    s.trim_end()
}

fn parse_scalar(raw: &str, line: usize, issues: &mut Vec<Issue>) -> Option<Value> {
    let v = raw.trim();
    if v.is_empty() {
        return None;
    }
    // Reject YAML features outside the subset, loudly.
    if v.starts_with(['&', '*', '!', '|', '>', '%', '@', '`']) {
        issues.push(
            Issue::error(format!(
                "unsupported YAML construct starting with '{}' in frontmatter (restricted subset: scalars, lists, one nested map)",
                &v[..1]
            ))
            .line(line),
        );
        return None;
    }
    if let Some(rest) = v.strip_prefix('"') {
        return match rest.strip_suffix('"') {
            Some(inner) if !inner.contains('"') => Some(Value::Str(inner.to_string())),
            _ => {
                issues.push(Issue::error("malformed double-quoted string").line(line));
                None
            }
        };
    }
    if let Some(rest) = v.strip_prefix('\'') {
        return match rest.strip_suffix('\'') {
            Some(inner) => Some(Value::Str(inner.replace("''", "'"))),
            None => {
                issues.push(Issue::error("malformed single-quoted string").line(line));
                None
            }
        };
    }
    match v {
        "true" => return Some(Value::Bool(true)),
        "false" => return Some(Value::Bool(false)),
        "null" | "~" => {
            issues
                .push(Issue::error("null values are not allowed in skill frontmatter").line(line));
            return None;
        }
        _ => {}
    }
    if let Ok(n) = v.parse::<i64>() {
        return Some(Value::Int(n));
    }
    Some(Value::Str(v.to_string()))
}

fn parse_flow_list(raw: &str, line: usize, issues: &mut Vec<Issue>) -> Option<Value> {
    let inner = raw.trim().strip_prefix('[')?.strip_suffix(']')?;
    if inner.trim().is_empty() {
        return Some(Value::List(Vec::new()));
    }
    let mut items = Vec::new();
    for part in inner.split(',') {
        match parse_scalar(part, line, issues) {
            Some(Value::Str(s)) => items.push(s),
            Some(_) => {
                issues.push(Issue::error("list items must be strings").line(line));
                return None;
            }
            None => return None,
        }
    }
    Some(Value::List(items))
}

/// Split and parse the frontmatter block of a full SKILL.md text.
/// Returns (parsed, issues); parsed is None when the block is absent or
/// unparseable. Body is `text[parsed.body_offset..]`.
pub fn parse_frontmatter(text: &str) -> (Option<ParsedFrontmatter>, Vec<Issue>) {
    let mut issues = Vec::new();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines().enumerate();
    match lines.next() {
        Some((_, first)) if first.trim() == "---" => {}
        _ => {
            issues.push(Issue::error(
                "missing YAML frontmatter: file must start with a `---` frontmatter block (see skills/_template/SKILL.md)",
            ));
            return (None, issues);
        }
    }
    // Find closing delimiter within the cap.
    let mut offset = text.find('\n').map(|i| i + 1).unwrap_or(text.len());
    let mut fm_lines: Vec<(usize, &str)> = Vec::new();
    let mut body_offset = None;
    for (idx, line) in text[offset..].lines().enumerate() {
        let line_no = idx + 2;
        let line_len = line.len() + 1;
        if line.trim() == "---" {
            body_offset = Some(offset + line_len);
            break;
        }
        if offset + line_len > FRONTMATTER_CAP_BYTES {
            issues.push(
                Issue::error(format!(
                    "frontmatter exceeds {FRONTMATTER_CAP_BYTES} byte cap without closing `---`"
                ))
                .line(line_no),
            );
            return (None, issues);
        }
        fm_lines.push((line_no, line));
        offset += line_len;
    }
    let Some(body_offset) = body_offset else {
        issues.push(Issue::error(
            "unterminated frontmatter: no closing `---` line",
        ));
        return (None, issues);
    };

    let mut fields: Vec<(String, Value, usize)> = Vec::new();
    let mut i = 0;
    while i < fm_lines.len() {
        let (line_no, raw_line) = fm_lines[i];
        i += 1;
        if raw_line.contains('\t') {
            issues.push(Issue::error("tabs are not allowed in frontmatter").line(line_no));
            continue;
        }
        let line = strip_comment(raw_line);
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with(' ') {
            issues.push(
                Issue::error("unexpected indentation at top level of frontmatter").line(line_no),
            );
            continue;
        }
        let Some(colon) = line.find(':') else {
            issues.push(
                Issue::error(format!("malformed frontmatter line: `{}`", line.trim()))
                    .line(line_no),
            );
            continue;
        };
        let key = line[..colon].trim().to_string();
        if key.is_empty() || !key.chars().all(is_key_char) {
            issues.push(Issue::error(format!("invalid frontmatter key `{key}`")).line(line_no));
            continue;
        }
        if fields.iter().any(|(k, _, _)| *k == key) {
            issues.push(
                Issue::error(format!("duplicate frontmatter key `{key}`"))
                    .field(&key)
                    .line(line_no),
            );
            continue;
        }
        let rest = line[colon + 1..].trim();
        if !rest.is_empty() {
            let value = if rest.starts_with('[') {
                parse_flow_list(rest, line_no, &mut issues)
            } else {
                parse_scalar(rest, line_no, &mut issues)
            };
            if let Some(value) = value {
                fields.push((key, value, line_no));
            }
            continue;
        }
        // Empty value: block list or nested map follows, indented.
        let mut items: Vec<String> = Vec::new();
        let mut map: Vec<(String, Value, usize)> = Vec::new();
        let mut saw_block = false;
        while i < fm_lines.len() {
            let (sub_no, sub_raw) = fm_lines[i];
            if sub_raw.contains('\t') {
                issues.push(Issue::error("tabs are not allowed in frontmatter").line(sub_no));
                i += 1;
                continue;
            }
            let sub = strip_comment(sub_raw);
            if sub.trim().is_empty() {
                i += 1;
                continue;
            }
            if !sub.starts_with(' ') {
                break;
            }
            saw_block = true;
            i += 1;
            let trimmed = sub.trim();
            if let Some(item) = trimmed.strip_prefix("- ") {
                match parse_scalar(item, sub_no, &mut issues) {
                    Some(Value::Str(s)) => items.push(s),
                    Some(_) => issues.push(Issue::error("list items must be strings").line(sub_no)),
                    None => {}
                }
            } else if trimmed == "-" {
                issues.push(Issue::error("empty list item in frontmatter").line(sub_no));
            } else if let Some(c) = trimmed.find(':') {
                let sub_key = trimmed[..c].trim().to_string();
                if sub_key.is_empty() || !sub_key.chars().all(is_key_char) {
                    issues.push(
                        Issue::error(format!("invalid frontmatter key `{sub_key}`")).line(sub_no),
                    );
                    continue;
                }
                if map.iter().any(|(k, _, _)| *k == sub_key) {
                    issues.push(
                        Issue::error(format!("duplicate frontmatter key `{key}.{sub_key}`"))
                            .field(&key)
                            .line(sub_no),
                    );
                    continue;
                }
                let sub_rest = trimmed[c + 1..].trim();
                if sub_rest.is_empty() {
                    issues.push(
                        Issue::error(format!(
                            "nested maps deeper than one level are not supported (`{key}.{sub_key}`)"
                        ))
                        .line(sub_no),
                    );
                    continue;
                }
                if let Some(value) = parse_scalar(sub_rest, sub_no, &mut issues) {
                    map.push((sub_key, value, sub_no));
                }
            } else {
                issues.push(
                    Issue::error(format!("malformed indented frontmatter line: `{trimmed}`"))
                        .line(sub_no),
                );
            }
        }
        if !items.is_empty() && !map.is_empty() {
            issues.push(
                Issue::error(format!(
                    "frontmatter key `{key}` mixes list items and map entries"
                ))
                .field(&key)
                .line(line_no),
            );
        } else if !map.is_empty() {
            fields.push((key, Value::Map(map), line_no));
        } else if saw_block {
            fields.push((key, Value::List(items), line_no));
        } else {
            issues.push(
                Issue::error(format!("frontmatter key `{key}` has no value"))
                    .field(&key)
                    .line(line_no),
            );
        }
    }
    if issues.iter().any(|i| i.severity == crate::Severity::Error) {
        // Still return what parsed so the report can name every defect;
        // callers treat any error as invalid.
        return (
            Some(ParsedFrontmatter {
                fields,
                body_offset,
            }),
            issues,
        );
    }
    (
        Some(ParsedFrontmatter {
            fields,
            body_offset,
        }),
        issues,
    )
}

/// Read only the frontmatter prefix of a SKILL.md (discovery, FR-SKILL-1):
/// chunked reads stop at the closing delimiter; the body is not read
/// beyond the chunk containing the delimiter. Returns the prefix text
/// (frontmatter block + closing line) or an error string.
pub fn read_frontmatter_prefix(path: &Path) -> Result<String, String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = file
            .read(&mut chunk)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf);
        // Closing delimiter present (a `---` line after the first line)?
        let mut lines = text.lines();
        let first_ok = lines.next().map(|l| l.trim() == "---").unwrap_or(false);
        if first_ok && lines.any(|l| l.trim() == "---") {
            // Truncate right after the closing delimiter line.
            let mut offset = 0usize;
            for (idx, line) in text.lines().enumerate() {
                offset += line.len() + 1;
                if idx > 0 && line.trim() == "---" {
                    return Ok(text[..offset.min(text.len())].to_string());
                }
            }
        }
        if buf.len() > FRONTMATTER_CAP_BYTES + 1024 {
            break;
        }
    }
    // No closing delimiter within cap/EOF: hand the capped prefix to the
    // parser, which reports the precise defect.
    let text = String::from_utf8_lossy(&buf).to_string();
    Ok(text.chars().take(FRONTMATTER_CAP_BYTES + 512).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "---\nname: hardcoded-secrets\nversion: 0.1.0\nmodes: [audit, lab]\ndependencies:\n  - scope-validation\nsafety:\n  requires_scope: false\n  approval: assisted-auto\nestimated_context_tokens: 650\n---\n# Body\n";

    #[test]
    fn parses_subset() {
        let (parsed, issues) = parse_frontmatter(GOOD);
        assert!(issues.is_empty(), "{issues:?}");
        let parsed = parsed.unwrap();
        assert_eq!(
            parsed.get("name").unwrap().0,
            &Value::Str("hardcoded-secrets".into())
        );
        assert_eq!(
            parsed.get("modes").unwrap().0,
            &Value::List(vec!["audit".into(), "lab".into()])
        );
        assert!(matches!(parsed.get("safety").unwrap().0, Value::Map(_)));
        assert!(GOOD[parsed.body_offset..].starts_with("# Body"));
    }

    #[test]
    fn rejects_smuggling_constructs() {
        for bad in [
            "---\nname: a\nname: b\n---\n",
            "---\nname: &anchor x\n---\n",
            "---\nname: *anchor\n---\n",
            "---\nname: !!str x\n---\n",
            "---\ndescription: |\n  multi\n---\n",
            "name: no-frontmatter\n",
            "---\nname: x\n",
        ] {
            let (_, issues) = parse_frontmatter(bad);
            assert!(
                issues.iter().any(|i| i.severity == crate::Severity::Error),
                "expected error for {bad:?}, got {issues:?}"
            );
        }
    }

    #[test]
    fn comments_and_quotes() {
        let text = "---\n# guidance comment\nname: x # trailing\ndescription: \"quoted # not comment\"\n---\nbody\n";
        let (parsed, issues) = parse_frontmatter(text);
        assert!(issues.is_empty(), "{issues:?}");
        let parsed = parsed.unwrap();
        assert_eq!(
            parsed.get("description").unwrap().0,
            &Value::Str("quoted # not comment".into())
        );
    }
}
