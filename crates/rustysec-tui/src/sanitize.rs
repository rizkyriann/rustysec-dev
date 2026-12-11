//! Hostile-text rendering defense (Phase 9 plan §8.3, SEC-6/10).
//!
//! Finding titles, hostnames, banners, model output, and skill names
//! are untrusted data. Nothing rendered by the TUI may carry terminal
//! escape sequences or control characters into the render stream:
//! ratatui writes cell symbols verbatim, so an embedded ESC would be
//! interpreted by the operator's terminal. Every untrusted string
//! passes through here first. Redaction already happened upstream;
//! this layer only neutralizes terminal-control tricks.

/// Cap for single-line fields (titles, assets, ids).
pub const MAX_LINE_CHARS: usize = 512;
/// Cap for one line of multi-line text (report preview, scrollback).
pub const MAX_TEXT_LINE_CHARS: usize = 2_000;

/// True for characters that can spoof layout in a single-line field:
/// bidi controls/isolates, zero-width characters, BOM, soft hyphen,
/// and Unicode line/paragraph separators.
fn is_spoofing(c: char) -> bool {
    matches!(c,
        '\u{00ad}'                 // soft hyphen
        | '\u{061c}'               // arabic letter mark
        | '\u{180e}'               // mongolian vowel separator
        | '\u{200b}'..='\u{200f}'  // zero-width + LRM/RLM
        | '\u{2028}'..='\u{202e}'  // line/para sep + bidi embeddings/overrides
        | '\u{2060}'..='\u{2064}'  // word joiner + invisible operators
        | '\u{2066}'..='\u{2069}'  // bidi isolates
        | '\u{feff}'               // BOM / zero-width no-break space
    )
}

/// Strip ANSI/VT escape sequences (CSI, OSC, DCS/APC/PM/SOS, and
/// two-character escapes) plus C0/C1 control characters. Tab becomes
/// a space; newline is preserved only when `keep_newlines` is set.
fn strip_escapes_and_controls(input: &str, keep_newlines: bool) -> String {
    let mut out = String::with_capacity(input.len().min(4096));
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => {
                // Escape sequence: consume it whole, emit nothing.
                match chars.peek() {
                    // CSI: ESC [ params/intermediates final 0x40..=0x7e
                    Some('[') => {
                        chars.next();
                        for n in chars.by_ref() {
                            if ('\u{40}'..='\u{7e}').contains(&n) {
                                break;
                            }
                        }
                    }
                    // OSC/DCS/APC/PM/SOS: ESC ]/P/_/^/X ... BEL or ST (ESC \)
                    Some(']' | 'P' | '_' | '^' | 'X') => {
                        chars.next();
                        let mut prev_esc = false;
                        for n in chars.by_ref() {
                            if n == '\u{07}' || (prev_esc && n == '\\') {
                                break;
                            }
                            prev_esc = n == '\u{1b}';
                        }
                    }
                    // Character-set / other nF sequences and two-char escapes.
                    Some(_) => {
                        let n = chars.next().unwrap_or(' ');
                        if ('\u{20}'..='\u{2f}').contains(&n) {
                            // Intermediate bytes, then one final byte.
                            for m in chars.by_ref() {
                                if ('\u{30}'..='\u{7e}').contains(&m) {
                                    break;
                                }
                            }
                        }
                    }
                    None => {}
                }
            }
            '\t' => out.push(' '),
            '\n' if keep_newlines => out.push('\n'),
            '\r' => {
                if keep_newlines && chars.peek() != Some(&'\n') {
                    out.push('\n');
                }
            }
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn cap_chars(s: String, max: usize) -> String {
    if s.chars().count() <= max {
        return s;
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Sanitize an untrusted single-line field: escapes/controls stripped,
/// bidi/zero-width spoofing characters removed, newlines flattened,
/// length capped with a visible ellipsis.
pub fn sanitize_line(input: &str) -> String {
    let stripped = strip_escapes_and_controls(input, false);
    let cleaned: String = stripped.chars().filter(|c| !is_spoofing(*c)).collect();
    cap_chars(cleaned.trim().to_string(), MAX_LINE_CHARS)
}

/// Sanitize untrusted multi-line text (report preview, scrollback):
/// escapes/controls stripped, newlines kept, each line capped.
/// Bidi/zero-width characters are also removed: report/model text has
/// no legitimate need for them and they can spoof rendered lines.
pub fn sanitize_text(input: &str) -> String {
    let stripped = strip_escapes_and_controls(input, true);
    let cleaned: String = stripped.chars().filter(|c| !is_spoofing(*c)).collect();
    cleaned
        .split('\n')
        .map(|line| cap_chars(line.trim_end().to_string(), MAX_TEXT_LINE_CHARS))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Sanitize a streaming assistant delta: like `sanitize_text` but
/// preserves leading/trailing spaces within the chunk (word
/// boundaries across deltas must survive coalescing).
pub fn sanitize_delta(input: &str) -> String {
    let stripped = strip_escapes_and_controls(input, true);
    let cleaned: String = stripped.chars().filter(|c| !is_spoofing(*c)).collect();
    cap_chars(cleaned, MAX_TEXT_LINE_CHARS * 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_csi_osc_and_controls() {
        assert_eq!(sanitize_line("\x1b[31mRED\x1b[0m plain"), "RED plain");
        assert_eq!(
            sanitize_line("\x1b]8;;https://evil.example\x07click\x1b]8;;\x07"),
            "click"
        );
        assert_eq!(sanitize_line("\x1b]0;fake title\x07host"), "host");
        assert_eq!(sanitize_line("a\x07b\x00c\u{9b}d"), "abcd");
        assert_eq!(sanitize_line("line1\nline2\rline3"), "line1line2line3");
        assert_eq!(sanitize_line("tab\there"), "tab here");
        // Unterminated sequence at end of string must not panic or leak.
        assert_eq!(sanitize_line("ok\x1b["), "ok");
        assert_eq!(sanitize_line("ok\x1b"), "ok");
    }

    #[test]
    fn strips_bidi_and_zero_width_in_single_line() {
        // RLO spoof: "moc.elpmaxe" rendered reversed without defense.
        assert_eq!(
            sanitize_line("safe\u{202e}moc.elpmaxe\u{202c}"),
            "safemoc.elpmaxe"
        );
        assert_eq!(
            sanitize_line("a\u{200b}b\u{feff}c\u{2066}d\u{2069}"),
            "abcd"
        );
        assert_eq!(sanitize_line("x\u{2028}y"), "xy");
    }

    #[test]
    fn caps_long_lines_with_ellipsis() {
        let long = "A".repeat(10_000);
        let out = sanitize_line(&long);
        assert_eq!(out.chars().count(), MAX_LINE_CHARS);
        assert!(out.ends_with('…'));
        let text = sanitize_text(&format!("{long}\nshort"));
        let mut lines = text.split('\n');
        assert_eq!(lines.next().unwrap().chars().count(), MAX_TEXT_LINE_CHARS);
        assert_eq!(lines.next().unwrap(), "short");
    }

    #[test]
    fn text_keeps_newlines_but_not_escapes() {
        assert_eq!(
            sanitize_text("# Title\n\x1b[1mBold\x1b[0m\n- item"),
            "# Title\nBold\n- item"
        );
    }
}
