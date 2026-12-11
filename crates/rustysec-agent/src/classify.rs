//! Deterministic-first task classification (FR-AGENT-4, D2-2). The cheap
//! model is consulted only when rules return ambiguous; user flags/mode
//! always win because classification never changes mode or scope.

use rustysec_core::Mode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    /// learn | audit | recon-scope | vuln-hunt | general
    pub category: String,
    pub needs_tools: bool,
    pub reason: String,
    pub ambiguous: bool,
}

fn looks_like_path(prompt: &str) -> bool {
    prompt.split_whitespace().any(|word| {
        let w = word.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
        (w.starts_with("./") || w.starts_with("../") || w.starts_with('/'))
            || (w.contains('/') && w.contains('.'))
    })
}

fn looks_like_network_target(prompt: &str) -> bool {
    let lower = prompt.to_ascii_lowercase();
    lower.contains("http://")
        || lower.contains("https://")
        || prompt.split_whitespace().any(|word| {
            let w = word.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
            w.parse::<std::net::IpAddr>().is_ok()
                || (w.matches('.').count() >= 2
                    && w.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')))
        })
}

pub fn classify_rules(prompt: &str, mode: Mode) -> Classification {
    let lower = prompt.to_ascii_lowercase();
    let learn_markers = [
        "explain",
        "what is",
        "what does",
        "how does",
        "how do i",
        "jelaskan",
        "apa itu",
        "bagaimana cara",
        "difference between",
        "perbedaan",
    ];
    let audit_markers = [
        "audit",
        "review this code",
        "review the code",
        "check this repo",
        "check this directory",
        "scan this code",
        "secret",
        "hardcoded",
        "vulnerab",
        "periksa kode",
        "cek repo",
    ];
    let recon_markers = [
        "recon",
        "subdomain",
        "enumerate",
        "port scan",
        "in scope",
        "scope",
        "bug bounty",
    ];
    let file_markers = [
        "file",
        "directory",
        "folder",
        "repo",
        "repository",
        "list",
        "read",
        "search",
        "grep",
        "hash",
        "diff",
        "git",
        "lihat isi",
        "daftar file",
    ];

    if mode == Mode::Audit {
        return Classification {
            category: "audit".into(),
            needs_tools: true,
            reason: "classify:rules:mode-audit".into(),
            ambiguous: false,
        };
    }
    // A named vulnerability class is a hunt task, not recon: without
    // this, "SSRF plan for DVWA at 127.0.0.1:8080" classified
    // recon-scope and routing forced recon triage skills.
    let vuln_markers = [
        "ssrf",
        "idor",
        "xss",
        "sqli",
        "sql injection",
        "rce",
        "remote code execution",
        "lfi",
        "xxe",
        "csrf",
        "ssti",
        "path traversal",
        "auth bypass",
        "access control",
        "race condition",
        "open redirect",
        "jwt",
        "oauth",
        "saml",
        "graphql",
        "prototype pollution",
        "deserialization",
        "file upload",
        "command injection",
    ];
    let learn_shaped = learn_markers.iter().any(|m| lower.contains(m));
    if mode != Mode::Learn && vuln_markers.iter().any(|m| lower.contains(m)) {
        return Classification {
            category: "vuln-hunt".into(),
            needs_tools: true,
            reason: "classify:rules:vuln-markers".into(),
            ambiguous: false,
        };
    }
    if learn_shaped && mode == Mode::Learn {
        return Classification {
            category: "learn".into(),
            needs_tools: false,
            reason: "classify:rules:learn-markers".into(),
            ambiguous: false,
        };
    }
    if audit_markers.iter().any(|m| lower.contains(m)) || looks_like_path(prompt) {
        return Classification {
            category: "audit".into(),
            needs_tools: true,
            reason: "classify:rules:audit-markers".into(),
            ambiguous: false,
        };
    }
    if recon_markers.iter().any(|m| lower.contains(m)) || looks_like_network_target(prompt) {
        return Classification {
            category: "recon-scope".into(),
            needs_tools: true,
            reason: "classify:rules:network-target".into(),
            ambiguous: false,
        };
    }
    if file_markers.iter().any(|m| lower.contains(m)) {
        return Classification {
            category: "general".into(),
            needs_tools: true,
            reason: "classify:rules:file-markers".into(),
            ambiguous: false,
        };
    }
    if mode != Mode::Learn {
        return Classification {
            category: "general".into(),
            needs_tools: true,
            reason: "classify:rules:work-mode".into(),
            ambiguous: false,
        };
    }
    // Short conversational prompts need no tools and no fallback call.
    if prompt.split_whitespace().count() <= 6 {
        return Classification {
            category: "learn".into(),
            needs_tools: false,
            reason: "classify:rules:short-prompt".into(),
            ambiguous: false,
        };
    }
    Classification {
        category: "general".into(),
        needs_tools: true,
        reason: "classify:ambiguous".into(),
        ambiguous: true,
    }
}

/// Parse the cheap-model fallback's structured reply. Any failure returns
/// None and the caller uses the deterministic default — never a retry loop.
pub fn parse_fallback(text: &str) -> Option<Classification> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    let value: serde_json::Value = serde_json::from_str(&text[start..=end]).ok()?;
    let category = value.get("category")?.as_str()?;
    if !matches!(
        category,
        "learn" | "audit" | "recon-scope" | "vuln-hunt" | "general"
    ) {
        return None;
    }
    let needs_tools = value.get("needs_tools")?.as_bool()?;
    Some(Classification {
        category: category.to_string(),
        needs_tools,
        reason: "classify:cheap-fallback".into(),
        ambiguous: false,
    })
}

pub const FALLBACK_SYSTEM: &str = "Classify the user task for a cybersecurity CLI agent. \
Reply with ONLY a JSON object: {\"category\":\"learn|audit|recon-scope|vuln-hunt|general\",\"needs_tools\":true|false}. \
learn = explain concepts, no local files needed. audit = inspect local code/files. \
recon-scope = network target work. vuln-hunt = named vulnerability class testing. general = anything else. needs_tools=false only for pure explanation.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_resolve_common_cases() {
        let c = classify_rules("explain SSRF briefly", Mode::Learn);
        assert_eq!(c.category, "learn");
        assert!(!c.needs_tools && !c.ambiguous);
        let c = classify_rules("audit ./my-repo for hardcoded secrets", Mode::Learn);
        assert_eq!(c.category, "audit");
        assert!(c.needs_tools);
        let c = classify_rules(
            "buat rencana pengujian SSRF untuk DVWA di 127.0.0.1:8080",
            Mode::BugBounty,
        );
        assert_eq!(c.category, "vuln-hunt");
        let c = classify_rules("explain SSRF briefly", Mode::Learn);
        assert_eq!(c.category, "learn");
        let c = classify_rules("check scope for app.example.com", Mode::BugBounty);
        assert_eq!(c.category, "recon-scope");
        let c = classify_rules("list files here", Mode::Learn);
        assert!(c.needs_tools && !c.ambiguous);
        let c = classify_rules("hello", Mode::Learn);
        assert!(!c.ambiguous);
        let c = classify_rules(
            "I have a thing I want to think through with you carefully today",
            Mode::Learn,
        );
        assert!(c.ambiguous);
        // Mode wins over learn markers.
        let c = classify_rules("explain this", Mode::Audit);
        assert_eq!(c.category, "audit");
    }

    #[test]
    fn fallback_parsing_is_strict() {
        let c = parse_fallback("{\"category\":\"audit\",\"needs_tools\":true}").unwrap();
        assert_eq!(c.category, "audit");
        assert!(parse_fallback("no json here").is_none());
        assert!(parse_fallback("{\"category\":\"evil\",\"needs_tools\":true}").is_none());
        assert!(parse_fallback("{\"category\":\"audit\"}").is_none());
    }
}
