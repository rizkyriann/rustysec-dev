//! Deterministic-first skill routing (PRD §12.2, D3-5/D3-7).
//! Pin wins; category/keyword scoring with a confidence threshold;
//! no-skill is a valid outcome. Every selection and exclusion carries a
//! human-readable reason (routing is never a black box, §6.7).

use crate::{SkillEntry, SkillIndex, Verdict};
use rustysec_core::{Autonomy, Mode};
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct RoutingInput {
    pub prompt: String,
    pub mode: Mode,
    pub autonomy: Autonomy,
    /// Phase 2 classification category: learn|audit|recon-scope|general.
    pub classification: String,
    pub needs_tools: bool,
    pub pinned: Vec<String>,
    pub allow_missing_tools: bool,
    pub max_skills: usize,
    pub has_scope: bool,
    /// Guided deterministic synthesis: pinned skills only, no
    /// auto-routing (the synthesis prompt is Rust-generated, so
    /// routing on it selects irrelevant skills and bloats context).
    pub guided_synthesis: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CandidateReport {
    pub name: String,
    pub score: i64,
    pub reasons: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded: Option<String>,
    pub selected: bool,
    /// Not hard-excluded (verdict/mode/autonomy/scope): eligible for the
    /// cheap-model fallback candidate list (top-K=12, plan §9).
    pub eligible: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoutingDecision {
    /// Selected skill names, dependency-first order.
    pub selected: Vec<String>,
    pub candidates: Vec<CandidateReport>,
    pub ambiguous: bool,
    pub fallback_used: bool,
    /// Fatal routing problem (bad pin, cap exceeded). Task must not start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

const STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "this", "that", "from", "into", "please", "tolong", "untuk",
    "yang", "dan", "dari", "pada", "ini", "itu", "saya", "aku", "bisa", "check", "cek",
];

pub fn keywords(prompt: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for word in prompt
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
    {
        // Pure-numeric tokens (IP octets, ports) never match skills.
        if word.len() >= 3
            && !word.chars().all(|c| c.is_ascii_digit())
            && !STOPWORDS.contains(&word)
            && !out.contains(&word.to_string())
        {
            out.push(word.to_string());
        }
    }
    out
}

fn category_match(classification: &str, mode: Mode, category: &str) -> bool {
    match classification {
        "audit" => category == "source-code-security",
        "recon-scope" => matches!(category, "reconnaissance" | "network-security"),
        "vuln-hunt" => matches!(category, "web-security" | "vulnerability-research"),
        "learn" => category == "learning",
        _ => mode == Mode::Audit && category == "source-code-security",
    }
}

struct Scored<'a> {
    entry: &'a SkillEntry,
    score: i64,
    keyword_matches: usize,
    name_token_matches: usize,
    category: bool,
    reasons: Vec<String>,
    excluded: Option<String>,
}

/// Light plural normalization for routing matches (`subdomains` ->
/// `subdomain`); routing-only, index text is unchanged.
fn singular(token: &str) -> String {
    if token.len() > 4 && token.ends_with('s') && !token.ends_with("ss") {
        token[..token.len() - 1].to_string()
    } else {
        token.to_string()
    }
}

fn methodology_shaped(prompt_lower: &str) -> bool {
    [
        "what should i do next",
        "what next",
        "where am i",
        "methodology",
        "workflow",
        "feeling lost",
        "start hunting",
        "new program",
        "switching targets",
        "hunting session",
    ]
    .iter()
    .any(|p| prompt_lower.contains(p))
}

fn triage_shaped(prompt_lower: &str) -> bool {
    [
        "triage",
        "dataset",
        "asm data",
        "osint data",
        "start of",
        "awal engagement",
        "new engagement",
        "scope triage",
    ]
    .iter()
    .any(|p| prompt_lower.contains(p))
}

/// Payload skills load only on an explicit payload request — the word
/// "payload" in a negated instruction ("jangan eksekusi payload") or a
/// plan prompt must not outrank the hunt playbook.
fn payload_explicit(prompt_lower: &str) -> bool {
    if [
        "jangan",
        "don't",
        "do not",
        "tanpa payload",
        "no payload",
        "not execute",
        "tidak eksekusi",
    ]
    .iter()
    .any(|p| prompt_lower.contains(p))
    {
        return false;
    }
    [
        "payload for",
        "payloads for",
        "payload untuk",
        "payload list",
        "list payload",
        "give me payload",
        "show payload",
        "contoh payload",
        "beri payload",
        "payload-",
        "payloads",
    ]
    .iter()
    .any(|p| prompt_lower.contains(p))
}

/// Prompt words that describe the harness/synthesis, not a skill topic.
const ROUTING_GENERIC: &[&str] = &[
    "scope",
    "scanner",
    "summarize",
    "deterministic",
    "results",
    "result",
    "blocked",
    "cache",
    "status",
    "evidence",
    "ids",
    "steps",
    "step",
    "in-scope",
    "disclose",
    "errors",
    "error",
    "invent",
    "widen",
    "cite",
    "never",
    "guided",
    "synthesis",
    "route",
    "routed",
    "berdasarkan",
    "rencana",
    "pengujian",
    "validasi",
    "langkah",
    "cukup",
    "jangan",
    "eksekusi",
    "aman",
    "buat",
];

pub fn route(index: &SkillIndex, input: &RoutingInput) -> RoutingDecision {
    let prompt_keywords: Vec<String> = keywords(&input.prompt)
        .iter()
        .map(|k| singular(k))
        .collect();
    let prompt_lower = input.prompt.to_ascii_lowercase();
    // Name-token document frequency: rare class tokens (`idor`, `ssrf`)
    // outweigh common ones (`api`, `web`) across a large corpus.
    let mut name_token_df: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for entry in &index.entries {
        if let Some(meta) = &entry.metadata {
            for token in keywords(&meta.name.replace('-', " ")) {
                *name_token_df.entry(singular(&token)).or_insert(0) += 1;
            }
        }
    }
    let mut candidates: Vec<CandidateReport> = Vec::new();
    let mut scored: Vec<Scored> = Vec::new();
    let mut error: Option<String> = None;

    // Pin validation first: pinning invalid/untrusted/unknown is an error
    // naming the verdict; unavailable needs --allow-missing-tools (D3-6).
    for pin in &input.pinned {
        match index.get(pin) {
            None => {
                error = Some(format!(
                    "pinned skill `{pin}` not found in any skills directory (see `rustysec skills list --all`)"
                ));
            }
            Some(entry) => match &entry.verdict {
                Verdict::Valid => {}
                Verdict::Compat => {
                    if !entry.missing_tools.is_empty() && !input.allow_missing_tools {
                        error = Some(format!(
                            "pinned skill `{pin}` is compat but its derived required tools are not available: {} (pin with --allow-missing-tools to load as knowledge-only)",
                            entry.missing_tools.join(", ")
                        ));
                    }
                }
                Verdict::Unavailable { missing_tools } => {
                    if !input.allow_missing_tools {
                        error = Some(format!(
                            "pinned skill `{pin}` is unavailable: required tools not implemented yet: {} (pin with --allow-missing-tools to load as knowledge-only)",
                            missing_tools.join(", ")
                        ));
                    }
                }
                Verdict::Invalid => {
                    error = Some(format!(
                        "pinned skill `{pin}` is invalid: {} (see `rustysec skills validate`)",
                        entry
                            .issues
                            .iter()
                            .filter(|i| i.severity == crate::Severity::Error)
                            .map(|i| i.message.clone())
                            .collect::<Vec<_>>()
                            .join("; ")
                    ));
                }
                Verdict::Untrusted => {
                    error = Some(format!(
                        "pinned skill `{pin}` is untrusted (project skills); pass --trust-project-skills to trust it"
                    ));
                }
                Verdict::Shadowed { .. } => {
                    error = Some(format!("pinned skill `{pin}` is shadowed"));
                }
            },
        }
    }

    for entry in &index.entries {
        if matches!(entry.verdict, Verdict::Shadowed { .. }) {
            candidates.push(CandidateReport {
                name: entry.name.clone(),
                score: 0,
                reasons: vec![],
                excluded: Some("shadowed by higher-precedence copy".into()),
                selected: false,
                eligible: false,
            });
            continue;
        }
        let Some(meta) = &entry.metadata else {
            candidates.push(CandidateReport {
                name: entry.name.clone(),
                score: 0,
                reasons: vec![],
                excluded: Some(format!("{}: no valid metadata", entry.verdict.as_str())),
                selected: false,
                eligible: false,
            });
            continue;
        };
        let pinned = input.pinned.contains(&entry.name);
        let mut reasons: Vec<String> = Vec::new();
        let mut excluded: Option<String> = None;
        let mut score: i64 = 0;

        match &entry.verdict {
            Verdict::Valid => {}
            Verdict::Compat => {
                reasons.push("compat (derived metadata)".into());
                if !entry.missing_tools.is_empty() {
                    if pinned && input.allow_missing_tools {
                        reasons.push(format!(
                            "pinned with --allow-missing-tools; missing: {}",
                            entry.missing_tools.join(", ")
                        ));
                    } else {
                        excluded = Some(format!(
                            "compat but derived required tools not available: {}",
                            entry.missing_tools.join(", ")
                        ));
                    }
                }
            }
            Verdict::Unavailable { missing_tools } => {
                if pinned && input.allow_missing_tools {
                    reasons.push(format!(
                        "pinned with --allow-missing-tools; missing: {}",
                        missing_tools.join(", ")
                    ));
                } else {
                    excluded = Some(format!(
                        "unavailable: required tools not implemented yet: {}",
                        missing_tools.join(", ")
                    ));
                }
            }
            Verdict::Invalid => excluded = Some("invalid (see skills validate)".into()),
            Verdict::Untrusted => {
                excluded = Some("untrusted project skill (pass --trust-project-skills)".into())
            }
            Verdict::Shadowed { .. } => unreachable!(),
        }
        if excluded.is_none() && !pinned {
            if !meta.modes.iter().any(|m| m == input.mode.as_str()) {
                excluded = Some(format!(
                    "mode {} not in skill modes [{}]",
                    input.mode,
                    meta.modes.join(", ")
                ));
            } else if !meta.autonomy.is_empty()
                && !meta.autonomy.iter().any(|a| a == input.autonomy.as_str())
            {
                excluded = Some(format!(
                    "autonomy {} not in skill autonomy [{}]",
                    input.autonomy,
                    meta.autonomy.join(", ")
                ));
            } else if input.mode == Mode::Learn
                && matches!(
                    meta.risk_class.as_str(),
                    "intrusive" | "filesystem-write" | "network-active"
                )
            {
                excluded = Some(format!(
                    "risk class {} not allowed in learn mode",
                    meta.risk_class
                ));
            } else if meta.safety.requires_scope
                && !input.has_scope
                && matches!(meta.risk_class.as_str(), "network-active" | "intrusive")
            {
                excluded = Some(
                    "requires an active scope for network-active work; none configured".into(),
                );
            }
        }

        // bb-methodology is an orchestrator: the router routes (plan §9).
        // It auto-routes only for methodology-shaped prompts; pin wins.
        if excluded.is_none() && !pinned && entry.compat.is_some() {
            if entry.name == "bb-methodology" && !methodology_shaped(&prompt_lower) {
                excluded = Some(
                    "orchestrator skill: loads only when pinned or for methodology-shaped prompts"
                        .into(),
                );
            } else if entry.name == "recon-scope-triage" && !triage_shaped(&prompt_lower) {
                // Live DVWA regression: recon-scope classification
                // forced triage over the actual vuln playbook.
                excluded = Some(
                    "triage skill: loads only when pinned or for triage/dataset prompts".into(),
                );
            }
        }
        if excluded.is_none() && !pinned && input.guided_synthesis {
            excluded = Some("guided synthesis: pinned skills only, no auto-routing".into());
        }

        let category = category_match(&input.classification, input.mode, &meta.category);
        if category {
            score += 50;
            if entry.compat.is_some() {
                reasons.push(format!(
                    "category match ({} derived from path/keywords)",
                    meta.category
                ));
            } else {
                reasons.push(format!("category match ({})", meta.category));
            }
        }
        // Keyword overlap with name/description/category tokens. Compat
        // skills also match against the full-description keyword index
        // (DC-6); corpus-generic tokens never count (plan §9), and name
        // tokens outweigh description tokens.
        let mut haystack: HashSet<String> = keywords(&format!(
            "{} {} {}",
            meta.name.replace('-', " "),
            meta.description,
            meta.category.replace('-', " ")
        ))
        .into_iter()
        .collect();
        if let Some(compat) = &entry.compat {
            haystack.extend(compat.keyword_index.iter().cloned());
        }
        let haystack: HashSet<String> = haystack.iter().map(|k| singular(k)).collect();
        let name_tokens: HashSet<String> = keywords(&meta.name.replace('-', " "))
            .iter()
            .map(|k| singular(k))
            .collect();
        let matched: Vec<&String> = prompt_keywords
            .iter()
            .filter(|k| {
                haystack.contains(*k)
                    && !crate::compat::GENERIC_STOPLIST.contains(&k.as_str())
                    && !ROUTING_GENERIC.contains(&k.as_str())
                    && !(k.as_str() == "payload" && !payload_explicit(&prompt_lower))
            })
            .collect();
        let keyword_matches = matched.len();
        if keyword_matches > 0 {
            score += (keyword_matches as i64 * 10).min(40);
            reasons.push(format!(
                "keywords: {}",
                matched
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let name_matched: Vec<&String> = prompt_keywords
            .iter()
            .filter(|k| {
                name_tokens.contains(*k)
                    && !crate::compat::GENERIC_STOPLIST.contains(&k.as_str())
                    && !ROUTING_GENERIC.contains(&k.as_str())
            })
            .collect();
        if !name_matched.is_empty() {
            let weight: i64 = name_matched
                .iter()
                .map(|k| match name_token_df.get(*k).copied().unwrap_or(1) {
                    0..=3 => 40,
                    4..=8 => 25,
                    _ => 10,
                })
                .sum::<i64>()
                .min(80);
            score += weight;
            reasons.push(format!(
                "name tokens: {}",
                name_matched
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if category && keyword_matches == 0 && name_matched.is_empty() && !pinned {
            // Category alone (e.g. network-security for a scanner
            // synthesis prompt) must not qualify an irrelevant skill.
            score -= 50;
            reasons.push("category match without topic match (+0)".into());
        }
        if prompt_lower.contains(&meta.name.replace('-', " ")) || prompt_lower.contains(&meta.name)
        {
            score += 30;
            reasons.push("name mentioned in prompt".into());
        }
        if entry.compat.is_some() && entry.name.starts_with("hunt-") {
            if name_matched.is_empty() {
                score += 5;
                reasons.push("hunt-* playbook (primary hunting skill)".into());
            } else {
                score += 30;
                reasons.push("hunt-* playbook is primary for hunt/test prompts".into());
            }
        }
        if entry.compat.is_some() && entry.name.starts_with("payload-") {
            if payload_explicit(&prompt_lower) {
                score += 20;
                reasons.push("payload-* requested explicitly".into());
            } else {
                score -= 35;
                reasons.push("payload-* only on explicit payload request (-35)".into());
                if excluded.is_none() && !pinned {
                    excluded = Some(
                        "payload skill: loads only when pinned or payloads are explicitly requested"
                            .into(),
                    );
                }
            }
        }
        if entry.compat.is_some() && entry.name.starts_with("vuln-") && !name_matched.is_empty() {
            score += 10;
            reasons.push("vuln-* reference for named class".into());
        }
        if entry.name == "bb-methodology" && methodology_shaped(&prompt_lower) {
            score += 60;
            reasons.push("methodology-shaped prompt".into());
        }
        if entry.name == "recon-scope-triage" && triage_shaped(&prompt_lower) {
            score += 60;
            reasons.push("triage-shaped prompt".into());
        }
        if meta.safety.requires_scope && !input.has_scope && excluded.is_none() {
            score -= 20;
            reasons.push("requires scope; none configured (-20)".into());
        }
        if pinned {
            score += 1000;
            reasons.insert(0, "pinned".into());
        }
        scored.push(Scored {
            entry,
            score,
            keyword_matches,
            name_token_matches: name_matched.len(),
            category,
            reasons,
            excluded,
        });
    }

    // Qualify: pin, category match, or >=2 keyword matches (threshold).
    let mut qualified: Vec<&Scored> = scored
        .iter()
        .filter(|s| {
            s.excluded.is_none()
                && (input.pinned.contains(&s.entry.name)
                    || (s.category
                        && (s.keyword_matches >= 1 || s.name_token_matches >= 1 || s.score >= 60))
                    || s.keyword_matches >= 2
                    || s.name_token_matches >= 1)
        })
        .collect();
    qualified.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(
                a.entry
                    .metadata
                    .as_ref()
                    .map(|m| m.estimated_context_tokens)
                    .unwrap_or(0)
                    .cmp(
                        &b.entry
                            .metadata
                            .as_ref()
                            .map(|m| m.estimated_context_tokens)
                            .unwrap_or(0),
                    ),
            )
            .then(a.entry.name.cmp(&b.entry.name))
    });

    // Live-test fix: an explicit pin is an operator decision to load
    // exactly that skill (+ dependencies). Auto-routing must not add a
    // second skill on top of a pin, and ambiguity fallback never runs.
    let ambiguous = input.pinned.is_empty()
        && qualified.len() >= 2
        && (qualified[0].score - qualified[1].score).abs() <= 10;

    // Selection: pins first (in pin order), then qualified by score.
    let mut chosen: Vec<String> = Vec::new();
    for pin in &input.pinned {
        if qualified.iter().any(|s| &s.entry.name == pin) && !chosen.contains(pin) {
            chosen.push(pin.clone());
        }
    }
    for s in &qualified {
        if !input.pinned.is_empty() {
            break; // pin-only: dependencies expand below, nothing else
        }
        if chosen.len() >= input.max_skills.max(1) {
            break;
        }
        if chosen.contains(&s.entry.name) {
            continue;
        }
        // A second skill must earn its context: category match alone is
        // not enough beyond the first selection (dependencies exempt —
        // they enter via expansion below).
        if !chosen.is_empty()
            && s.keyword_matches < 2
            && s.name_token_matches == 0
            && !s.reasons.iter().any(|r| r == "name mentioned in prompt")
        {
            continue;
        }
        chosen.push(s.entry.name.clone());
    }

    // Dependency expansion, dependency-first, counting toward the cap.
    let mut expanded: Vec<String> = Vec::new();
    fn expand(
        name: &str,
        index: &SkillIndex,
        expanded: &mut Vec<String>,
        visiting: &mut Vec<String>,
    ) {
        if expanded.contains(&name.to_string()) || visiting.contains(&name.to_string()) {
            return;
        }
        visiting.push(name.to_string());
        if let Some(entry) = index.get(name) {
            if let Some(meta) = &entry.metadata {
                for dep in &meta.dependencies {
                    expand(dep, index, expanded, visiting);
                }
            }
        }
        visiting.pop();
        expanded.push(name.to_string());
    }
    for name in &chosen {
        expand(name, index, &mut expanded, &mut Vec::new());
    }
    if expanded.len() > input.max_skills.max(1) {
        let any_compat = chosen
            .iter()
            .any(|name| index.get(name).map(|e| e.compat.is_some()).unwrap_or(false));
        if any_compat && chosen.len() <= input.max_skills.max(1) {
            // Compat related-skills are advisory: keep the chosen skills
            // and as many dependencies as fit; never error a routable
            // compat skill because its collection cross-references.
            let dep_room = input.max_skills.max(1) - chosen.len();
            let mut deps_kept = 0usize;
            expanded.retain(|name| {
                if chosen.contains(name) {
                    true
                } else if deps_kept < dep_room {
                    deps_kept += 1;
                    true
                } else {
                    false
                }
            });
        } else {
            error = Some(format!(
                "selected skills + dependencies ({}) exceed context.max_skills_per_task={}; pin fewer skills or raise the cap",
                expanded.join(", "),
                input.max_skills
            ));
            expanded.clear();
        }
    }

    let selected_set: HashSet<&String> = expanded.iter().collect();
    for s in &scored {
        candidates.push(CandidateReport {
            name: s.entry.name.clone(),
            score: s.score,
            reasons: s.reasons.clone(),
            eligible: s.excluded.is_none(),
            excluded: s.excluded.clone().or_else(|| {
                if selected_set.contains(&s.entry.name) {
                    None
                } else if !((s.category
                    && (s.keyword_matches >= 1 || s.name_token_matches >= 1 || s.score >= 60))
                    || s.keyword_matches >= 2
                    || s.name_token_matches >= 1)
                {
                    Some(
                        "below routing threshold (no category match, <2 keywords, no name token)"
                            .into(),
                    )
                } else {
                    Some("not selected (cap or lower score)".into())
                }
            }),
            selected: selected_set.contains(&s.entry.name),
        });
    }
    candidates.sort_by(|a, b| b.score.cmp(&a.score).then(a.name.cmp(&b.name)));

    RoutingDecision {
        selected: if error.is_some() {
            Vec::new()
        } else {
            expanded
        },
        candidates,
        ambiguous,
        fallback_used: false,
        error,
    }
}

/// Metadata summaries for the cheap-model routing fallback (metadata only,
/// capped candidate count — D3-5).
pub fn fallback_prompt(decision: &RoutingDecision, index: &SkillIndex, task: &str) -> String {
    let mut lines = vec![format!(
        "Choose the best skill(s) for this task, or none. Reply with ONLY a JSON array of skill names, e.g. [\"hardcoded-secrets\"] or [].\nTask: {task}\nCandidates:"
    )];
    for cand in decision.candidates.iter().filter(|c| c.eligible).take(12) {
        if let Some(entry) = index.get(&cand.name) {
            if let Some(meta) = &entry.metadata {
                lines.push(format!(
                    "- {} ({}): {}",
                    meta.name, meta.category, meta.description
                ));
            }
        }
    }
    lines.join("\n")
}

/// Apply a fallback reply: only names among non-excluded candidates, cap
/// respected, dependencies re-expanded. Invalid reply → None (caller
/// keeps the deterministic decision).
pub fn apply_fallback(
    decision: &RoutingDecision,
    index: &SkillIndex,
    reply: &str,
    max_skills: usize,
) -> Option<RoutingDecision> {
    let start = reply.find('[')?;
    let end = reply.rfind(']')?;
    let names: Vec<String> = serde_json::from_str(&reply[start..=end]).ok()?;
    let allowed: HashSet<&str> = decision
        .candidates
        .iter()
        .filter(|c| c.eligible)
        .take(12)
        .map(|c| c.name.as_str())
        .collect();
    if names.iter().any(|n| !allowed.contains(n.as_str())) {
        return None;
    }
    let mut expanded: Vec<String> = Vec::new();
    fn expand(name: &str, index: &SkillIndex, out: &mut Vec<String>) {
        if out.contains(&name.to_string()) {
            return;
        }
        if let Some(entry) = index.get(name) {
            if let Some(meta) = &entry.metadata {
                for dep in &meta.dependencies {
                    expand(dep, index, out);
                }
            }
        }
        out.push(name.to_string());
    }
    for name in &names {
        expand(name, index, &mut expanded);
    }
    if expanded.len() > max_skills.max(1) {
        return None;
    }
    let mut next = decision.clone();
    let selected: HashSet<&String> = expanded.iter().collect();
    for cand in next.candidates.iter_mut() {
        cand.selected = selected.contains(&cand.name);
        if cand.selected {
            cand.reasons.push("cheap-model fallback".into());
            cand.excluded = None;
        }
    }
    next.selected = expanded;
    next.fallback_used = true;
    next.ambiguous = false;
    Some(next)
}

/// Advertised-tool narrowing (D3-13): union of routed skills' required +
/// required tools only (live-test slimming: optional tools are not
/// schema context on every skilled call). None when no skill routed;
/// Some(empty) for knowledge-only skills.
pub fn advertised_allowlist(index: &SkillIndex, selected: &[String]) -> Option<HashSet<String>> {
    if selected.is_empty() {
        return None;
    }
    let mut allow = HashSet::new();
    for name in selected {
        if let Some(entry) = index.get(name) {
            if let Some(meta) = &entry.metadata {
                allow.extend(meta.required_tools.iter().cloned());
            }
        }
    }
    Some(allow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{SkillRoot, Source, scan_roots, tests::write_skill};

    fn index_with(root: &std::path::Path) -> SkillIndex {
        let tools: HashSet<String> = ["fs_search", "fs_read", "fs_list"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        scan_roots(
            &[SkillRoot {
                path: root.to_path_buf(),
                source: Source::User,
                trusted: true,
                explicit: true,
                compat: false,
            }],
            &tools,
        )
        .unwrap()
    }

    fn input(prompt: &str) -> RoutingInput {
        RoutingInput {
            prompt: prompt.into(),
            mode: Mode::Audit,
            autonomy: Autonomy::Assisted,
            classification: "audit".into(),
            needs_tools: true,
            pinned: vec![],
            allow_missing_tools: false,
            max_skills: 2,
            has_scope: false,
            guided_synthesis: false,
        }
    }

    #[test]
    fn routes_category_and_keywords_pin_wins_no_match_none() {
        let dir = tempfile::tempdir().unwrap();
        write_skill(
            dir.path(),
            "source-code-security",
            "hardcoded-secrets",
            crate::discovery::tests::GOOD_FM,
            "body",
        );
        let index = index_with(dir.path());
        let d = route(&index, &input("audit this repo for hardcoded secrets"));
        assert_eq!(d.selected, vec!["hardcoded-secrets".to_string()]);
        assert!(d.error.is_none());

        let mut learn = input("explain what a hash is");
        learn.mode = Mode::Learn;
        learn.classification = "learn".into();
        let d = route(&index, &learn);
        assert!(d.selected.is_empty(), "{:?}", d.candidates);

        let mut pinned = input("anything at all here");
        pinned.pinned = vec!["hardcoded-secrets".into()];
        let d = route(&index, &pinned);
        assert_eq!(d.selected, vec!["hardcoded-secrets".to_string()]);

        // Live-test regression: a pin must not gain an auto-routed
        // second skill, even one that would qualify on its own.
        write_skill(
            dir.path(),
            "source-code-security",
            "unrouted-canary",
            &crate::discovery::tests::GOOD_FM.replace("hardcoded-secrets", "unrouted-canary"),
            "body",
        );
        let index = index_with(dir.path());
        let mut pinned = input("audit this repo for hardcoded secrets");
        pinned.pinned = vec!["hardcoded-secrets".into()];
        let d = route(&index, &pinned);
        assert_eq!(d.selected, vec!["hardcoded-secrets".to_string()]);
        assert!(!d.ambiguous);

        let mut bad_pin = input("x");
        bad_pin.pinned = vec!["nope".into()];
        let d = route(&index, &bad_pin);
        assert!(d.error.is_some());
    }

    #[test]
    fn unavailable_excluded_unless_pinned_with_allow() {
        let dir = tempfile::tempdir().unwrap();
        write_skill(
            dir.path(),
            "reconnaissance",
            "subdomain-enumeration",
            &crate::discovery::tests::GOOD_FM
                .replace("hardcoded-secrets", "subdomain-enumeration")
                .replace("source-code-security", "reconnaissance")
                .replace("[fs_search, fs_read]", "[subfinder]")
                .replace("modes: [audit]", "modes: [bug-bounty, lab]"),
            "body",
        );
        let index = index_with(dir.path());
        let mut inp = input("enumerate subdomains for the target");
        inp.mode = Mode::BugBounty;
        inp.classification = "recon-scope".into();
        inp.has_scope = true;
        let d = route(&index, &inp);
        assert!(d.selected.is_empty());
        assert!(
            d.candidates[0]
                .excluded
                .as_deref()
                .unwrap_or("")
                .contains("subfinder")
        );
        inp.pinned = vec!["subdomain-enumeration".into()];
        let d = route(&index, &inp);
        assert!(d.error.is_some(), "pin without allow must error");
        inp.allow_missing_tools = true;
        let d = route(&index, &inp);
        assert_eq!(d.selected, vec!["subdomain-enumeration".to_string()]);
    }
}
