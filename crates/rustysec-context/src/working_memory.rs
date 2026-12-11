//! Structured working memory (Phase 4, D4-6, plan §7.3).
//!
//! Deterministic extractive compression only — no model summarization.
//! Facts that must survive compression verbatim (scope, exclusions,
//! approvals, evidence IDs, numbers, unresolved errors) are kept as
//! whole source lines in typed buckets; narrative residue is dropped
//! with disclosure by the assembler, never paraphrased.

use serde::{Deserialize, Serialize};

/// Structured facts maintained by Rust across compression. Every entry
/// is a verbatim source line (trimmed), so numbers and IDs inside it
/// survive byte-for-byte.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkingMemory {
    pub scope: Vec<String>,
    pub exclusions: Vec<String>,
    pub targets: Vec<String>,
    pub findings: Vec<String>,
    pub evidence_ids: Vec<String>,
    pub decisions: Vec<String>,
    pub approvals: Vec<String>,
    pub open_questions: Vec<String>,
    pub unresolved_errors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_status: Option<String>,
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    let item = item.trim();
    if !item.is_empty() && !list.iter().any(|x| x == item) {
        list.push(item.to_string());
    }
}

fn contains_any(lower: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| lower.contains(n))
}

/// Extract evidence IDs from a line: `evidence=<id>`, `evidence_id: <id>`,
/// and bare `ev_…` / `evidence_…` tokens.
fn extract_evidence_ids(line: &str, out: &mut Vec<String>) {
    for marker in ["evidence=", "evidence_id=", "evidence_id:", "evidence:"] {
        let mut rest = line;
        while let Some(pos) = rest.find(marker) {
            let tail = rest[pos + marker.len()..].trim_start();
            let id: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if id.len() >= 4 && id != "none" {
                push_unique(out, &id);
            }
            rest = &rest[pos + marker.len()..];
        }
    }
    for token in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
        if (token.starts_with("ev_") || token.starts_with("evidence_")) && token.len() >= 7 {
            push_unique(out, token);
        }
    }
}

impl WorkingMemory {
    pub fn is_empty(&self) -> bool {
        self.scope.is_empty()
            && self.exclusions.is_empty()
            && self.targets.is_empty()
            && self.findings.is_empty()
            && self.evidence_ids.is_empty()
            && self.decisions.is_empty()
            && self.approvals.is_empty()
            && self.open_questions.is_empty()
            && self.unresolved_errors.is_empty()
            && self.budget_status.is_none()
    }

    /// Deterministic extraction from free text (history turns, envelope
    /// summaries, prior working-memory narrative). Keyword sets cover
    /// English and Indonesian. A line lands in at most one bucket;
    /// exclusions win over scope, errors over findings, so a line like
    /// "error: target excluded from scope" is never misfiled as scope.
    /// Lines with no keyword are narrative residue and are not kept.
    pub fn extract_from_text(text: &str) -> Self {
        let mut wm = WorkingMemory::default();
        for raw in text.lines() {
            let line = raw.trim().trim_start_matches(['-', '*', '•']).trim();
            if line.is_empty() {
                continue;
            }
            extract_evidence_ids(line, &mut wm.evidence_ids);
            let lower = line.to_ascii_lowercase();
            if contains_any(
                &lower,
                &[
                    "exclusion",
                    "excluded",
                    "out of scope",
                    "out-of-scope",
                    "pengecualian",
                    "dikecualikan",
                    "di luar scope",
                    "di luar cakupan",
                    "jangan probe",
                    "do not probe",
                    "never probe",
                ],
            ) {
                push_unique(&mut wm.exclusions, line);
            } else if contains_any(
                &lower,
                &[
                    "unresolved error",
                    "error:",
                    "error ",
                    "failed",
                    "failure",
                    "gagal",
                    "kesalahan",
                    "belum terselesaikan",
                    "blocked:",
                ],
            ) {
                push_unique(&mut wm.unresolved_errors, line);
            } else if contains_any(
                &lower,
                &[
                    "approval",
                    "approved",
                    "denied",
                    "persetujuan",
                    "disetujui",
                    "ditolak",
                    "izin diberikan",
                ],
            ) {
                push_unique(&mut wm.approvals, line);
            } else if contains_any(&lower, &["budget", "anggaran token", "sisa token"]) {
                wm.budget_status = Some(line.to_string());
            } else if contains_any(
                &lower,
                &[
                    "scope:",
                    "in scope",
                    "in the configured scope",
                    "dalam scope",
                    "dalam cakupan",
                    "ruang lingkup",
                    "cakupan:",
                ],
            ) {
                push_unique(&mut wm.scope, line);
            } else if contains_any(&lower, &["target:", "targets:", "sasaran:", "target "]) {
                push_unique(&mut wm.targets, line);
            } else if contains_any(
                &lower,
                &[
                    "finding",
                    "temuan",
                    "severity",
                    "keparahan",
                    "cvss",
                    "vulnerab",
                    "kerentanan",
                ],
            ) {
                push_unique(&mut wm.findings, line);
            } else if contains_any(&lower, &["decision", "decided", "keputusan", "diputuskan"]) {
                push_unique(&mut wm.decisions, line);
            } else if contains_any(
                &lower,
                &["open question", "pertanyaan terbuka", "belum jelas"],
            ) || line.ends_with('?')
            {
                push_unique(&mut wm.open_questions, line);
            }
        }
        wm
    }

    /// Merge another extraction in, deduplicating; a newer budget status
    /// replaces the older one. Merging is idempotent: merging the same
    /// facts twice changes nothing structured (plan §7.3).
    pub fn merge(&mut self, other: WorkingMemory) {
        for (dst, src) in [
            (&mut self.scope, other.scope),
            (&mut self.exclusions, other.exclusions),
            (&mut self.targets, other.targets),
            (&mut self.findings, other.findings),
            (&mut self.evidence_ids, other.evidence_ids),
            (&mut self.decisions, other.decisions),
            (&mut self.approvals, other.approvals),
            (&mut self.open_questions, other.open_questions),
            (&mut self.unresolved_errors, other.unresolved_errors),
        ] {
            for item in src {
                push_unique(dst, &item);
            }
        }
        if other.budget_status.is_some() {
            self.budget_status = other.budget_status;
        }
    }

    /// Per-bucket line cap for snapshot/render (Phase 6 plan §6.5).
    /// Scope, exclusions, and evidence IDs never collapse.
    pub const BUCKET_CAP: usize = 40;

    fn capped_bucket(items: &[String]) -> Vec<String> {
        if items.len() <= Self::BUCKET_CAP {
            return items.to_vec();
        }
        let mut out: Vec<String> = items[..Self::BUCKET_CAP].to_vec();
        out.push(format!(
            "(+{} more line(s) collapsed by bucket cap {})",
            items.len() - Self::BUCKET_CAP,
            Self::BUCKET_CAP
        ));
        out
    }

    /// Copy with non-critical buckets capped (count disclosed).
    /// Scope/exclusions/evidence IDs are kept verbatim, uncapped.
    pub fn capped(&self) -> Self {
        Self {
            scope: self.scope.clone(),
            exclusions: self.exclusions.clone(),
            targets: Self::capped_bucket(&self.targets),
            findings: Self::capped_bucket(&self.findings),
            evidence_ids: self.evidence_ids.clone(),
            decisions: Self::capped_bucket(&self.decisions),
            approvals: Self::capped_bucket(&self.approvals),
            open_questions: Self::capped_bucket(&self.open_questions),
            unresolved_errors: Self::capped_bucket(&self.unresolved_errors),
            budget_status: self.budget_status.clone(),
        }
    }

    /// Versioned snapshot JSON (`working-memory/v1`, plan §6.5),
    /// bucket-capped. Stored in `session_state` by the CLI.
    pub fn to_snapshot_json(&self) -> String {
        serde_json::json!({
            "schema_version": "working-memory/v1",
            "buckets": self.capped(),
        })
        .to_string()
    }

    /// Load a snapshot; unknown future versions fail loudly, never
    /// silently drop (plan §6.5).
    pub fn from_snapshot_json(text: &str) -> Result<Self, String> {
        let value: serde_json::Value = serde_json::from_str(text)
            .map_err(|e| format!("working-memory snapshot is not valid JSON: {e}"))?;
        match value.get("schema_version").and_then(|v| v.as_str()) {
            Some("working-memory/v1") => {}
            Some(other) => {
                return Err(format!(
                    "unsupported working-memory snapshot version {other:?} (this binary reads working-memory/v1); refusing to silently drop session state"
                ));
            }
            None => {
                return Err(
                    "working-memory snapshot has no schema_version; refusing to guess".into(),
                );
            }
        }
        let buckets = value
            .get("buckets")
            .ok_or_else(|| "working-memory snapshot has no buckets".to_string())?;
        serde_json::from_value(buckets.clone())
            .map_err(|e| format!("working-memory snapshot buckets invalid: {e}"))
    }

    /// Compact structured rendering for the working-memory segment.
    /// Non-critical buckets are capped with count disclosure;
    /// scope/exclusions/evidence never collapse (§6.5).
    pub fn render(&self) -> String {
        let capped = self.capped();
        capped.render_uncapped()
    }

    fn render_uncapped(&self) -> String {
        if self.is_empty() {
            return "(empty)".to_string();
        }
        let mut out = String::new();
        let section = |out: &mut String, label: &str, items: &[String]| {
            if !items.is_empty() {
                out.push_str(label);
                out.push_str(":\n");
                for item in items {
                    out.push_str("- ");
                    out.push_str(item);
                    out.push('\n');
                }
            }
        };
        section(&mut out, "Scope", &self.scope);
        section(&mut out, "Exclusions", &self.exclusions);
        section(&mut out, "Targets", &self.targets);
        section(&mut out, "Findings", &self.findings);
        if !self.evidence_ids.is_empty() {
            out.push_str(&format!("Evidence: {}\n", self.evidence_ids.join(", ")));
        }
        section(&mut out, "Decisions", &self.decisions);
        section(&mut out, "Approvals", &self.approvals);
        section(&mut out, "Open questions", &self.open_questions);
        section(&mut out, "Unresolved errors", &self.unresolved_errors);
        if let Some(budget) = &self.budget_status {
            out.push_str(&format!("Budget: {budget}\n"));
        }
        out.trim_end().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_en_and_id_facts_verbatim() {
        let text = "\
Scope: example.com and api.example.com, ports 80 and 443 only
Exclusion: payment.example.com is out of scope, never probe it
Pengecualian: host 10.0.0.5 dikecualikan dari pemindaian
Target: api.example.com
Finding: hardcoded secret severity high CVSS 7.5 evidence=ev_01J9Z8K2M4
Temuan: kerentanan XSS keparahan sedang pada /search?q=
Approval granted for fs_read on src/main.rs (approval #3)
Persetujuan ditolak untuk shell-template git_log
Decision: defer validation until scope file is updated
Keputusan: gunakan tier standard untuk analisis
Unresolved error: fs_search failed with error_code=timeout after 120s
Open question: does the staging host count?
Budget: task 12000/40000 tokens used
Just some narrative chatter that should not survive compression at all.";
        let wm = WorkingMemory::extract_from_text(text);
        assert_eq!(wm.scope.len(), 1);
        assert!(wm.scope[0].contains("ports 80 and 443"));
        assert_eq!(wm.exclusions.len(), 2, "{:?}", wm.exclusions);
        assert!(wm.exclusions[1].contains("10.0.0.5"));
        assert_eq!(wm.targets.len(), 1);
        assert_eq!(wm.findings.len(), 2);
        assert!(wm.findings[0].contains("CVSS 7.5"));
        assert_eq!(wm.evidence_ids, vec!["ev_01J9Z8K2M4".to_string()]);
        assert_eq!(wm.approvals.len(), 2);
        assert_eq!(wm.decisions.len(), 2);
        assert_eq!(wm.unresolved_errors.len(), 1);
        assert!(wm.unresolved_errors[0].contains("120s"));
        assert_eq!(wm.open_questions.len(), 1);
        assert!(wm.budget_status.as_deref().unwrap().contains("12000/40000"));
        let rendered = wm.render();
        assert!(!rendered.contains("narrative chatter"));
        assert!(rendered.contains("Evidence: ev_01J9Z8K2M4"));
    }

    #[test]
    fn merge_is_idempotent_and_dedups() {
        let text = "Scope: example.com\nFinding: XSS severity medium evidence=ev_ABC12345";
        let mut wm = WorkingMemory::extract_from_text(text);
        let before = wm.clone();
        wm.merge(WorkingMemory::extract_from_text(text));
        assert_eq!(wm, before);
        wm.merge(WorkingMemory::extract_from_text(
            "Scope: example.com\nTarget: api.example.com",
        ));
        assert_eq!(wm.scope.len(), 1);
        assert_eq!(wm.targets.len(), 1);
    }

    #[test]
    fn bucket_caps_disclose_and_never_collapse_critical() {
        let mut wm = WorkingMemory::default();
        for i in 0..55 {
            wm.findings.push(format!("find_{i} finding line"));
            wm.scope.push(format!("scope line {i}"));
            wm.exclusions.push(format!("exclusion {i}"));
            wm.evidence_ids.push(format!("ev_{i:04}"));
        }
        let capped = wm.capped();
        assert_eq!(capped.findings.len(), WorkingMemory::BUCKET_CAP + 1);
        assert!(capped.findings.last().unwrap().contains("+15 more"));
        assert_eq!(capped.scope.len(), 55);
        assert_eq!(capped.exclusions.len(), 55);
        assert_eq!(capped.evidence_ids.len(), 55);
        let rendered = wm.render();
        assert!(rendered.contains("+15 more line(s) collapsed"));
        assert!(rendered.contains("scope line 54"));
    }

    #[test]
    fn snapshot_roundtrip_and_version_check() {
        let wm = WorkingMemory::extract_from_text(
            "Scope: example.com\nFinding: find_ABC123 severity high evidence=ev_ABC12345",
        );
        let json = wm.to_snapshot_json();
        assert!(json.contains("working-memory/v1"));
        assert_eq!(
            WorkingMemory::from_snapshot_json(&json).unwrap(),
            wm.capped()
        );
        let future = json.replace("working-memory/v1", "working-memory/v9");
        assert!(WorkingMemory::from_snapshot_json(&future).is_err());
        assert!(WorkingMemory::from_snapshot_json("{}").is_err());
        assert!(WorkingMemory::from_snapshot_json("not json").is_err());
    }

    #[test]
    fn empty_renders_empty() {
        assert_eq!(WorkingMemory::default().render(), "(empty)");
        assert!(WorkingMemory::extract_from_text("hello there\n").is_empty());
    }
}
