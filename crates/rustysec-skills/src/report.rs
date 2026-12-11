//! Compatibility validation report rendering (plan §9.2): grouped,
//! counted, actionable. Text and JSON mirror each other. Rendering never
//! modifies the collection on disk.

use crate::discovery::full_validate;
use crate::{Issue, Severity, SkillEntry, SkillIndex, Verdict};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportKind {
    Validate,
    Lint,
}

/// Full issues for an entry under validate/lint (body checks included).
pub fn entry_issues(entry: &SkillEntry, _kind: ReportKind) -> Vec<Issue> {
    full_validate(entry)
}

pub fn has_errors(issues: &[Issue]) -> bool {
    issues.iter().any(|i| i.severity == Severity::Error)
}

/// Effective verdict under full validation: a body error (oversize,
/// escalation) makes an index-valid skill invalid in the report.
pub fn effective_verdict(entry: &SkillEntry, issues: &[Issue]) -> Verdict {
    match &entry.verdict {
        Verdict::Valid | Verdict::Compat if has_errors(issues) => Verdict::Invalid,
        other => other.clone(),
    }
}

type GroupedEntry<'a> = (&'a SkillEntry, Vec<Issue>, Verdict);

pub fn render_report(index: &SkillIndex, kind: ReportKind) -> String {
    let mut groups: Vec<(&str, Vec<GroupedEntry>)> = vec![
        ("INVALID", Vec::new()),
        ("UNAVAILABLE (missing required tools)", Vec::new()),
        (
            "UNTRUSTED (project skills; pass --trust-project-skills)",
            Vec::new(),
        ),
        ("SHADOWED", Vec::new()),
        ("VALID WITH WARNINGS", Vec::new()),
        ("VALID", Vec::new()),
        (
            "COMPAT (derived metadata; see `skills show` for derivation)",
            Vec::new(),
        ),
    ];
    let mut counts = [0usize; 6]; // valid, unavailable, invalid, untrusted, shadowed, compat
    for entry in &index.entries {
        let issues = entry_issues(entry, kind);
        let verdict = effective_verdict(entry, &issues);
        match &verdict {
            Verdict::Valid => {
                counts[0] += 1;
                if issues
                    .iter()
                    .any(|i| matches!(i.severity, Severity::Warning | Severity::Note))
                {
                    groups[4].1.push((entry, issues, verdict));
                } else {
                    groups[5].1.push((entry, issues, verdict));
                }
            }
            Verdict::Unavailable { .. } => {
                counts[1] += 1;
                groups[1].1.push((entry, issues, verdict));
            }
            Verdict::Invalid => {
                counts[2] += 1;
                groups[0].1.push((entry, issues, verdict));
            }
            Verdict::Untrusted => {
                counts[3] += 1;
                groups[2].1.push((entry, issues, verdict));
            }
            Verdict::Shadowed { .. } => {
                counts[4] += 1;
                groups[3].1.push((entry, issues, verdict));
            }
            Verdict::Compat => {
                counts[5] += 1;
                groups[6].1.push((entry, issues, verdict));
            }
        }
    }
    let mut out = String::new();
    out.push_str(&format!(
        "Skills: {} found in {} dir(s)\n  valid:        {}\n  compat:       {}  (foreign format, derived metadata)\n  unavailable:  {}  (required tools not yet implemented — Phase 5)\n  invalid:      {}\n  untrusted:    {}\n  shadowed:     {}\n",
        index.entries.len(),
        index.roots_scanned.len(),
        counts[0],
        counts[5],
        counts[1],
        counts[2],
        counts[3],
        counts[4],
    ));
    for (title, entries) in &groups {
        if entries.is_empty() {
            continue;
        }
        out.push_str(&format!("\n{title}\n"));
        for (entry, issues, verdict) in entries {
            out.push_str(&format!(
                "  {} ({}, source={}, trust={})\n",
                entry.rel_path,
                entry.name,
                entry.source.as_str(),
                entry.trust.as_str()
            ));
            if let Verdict::Unavailable { missing_tools } = verdict {
                if !missing_tools.is_empty() {
                    out.push_str(&format!(
                        "    missing: {} — pin with --allow-missing-tools to load as knowledge-only, or wait for the adapter\n",
                        missing_tools.join(", ")
                    ));
                }
            }
            if let Some(compat) = &entry.compat {
                if let Some(meta) = &entry.metadata {
                    out.push_str(&format!(
                        "    derived: category={} risk={} modes=[{}] required_tools=[{}] slice~{} tok (body ~{} tok)\n",
                        meta.category,
                        meta.risk_class,
                        meta.modes.join(", "),
                        meta.required_tools.join(", "),
                        compat.slice_est_tokens,
                        compat.body_total_tokens,
                    ));
                }
                if !entry.missing_tools.is_empty() {
                    out.push_str(&format!(
                        "    missing derived tools: {} — pin with --allow-missing-tools to load as knowledge-only\n",
                        entry.missing_tools.join(", ")
                    ));
                }
            }
            if let Verdict::Shadowed { by } = verdict {
                out.push_str(&format!("    shadowed by {}\n", by.display()));
            }
            for issue in issues {
                out.push_str(&format!("    {}\n", issue.render()));
            }
        }
    }
    out
}

pub fn report_json(index: &SkillIndex, kind: ReportKind) -> serde_json::Value {
    let mut counts = serde_json::json!({
        "valid": 0, "compat": 0, "unavailable": 0, "invalid": 0, "untrusted": 0, "shadowed": 0
    });
    let mut skills = Vec::new();
    for entry in &index.entries {
        let issues = entry_issues(entry, kind);
        let verdict = effective_verdict(entry, &issues);
        let key = verdict.as_str();
        counts[key] = serde_json::json!(counts[key].as_u64().unwrap_or(0) + 1);
        skills.push(serde_json::json!({
            "name": entry.name,
            "path": entry.path.display().to_string(),
            "rel_path": entry.rel_path,
            "source": entry.source.as_str(),
            "trust": entry.trust.as_str(),
            "verdict": key,
            "missing_tools": entry.missing_tools,
            "flat_layout": entry.flat_layout,
            "metadata": entry.metadata,
            "compat": entry.compat,
            "issues": issues,
        }));
    }
    serde_json::json!({
        "total": index.entries.len(),
        "dirs": index.roots_scanned.iter().map(|(p, s, t, compat)| serde_json::json!({
            "path": p.display().to_string(), "source": s.as_str(), "trust": t.as_str(), "compat": compat
        })).collect::<Vec<_>>(),
        "counts": counts,
        "skills": skills,
    })
}

/// Exit code for validate/lint (plan §8.1, DC-10): 2 on any invalid
/// (compat alone never fails); unavailable and compat warnings count
/// only with --strict. Lint errors are error-severity issues.
pub fn report_exit_code(index: &SkillIndex, kind: ReportKind, strict: bool) -> u8 {
    for entry in &index.entries {
        let issues = entry_issues(entry, kind);
        let verdict = effective_verdict(entry, &issues);
        match verdict {
            Verdict::Invalid => return 2,
            Verdict::Unavailable { .. } if strict => return 2,
            // --strict: compat warnings (and missing derived tools) fail,
            // for owners who want native-only CI (plan §10).
            Verdict::Compat
                if strict
                    && (issues.iter().any(|i| i.severity == Severity::Warning)
                        || !entry.missing_tools.is_empty()) =>
            {
                return 2;
            }
            _ => {}
        }
        if kind == ReportKind::Lint && has_errors(&issues) {
            return 2;
        }
    }
    0
}
