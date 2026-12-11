//! Operator Markdown templates (Phase 8, D8-4, plan §10.3):
//! placeholder substitution only — no expressions, no file/env
//! access. Substituted values are redacted (assembly) and
//! Markdown-escaped; Rust-owned header/footer carry the scope
//! notice and UNVERIFIED marking a template cannot suppress.

use crate::model::Report;
use crate::render::{SCOPE_NOTICE, TARGET_DATA_NOTICE, escape_md};

pub const MAX_TEMPLATE_BYTES: usize = 256 * 1024;

const SCALARS: &[&str] = &[
    "title",
    "author",
    "report_id",
    "type",
    "generated_at",
    "scope_label",
    "scope_hash",
    "findings_total",
    "assets",
    "unverified",
    "false_positive_count",
    "severity_counts",
    "limitations",
];
const FINDING_FIELDS: &[&str] = &[
    "id",
    "title",
    "severity",
    "status",
    "confidence",
    "asset",
    "impact",
    "remediation",
    "evidence_ids",
    "unverified",
];

fn scalar(report: &Report, name: &str) -> Option<String> {
    Some(match name {
        "title" => escape_md(&report.engagement.title),
        "author" => escape_md(report.engagement.author.as_deref().unwrap_or("")),
        "report_id" => report.report_id.clone(),
        "type" => report.report_type.as_str().to_string(),
        "generated_at" => report.generated_at.clone(),
        "scope_label" => escape_md(report.engagement.scope_label.as_deref().unwrap_or("")),
        "scope_hash" => report.engagement.scope_hash.clone().unwrap_or_default(),
        "findings_total" => report.summary.findings_total.to_string(),
        "assets" => report.summary.assets.to_string(),
        "unverified" => report.summary.unverified.to_string(),
        "false_positive_count" => report.summary.false_positive_count.to_string(),
        "severity_counts" => ["critical", "high", "medium", "low", "info"]
            .iter()
            .map(|s| {
                format!(
                    "{s}: {}",
                    report.summary.by_severity.get(*s).copied().unwrap_or(0)
                )
            })
            .collect::<Vec<_>>()
            .join(", "),
        "limitations" => report
            .limitations
            .iter()
            .map(|l| format!("- {}", escape_md(l)))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => return None,
    })
}

fn finding_field(f: &crate::model::ReportFinding, name: &str) -> Option<String> {
    Some(match name {
        "remediation" => escape_md(&f.remediation),
        "evidence_ids" => f
            .evidence
            .iter()
            .map(|e| e.id.clone())
            .collect::<Vec<_>>()
            .join(", "),
        "unverified" => {
            if f.unverified {
                "UNVERIFIED".to_string()
            } else {
                String::new()
            }
        }
        other if FINDING_FIELDS.contains(&other) => {
            escape_md(f.finding.get(other).and_then(|v| v.as_str()).unwrap_or(""))
        }
        _ => return None,
    })
}

fn line_of(text: &str, byte: usize) -> usize {
    text[..byte.min(text.len())].matches('\n').count() + 1
}

/// Render an operator template. Errors carry line numbers and are
/// usage errors (exit 2 at the CLI).
pub fn render_template(report: &Report, template: &str) -> Result<String, String> {
    if template.len() > MAX_TEMPLATE_BYTES {
        return Err(format!(
            "template exceeds {MAX_TEMPLATE_BYTES} byte cap ({} bytes)",
            template.len()
        ));
    }
    let mut out = String::new();
    // Rust-owned header: notices cannot be suppressed (plan §10.3).
    out.push_str(&format!("> {SCOPE_NOTICE}\n> {TARGET_DATA_NOTICE}\n\n"));
    let mut rest = template;
    let mut offset = 0usize;
    loop {
        let Some(start) = rest.find("{{") else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(format!(
                "unclosed placeholder at template line {}",
                line_of(template, offset + start)
            ));
        };
        let name = after[..end].trim();
        if name == "#findings" {
            let block_start = start + 2 + end + 2;
            let Some(close) = rest[block_start..].find("{{/findings}}") else {
                return Err(format!(
                    "unclosed {{{{#findings}}}} block at template line {}",
                    line_of(template, offset + start)
                ));
            };
            let block = &rest[block_start..block_start + close];
            if block.contains("{{#findings}}") {
                return Err("nested {{#findings}} blocks are not supported".to_string());
            }
            let mut all: Vec<&crate::model::ReportFinding> = report.findings.iter().collect();
            all.extend(report.appendix_findings.iter());
            for f in all {
                out.push_str(&render_finding_block(f, block)?);
            }
            let advance = block_start + close + "{{/findings}}".len();
            offset += advance;
            rest = &rest[advance..];
            continue;
        }
        if name.starts_with('#') || name.starts_with('/') {
            return Err(format!(
                "unknown block placeholder '{{{{{name}}}}}' at template line {} (only {{{{#findings}}}} is supported)",
                line_of(template, offset + start)
            ));
        }
        match scalar(report, name) {
            Some(value) => out.push_str(&value),
            None => {
                return Err(format!(
                    "unknown placeholder '{{{{{name}}}}}' at template line {} (known: {})",
                    line_of(template, offset + start),
                    SCALARS.join(", ")
                ));
            }
        }
        let advance = start + 2 + end + 2;
        offset += advance;
        rest = &rest[advance..];
    }
    // Rust-owned footer: unverified appendix marking survives any
    // template (plan §10.3).
    if !report.appendix_findings.is_empty() {
        out.push_str("\n\n## Appendix — UNVERIFIED findings\n\n");
        for f in &report.appendix_findings {
            out.push_str(&format!(
                "- `{}` {} (UNVERIFIED)\n",
                f.finding["id"].as_str().unwrap_or(""),
                escape_md(f.finding["title"].as_str().unwrap_or(""))
            ));
        }
    }
    Ok(out)
}

fn render_finding_block(f: &crate::model::ReportFinding, block: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = block;
    loop {
        let Some(start) = rest.find("{{") else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err("unclosed placeholder inside {{#findings}} block".to_string());
        };
        let name = after[..end].trim();
        match finding_field(f, name) {
            Some(value) => out.push_str(&value),
            None => {
                return Err(format!(
                    "unknown finding placeholder '{{{{{name}}}}}' (known: {})",
                    FINDING_FIELDS.join(", ")
                ));
            }
        }
        rest = &after[end + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ReportData, ReportOptions, assemble};
    use rustysec_storage::FindingRow;

    fn fixture() -> Report {
        let row = FindingRow {
            id: "find_T1".into(),
            fingerprint: "fp".into(),
            fingerprint_version: "v1".into(),
            project_id: None,
            source_class: "manual".into(),
            rule_id: None,
            title: "Candidate issue".into(),
            severity: "low".into(),
            confidence: "low".into(),
            status: "candidate".into(),
            asset: "example.com".into(),
            cvss_vector: None,
            cvss_score: None,
            detail_json: "{}".into(),
            first_seen_at: "2026-12-10T00:00:00Z".into(),
            last_seen_at: "2026-12-10T00:00:00Z".into(),
            seen_count: 1,
            regressed_at: None,
            created_at: "2026-12-10T00:00:00Z".into(),
            updated_at: "2026-12-10T00:00:00Z".into(),
            evidence_ids: vec![],
        };
        assemble(
            ReportData {
                findings: vec![row],
                ..Default::default()
            },
            &ReportOptions::default(),
        )
    }

    #[test]
    fn template_substitution_and_unverified_footer() {
        let report = fixture();
        let out = render_template(
            &report,
            "# {{title}} ({{findings_total}})\n{{#findings}}- {{id}} {{title}} {{unverified}}\n{{/findings}}",
        )
        .unwrap();
        assert!(out.contains("UNVERIFIED"), "{out}");
        assert!(out.contains("Scope attestation"), "{out}");
        assert!(out.contains("Appendix — UNVERIFIED"), "{out}");
    }

    #[test]
    fn template_rejects_unknown_and_env_access() {
        let report = fixture();
        assert!(render_template(&report, "{{env.HOME}}").is_err());
        assert!(render_template(&report, "{{#findings}}x").is_err());
        assert!(render_template(&report, "{{title}").is_err());
    }
}
