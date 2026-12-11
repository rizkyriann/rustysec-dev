//! Renderers (Phase 8, plan §5–§6, §8.2): Markdown primary, JSON,
//! self-contained HTML (no JS, no external assets), CSV with
//! formula-injection defense, SARIF 2.1.0 for code findings.
//! Finding text is untrusted data and is escaped per format.

use crate::model::{Report, ReportFinding, ReportFormat, ReportType};
use rustysec_storage::contains_secret_pattern;

pub const SCOPE_NOTICE: &str = "Scope attestation states configured-scope status only; it is not a claim of legal authorization.";
pub const TARGET_DATA_NOTICE: &str = "Contains target data — review before sharing. Unverified findings are marked UNVERIFIED and are not confirmed results.";

/// Redaction gate (D8-12): true when a secret pattern survives in
/// the rendered bytes. Returns the pattern class, never the value.
pub fn redaction_gate(text: &str) -> Option<&'static str> {
    if !contains_secret_pattern(text) {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("private key-----") {
        Some("private-key-block")
    } else if lower.contains("bearer ") {
        Some("bearer-token")
    } else if [
        "api_key",
        "password",
        "passwd",
        "secret",
        "access_token",
        "private_key",
    ]
    .iter()
    .any(|k| lower.contains(k))
    {
        Some("secret-assignment")
    } else {
        Some("provider-key-pattern")
    }
}

pub fn render(report: &Report, format: ReportFormat) -> String {
    match format {
        ReportFormat::Markdown => render_markdown(report),
        ReportFormat::Json => serde_json::to_string_pretty(report).unwrap_or_default(),
        ReportFormat::Html => render_html(report),
        ReportFormat::Csv => render_csv(report),
        ReportFormat::Sarif => render_sarif(report),
    }
}

// ------------------------------------------------------------ escaping

/// Escape Markdown metacharacters in untrusted text; links/images
/// from finding text never render as active markup.
pub fn escape_md(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '!' | '|' | '<'
            | '>' => {
                out.push('\\');
                out.push(c);
            }
            // Strip control / bidi override characters.
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' => {}
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {}
            c => out.push(c),
        }
    }
    out
}

pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' => {}
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {}
            c => out.push(c),
        }
    }
    out
}

/// RFC 4180 quoting + spreadsheet formula-injection defense.
pub fn escape_csv_cell(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .filter(|c| !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .collect();
    let mut cell = cleaned;
    if cell.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        cell = format!("'{cell}");
    }
    if cell.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell
    }
}

fn fence_for(content: &str) -> String {
    let longest = content
        .split(|c| c != '`')
        .map(|run| run.len())
        .max()
        .unwrap_or(0);
    "`".repeat((longest + 1).max(3))
}

// ------------------------------------------------------------ helpers

fn fstr<'a>(f: &'a ReportFinding, key: &str) -> &'a str {
    f.finding.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

fn severity_counts_line(report: &Report) -> String {
    ["critical", "high", "medium", "low", "info"]
        .iter()
        .map(|s| {
            format!(
                "{s}: {}",
                report.summary.by_severity.get(*s).copied().unwrap_or(0)
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn cvss_line(f: &ReportFinding) -> Option<String> {
    let cvss = f.finding.get("cvss")?;
    let vector = cvss.get("vector").and_then(|v| v.as_str())?;
    let score = f
        .cvss_score_recomputed
        .or_else(|| cvss.get("score").and_then(|v| v.as_f64()))?;
    Some(format!("{vector} ({score:.1})"))
}

fn references_of(f: &ReportFinding) -> Vec<String> {
    f.finding
        .get("references")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn cwe_of(f: &ReportFinding) -> Vec<String> {
    f.finding
        .get("cwe_ids")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

// ------------------------------------------------------------ markdown

fn md_finding(out: &mut String, f: &ReportFinding, report: &Report, executive: bool) {
    let unverified_mark = if f.unverified { " (UNVERIFIED)" } else { "" };
    out.push_str(&format!(
        "\n### {} — {}{}\n\n",
        fstr(f, "id"),
        escape_md(fstr(f, "title")),
        unverified_mark
    ));
    out.push_str(&format!(
        "- Severity: {} · Confidence: {} · Status: {}\n",
        fstr(f, "severity"),
        fstr(f, "confidence"),
        fstr(f, "status")
    ));
    if let Some(cvss) = cvss_line(f) {
        out.push_str(&format!("- CVSS: {}\n", escape_md(&cvss)));
    }
    if let Some(r) = f.finding.get("severity_rationale").and_then(|v| v.as_str()) {
        out.push_str(&format!("- Severity rationale: {}\n", escape_md(r)));
    }
    out.push_str(&format!("- Asset: {}\n", escape_md(fstr(f, "asset"))));
    let cwes = cwe_of(f);
    if !cwes.is_empty() {
        out.push_str(&format!(
            "- CWE: {} (mapping: {})\n",
            escape_md(&cwes.join(", ")),
            escape_md(&f.knowledge.mapping_source)
        ));
    }
    if !f.knowledge.cve_ids.is_empty() {
        out.push_str(&format!(
            "- CVE: {}{}{}{}\n",
            escape_md(&f.knowledge.cve_ids.join(", ")),
            f.knowledge
                .package
                .as_ref()
                .map(|p| format!(" · package {}", escape_md(p)))
                .unwrap_or_default(),
            f.knowledge
                .installed_version
                .as_ref()
                .map(|v| format!(" {} installed", escape_md(v)))
                .unwrap_or_default(),
            f.knowledge
                .fixed_version
                .as_ref()
                .filter(|v| !v.is_empty())
                .map(|v| format!(" · fixed in {}", escape_md(v)))
                .unwrap_or_default()
        ));
    }
    if let Some(hint) = &f.knowledge.cvss_vector_hint {
        out.push_str(&format!(
            "- CVSS vector hint (deterministic class hint, not a score): {}\n",
            escape_md(hint)
        ));
    }
    if let Some(note) = &f.knowledge.freshness_note {
        out.push_str(&format!("- Knowledge freshness: {}\n", escape_md(note)));
    }
    out.push_str(&format!(
        "- Scope attestation: {}\n",
        escape_md(fstr(f, "scope_attestation"))
    ));
    if executive {
        return;
    }
    if let Some(steps) = f.finding.get("reproduction").and_then(|v| v.as_array()) {
        out.push_str("- Reproduction:\n");
        for (idx, step) in steps.iter().enumerate() {
            if let Some(step) = step.as_str() {
                out.push_str(&format!("  {}. {}\n", idx + 1, escape_md(step)));
            }
        }
    }
    let polish = report
        .narrative
        .as_ref()
        .and_then(|n| n.polish.get(fstr(f, "id")));
    out.push_str(&format!("- Impact: {}\n", escape_md(fstr(f, "impact"))));
    out.push_str(&format!(
        "- Remediation: {} (source: {})\n",
        escape_md(&f.remediation),
        f.remediation_source
    ));
    if let Some(polished) = polish {
        out.push_str(&format!(
            "- AI-drafted polish (verify before submission): {}\n",
            escape_md(polished)
        ));
    }
    if f.evidence.is_empty() {
        out.push_str("- Evidence IDs: (none — unverified)\n");
    } else {
        out.push_str("- Evidence:\n");
        for ev in &f.evidence {
            out.push_str(&format!(
                "  - `{}`{}{}{}{}\n",
                ev.id,
                ev.tool
                    .as_ref()
                    .map(|t| format!(" tool={}", escape_md(t)))
                    .unwrap_or_default(),
                ev.captured_at
                    .as_ref()
                    .map(|t| format!(" captured={t}"))
                    .unwrap_or_default(),
                ev.cache_age
                    .as_ref()
                    .map(|a| format!(" cache-age={}", escape_md(a)))
                    .unwrap_or_default(),
                if ev.dangling { " DANGLING" } else { "" }
            ));
            if let Some(excerpt) = &ev.excerpt {
                let fence = fence_for(excerpt);
                out.push_str(&format!("{fence}\n{excerpt}\n{fence}\n"));
            }
        }
    }
    if !f.proof.is_empty() {
        out.push_str("- Proof:\n");
        for p in &f.proof {
            out.push_str(&format!(
                "  - `{}` source={} capture={} captured={}{}\n",
                p.id,
                escape_md(&p.source),
                p.capture_id.as_deref().unwrap_or("-"),
                p.captured_at,
                p.verbatim_quote
                    .as_ref()
                    .map(|q| format!(" quote: \"{}\"", escape_md(q)))
                    .unwrap_or_default()
            ));
        }
    }
    out.push_str(&format!(
        "- Provenance: source={}{} · seen x{} (first {}, last {}){}\n",
        escape_md(&f.provenance.source_class),
        f.provenance
            .rule_id
            .as_ref()
            .map(|r| format!(" / {}", escape_md(r)))
            .unwrap_or_default(),
        f.provenance.seen_count,
        f.provenance.first_seen_at,
        f.provenance.last_seen_at,
        f.provenance
            .regressed_at
            .as_ref()
            .map(|r| format!(" · REGRESSED at {r}"))
            .unwrap_or_default()
    ));
    let refs = references_of(f);
    if !refs.is_empty() {
        out.push_str("- References (operator-recorded citations):\n");
        for r in refs {
            // Finding-supplied references stay code-spanned text;
            // only operator-attached https references are recorded
            // the same way — never active markup from finding text.
            out.push_str(&format!("  - `{}`\n", r.replace('`', "'")));
        }
    }
    for c in &f.citations {
        out.push_str(&format!(
            "- Citation: `{}`{}{}{} (version match: {})\n",
            c.url.replace('`', "'"),
            c.cve
                .as_ref()
                .map(|v| format!(" {}", escape_md(v)))
                .unwrap_or_default(),
            c.title
                .as_ref()
                .map(|v| format!(" — {}", escape_md(v)))
                .unwrap_or_default(),
            c.affected
                .as_ref()
                .map(|v| format!(" affected {}", escape_md(v)))
                .unwrap_or_default(),
            match c.version_match {
                Some(true) => "yes",
                Some(false) => "no",
                None => "not determined",
            }
        ));
    }
    if let Some(notes) = f
        .finding
        .get("false_positive_notes")
        .and_then(|v| v.as_str())
    {
        out.push_str(&format!("- False-positive checks: {}\n", escape_md(notes)));
    }
}

pub fn render_markdown(report: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {}\n\n", escape_md(&report.engagement.title)));
    out.push_str(&format!(
        "- Report ID: `{}` · Type: {} · Generated: {} (UTC)\n- Generator: RustySec {} ({}{})\n",
        report.report_id,
        report.report_type.as_str(),
        report.generated_at,
        report.generator.rustysec_version,
        report.generator.mode,
        report
            .generator
            .narrative_model
            .as_ref()
            .map(|m| format!(", narrative model {m}"))
            .unwrap_or_default()
    ));
    if let Some(author) = &report.engagement.author {
        out.push_str(&format!("- Author: {}\n", escape_md(author)));
    }
    if let Some(label) = &report.engagement.scope_label {
        out.push_str(&format!(
            "- Scope: {}{}\n",
            escape_md(label),
            report
                .engagement
                .scope_hash
                .as_ref()
                .map(|h| format!(" (hash {h})"))
                .unwrap_or_default()
        ));
    }
    out.push_str(&format!("\n> {SCOPE_NOTICE}\n> {TARGET_DATA_NOTICE}\n"));

    // Executive summary (deterministic or labeled narrative).
    out.push_str("\n## Executive summary\n\n");
    if let Some(narrative) = report.narrative.as_ref().and_then(|n| n.executive.as_ref()) {
        out.push_str(&format!(
            "*AI-drafted summary, grounded in findings below; verify before submission.*\n\n{}\n\n",
            escape_md(narrative)
        ));
    }
    out.push_str(&format!(
        "{} finding(s) matched ({}); {} asset(s); {} unverified; {} rejected false positive(s); {} regressed.\n",
        report.summary.findings_total,
        severity_counts_line(report),
        report.summary.assets,
        report.summary.unverified,
        report.summary.false_positive_count,
        report.summary.regressed
    ));
    if report.truncated {
        out.push_str(&format!(
            "\nFinding list truncated at cap ({} of {} shown).\n",
            report.findings.len() + report.appendix_findings.len(),
            report.total_matching
        ));
    }

    if report.report_type != ReportType::BugBounty {
        out.push_str("\n## Scope and methodology\n\n");
        out.push_str(&format!(
            "- Mode: {}\n- Sessions: {}\n- Period: {} to {}\n",
            report.engagement.mode.as_deref().unwrap_or("unspecified"),
            if report.methodology.sessions.is_empty() {
                "(none recorded)".to_string()
            } else {
                report.methodology.sessions.join(", ")
            },
            report.methodology.period_from.as_deref().unwrap_or("?"),
            report.methodology.period_to.as_deref().unwrap_or("?")
        ));
        if report.methodology.tools.is_empty() {
            out.push_str("- Tools: (no tool executions recorded for this scope)\n");
        } else {
            out.push_str("- Tools:\n");
            for t in &report.methodology.tools {
                out.push_str(&format!(
                    "  - {} {} runs={} cache-hits={} blocked={}\n",
                    escape_md(&t.name),
                    t.version
                        .as_ref()
                        .map(|v| format!("v{}", escape_md(v)))
                        .unwrap_or_default(),
                    t.runs,
                    t.cache_hits,
                    t.blocked
                ));
            }
        }
    }

    out.push_str("\n## Findings summary\n\n| Severity | Count |\n|---|---|\n");
    for sev in ["critical", "high", "medium", "low", "info"] {
        out.push_str(&format!(
            "| {sev} | {} |\n",
            report.summary.by_severity.get(sev).copied().unwrap_or(0)
        ));
    }
    out.push_str(&format!(
        "\nObservations total: {} (durable findings: {}).\n",
        report.summary.observations_total, report.summary.findings_total
    ));

    let executive = report.report_type == ReportType::Executive;
    out.push_str(if executive {
        "\n## Top findings\n"
    } else {
        "\n## Findings\n"
    });
    if report.findings.is_empty() {
        out.push_str("\nNo confirmed findings in this report.\n");
    }
    let shown: &[ReportFinding] = if executive && report.findings.len() > 10 {
        &report.findings[..10]
    } else {
        &report.findings
    };
    for f in shown {
        md_finding(&mut out, f, report, executive);
    }
    if executive && report.findings.len() > 10 {
        out.push_str(&format!(
            "\n({} more finding(s) omitted from executive view; see full report.)\n",
            report.findings.len() - 10
        ));
    }

    if !report.appendix_findings.is_empty() && !executive {
        out.push_str("\n## Appendix — UNVERIFIED findings\n\nThese findings are NOT confirmed. Each requires validation before submission.\n");
        for f in &report.appendix_findings {
            md_finding(&mut out, f, report, false);
        }
    }

    if !report.false_positives.is_empty() {
        out.push_str("\n## False positives (rejected)\n\n");
        for fp in &report.false_positives {
            out.push_str(&format!(
                "- `{}` {} — {}{}\n",
                fp.id,
                escape_md(&fp.title),
                escape_md(&fp.asset),
                fp.notes
                    .as_ref()
                    .map(|n| format!(": {}", escape_md(n)))
                    .unwrap_or_default()
            ));
        }
    }

    if !report.timeline.is_empty()
        && matches!(
            report.report_type,
            ReportType::Session | ReportType::Project | ReportType::Audit
        )
    {
        out.push_str("\n## Timeline\n\n");
        for e in &report.timeline {
            out.push_str(&format!("- {} [{}] {}\n", e.at, e.kind, escape_md(&e.text)));
        }
    }

    if report.report_type != ReportType::BugBounty && !report.prioritization.is_empty() {
        out.push_str("\n## Prioritized next steps (deterministic)\n\n");
        out.push_str("Rust scoring over severity/status/seen-count/coverage/memory; not model-ranked. Suggestions only — approvals still apply.\n\n");
        for item in &report.prioritization {
            out.push_str(&format!(
                "- [{}] `{}` {} ({}, {}) score={} — {}\n  - reasons: {}\n",
                escape_md(&item.severity),
                item.finding_id,
                escape_md(&item.title),
                escape_md(&item.status),
                escape_md(&item.asset),
                item.score,
                escape_md(&item.next_step),
                escape_md(&item.reasons.join("; "))
            ));
        }
    }
    if report.report_type != ReportType::BugBounty {
        out.push_str("\n## Coverage and gaps (deterministic)\n\n");
        for phase in &report.coverage.phases {
            out.push_str(&format!(
                "- {}: {} ({})\n",
                escape_md(&phase.phase),
                if phase.covered {
                    "covered"
                } else {
                    "NOT covered"
                },
                escape_md(&phase.evidence)
            ));
        }
        for gap in &report.coverage.gaps {
            out.push_str(&format!("- Gap: {}\n", escape_md(gap)));
        }
        if !report.coverage.no_adapter.is_empty() {
            out.push_str(&format!(
                "- No adapter by design: {}\n",
                escape_md(&report.coverage.no_adapter.join("; "))
            ));
        }
        for note in &report.knowledge_notes {
            out.push_str(&format!("- Knowledge: {}\n", escape_md(note)));
        }
    }
    md_synthesis(&mut out, report);
    out.push_str("\n## Limitations\n\n");
    if report.limitations.is_empty() {
        out.push_str("- None recorded.\n");
    }
    for l in &report.limitations {
        out.push_str(&format!("- {}\n", escape_md(l)));
    }
    if !report.completeness.warnings.is_empty() {
        out.push_str("\nCompleteness warnings:\n");
        for w in &report.completeness.warnings {
            out.push_str(&format!("- {}\n", escape_md(w)));
        }
    }
    if !report.completeness.errors.is_empty() {
        out.push_str("\nCompleteness ERRORS:\n");
        for e in &report.completeness.errors {
            out.push_str(&format!("- {}\n", escape_md(e)));
        }
    }

    if let Some(usage) = &report.usage {
        out.push_str(&format!(
            "\n## Token and cost usage\n\n- Calls: {} · Input: {} · Output: {} · Cached: {} · Estimated cost: ${:.4} (estimate)\n",
            usage.calls,
            usage.input_tokens,
            usage.output_tokens,
            usage.cached_tokens,
            usage.estimated_cost_usd
        ));
        for (phase, p) in &usage.by_phase {
            out.push_str(&format!(
                "- Phase {phase}: calls={} in={} out={} cached={} est=${:.4}\n",
                p.calls, p.input_tokens, p.output_tokens, p.cached_tokens, p.estimated_cost_usd
            ));
        }
        for (model, p) in &usage.by_model {
            out.push_str(&format!(
                "- Model {}: calls={} in={} out={} est=${:.4}\n",
                escape_md(model),
                p.calls,
                p.input_tokens,
                p.output_tokens,
                p.estimated_cost_usd
            ));
        }
    }

    if let (Some(ok), Some(events)) = (
        report.methodology.audit_chain_ok,
        report.methodology.audit_events,
    ) {
        out.push_str(&format!(
            "\n## Audit appendix\n\n- Audit events: {events} · Hash chain verification: {}\n",
            if ok { "OK" } else { "FAILED" }
        ));
    }
    out
}

/// Wave F engagement synthesis section (plan §9): coverage ledger
/// summary, proof/retest summary, chains with proof-per-link state,
/// prioritized intents with disclosed score components. Bug-bounty
/// reports arrive here pre-filtered to validated chains (model).
fn md_synthesis(out: &mut String, report: &Report) {
    let Some(syn) = &report.synthesis else { return };
    out.push_str(&format!(
        "\n## Engagement synthesis — {} (deterministic, Wave F)\n\n",
        escape_md(&syn.engagement_name)
    ));
    out.push_str(&format!(
        "Assets: {} ({}) · Open intents: {} ({} awaiting approval) · Usage: {} tokens{}\n\n",
        syn.assets_total,
        syn.assets_by_kind
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", "),
        syn.open_intents,
        syn.awaiting_approval,
        syn.usage_tokens,
        syn.budget_tokens
            .map(|b| format!(" of {b} budget"))
            .unwrap_or_default()
    ));
    if report.report_type != ReportType::BugBounty {
        out.push_str(&format!(
            "### Coverage ledger\n\nTested {} of {} applicable cells ({:.1}%); {} gap cell(s). {}\n\n",
            syn.coverage.tested_cells,
            syn.coverage.applicable_cells,
            syn.coverage.tested_percent,
            syn.coverage.gap_cells,
            escape_md(&syn.coverage.note)
        ));
        for (class, (tested, applicable)) in &syn.coverage.by_class {
            out.push_str(&format!("- {class}: {tested}/{applicable} tested\n"));
        }
        if !syn.coverage.by_state.is_empty() {
            out.push_str(&format!(
                "- Cell states: {}\n",
                syn.coverage
                    .by_state
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    out.push_str(&format!(
        "\n### Proof and retest\n\nValidated findings: {} ({} proof-bound, {:.1}%); findings with proof: {}/{}; proof rows: {}. Retests (latest per finding): {}\n",
        syn.proof.validated_findings,
        syn.proof.proof_bound_validated,
        syn.proof.proof_bound_percent,
        syn.proof.findings_with_proof,
        syn.proof.findings_total,
        syn.proof.proof_rows,
        if syn.proof.retests_by_verdict.is_empty() {
            "none".to_string()
        } else {
            syn.proof
                .retests_by_verdict
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    out.push_str(&format!(
        "\n### Attack chains ({} validated, {} unverified)\n\nA chain is validated only with proof per finding link (DH-18); asset links are graph observations.\n\n",
        syn.chains_validated, syn.chains_unverified
    ));
    if syn.chains.is_empty() {
        out.push_str("No correlation chains derived from the current graph/findings.\n");
    }
    for chain in &syn.chains {
        out.push_str(&format!(
            "- [{}] `{}` {} (rule {}, source {}, severity hint {})\n",
            chain.status.to_ascii_uppercase(),
            chain.id,
            escape_md(&chain.title),
            chain.rule,
            chain.source,
            chain.severity_hint
        ));
        for link in &chain.links {
            out.push_str(&format!(
                "  - {}: {} — {} [{}]{} proof: {}{}\n",
                escape_md(&link.role),
                escape_md(&link.label),
                escape_md(&link.asset),
                link.proof_state,
                link.finding_id
                    .as_ref()
                    .map(|id| format!(" finding `{id}`"))
                    .unwrap_or_default(),
                if link.proof_ids.is_empty() {
                    "none".to_string()
                } else {
                    link.proof_ids.join(", ")
                },
                link.vuln_class
                    .as_ref()
                    .map(|c| format!(" class={c}"))
                    .unwrap_or_default()
            ));
        }
        for missing in &chain.missing_proof {
            out.push_str(&format!("  - Missing proof: {}\n", escape_md(missing)));
        }
    }
    if report.report_type != ReportType::BugBounty && !syn.prioritized_intents.is_empty() {
        out.push_str("\n### Prioritized intents (transparent scoring)\n\nscore = asset_value + coverage_gap + signal_strength + cost_efficiency (disclosed tables, not model-ranked).\n\n");
        for item in syn.prioritized_intents.iter().take(20) {
            out.push_str(&format!(
                "- score={} `{}` {} class={} risk={} asset={} components: asset={} gap={} signal={} cost={} (est. {} tokens)\n",
                item.score,
                item.intent_id,
                item.kind,
                item.vuln_class.as_deref().unwrap_or("-"),
                item.risk_class,
                escape_md(item.asset.as_deref().unwrap_or("-")),
                item.components.asset_value,
                item.components.coverage_gap,
                item.components.signal_strength,
                item.components.cost_efficiency,
                item.estimated_cost_tokens
            ));
        }
    }
}

fn html_synthesis(out: &mut String, report: &Report) {
    let Some(syn) = &report.synthesis else { return };
    out.push_str(&format!(
        "<h2>Engagement synthesis — {} (deterministic, Wave F)</h2>",
        escape_html(&syn.engagement_name)
    ));
    out.push_str(&format!(
        "<p>Assets {} · Open intents {} ({} awaiting approval) · Usage {} tokens</p>",
        syn.assets_total, syn.open_intents, syn.awaiting_approval, syn.usage_tokens
    ));
    if report.report_type != ReportType::BugBounty {
        out.push_str(&format!(
            "<h3>Coverage ledger</h3><p>Tested {} of {} applicable cells ({:.1}%); {} gap cell(s). {}</p><ul>",
            syn.coverage.tested_cells,
            syn.coverage.applicable_cells,
            syn.coverage.tested_percent,
            syn.coverage.gap_cells,
            escape_html(&syn.coverage.note)
        ));
        for (class, (tested, applicable)) in &syn.coverage.by_class {
            out.push_str(&format!(
                "<li>{}: {tested}/{applicable} tested</li>",
                escape_html(class)
            ));
        }
        out.push_str("</ul>");
    }
    out.push_str(&format!(
        "<h3>Proof and retest</h3><p>Validated {} ({} proof-bound, {:.1}%); findings with proof {}/{}; proof rows {}.</p>",
        syn.proof.validated_findings,
        syn.proof.proof_bound_validated,
        syn.proof.proof_bound_percent,
        syn.proof.findings_with_proof,
        syn.proof.findings_total,
        syn.proof.proof_rows
    ));
    out.push_str(&format!(
        "<h3>Attack chains ({} validated, {} unverified)</h3><p>Validated requires proof per finding link (DH-18).</p><ul>",
        syn.chains_validated, syn.chains_unverified
    ));
    for chain in &syn.chains {
        out.push_str(&format!(
            "<li>[{}] <code>{}</code> {} (rule {})<ul>",
            escape_html(&chain.status.to_ascii_uppercase()),
            escape_html(&chain.id),
            escape_html(&chain.title),
            escape_html(&chain.rule)
        ));
        for link in &chain.links {
            out.push_str(&format!(
                "<li>{}: {} — {} [{}] proof: {}</li>",
                escape_html(&link.role),
                escape_html(&link.label),
                escape_html(&link.asset),
                escape_html(&link.proof_state),
                escape_html(&if link.proof_ids.is_empty() {
                    "none".to_string()
                } else {
                    link.proof_ids.join(", ")
                })
            ));
        }
        for missing in &chain.missing_proof {
            out.push_str(&format!("<li>Missing proof: {}</li>", escape_html(missing)));
        }
        out.push_str("</ul></li>");
    }
    out.push_str("</ul>");
    if report.report_type != ReportType::BugBounty && !syn.prioritized_intents.is_empty() {
        out.push_str("<h3>Prioritized intents (transparent scoring)</h3><ul>");
        for item in syn.prioritized_intents.iter().take(20) {
            out.push_str(&format!(
                "<li>score={} <code>{}</code> {} class={} risk={} asset={} (asset={} gap={} signal={} cost={})</li>",
                item.score,
                escape_html(&item.intent_id),
                escape_html(&item.kind),
                escape_html(item.vuln_class.as_deref().unwrap_or("-")),
                escape_html(&item.risk_class),
                escape_html(item.asset.as_deref().unwrap_or("-")),
                item.components.asset_value,
                item.components.coverage_gap,
                item.components.signal_strength,
                item.components.cost_efficiency
            ));
        }
        out.push_str("</ul>");
    }
}

// ------------------------------------------------------------ html

pub fn render_html(report: &Report) -> String {
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n");
    out.push_str(&format!(
        "<title>{}</title>\n",
        escape_html(&report.engagement.title)
    ));
    out.push_str("<style>body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.5;color:#111}table{border-collapse:collapse}td,th{border:1px solid #999;padding:.3rem .6rem}.sev{font-weight:700}.critical{color:#b00020}.high{color:#d35400}.medium{color:#b7950b}.low{color:#2471a3}.info{color:#555}code{background:#eee;padding:.1rem .3rem}pre{background:#f6f6f6;padding:1rem;overflow:auto}@media print{body{margin:1cm}}</style>\n");
    out.push_str("</head>\n<body>\n");
    out.push_str(&format!(
        "<h1>{}</h1>\n<p>Report <code>{}</code> · Type {} · Generated {} (UTC) · RustySec {} ({})</p>\n",
        escape_html(&report.engagement.title),
        escape_html(&report.report_id),
        report.report_type.as_str(),
        escape_html(&report.generated_at),
        escape_html(&report.generator.rustysec_version),
        escape_html(&report.generator.mode)
    ));
    out.push_str(&format!(
        "<blockquote>{}<br>{}</blockquote>\n",
        escape_html(SCOPE_NOTICE),
        escape_html(TARGET_DATA_NOTICE)
    ));
    out.push_str("<h2>Executive summary</h2>\n");
    if let Some(n) = report.narrative.as_ref().and_then(|n| n.executive.as_ref()) {
        out.push_str(&format!(
            "<p><em>AI-drafted summary, grounded in findings below; verify before submission.</em></p><p>{}</p>\n",
            escape_html(n)
        ));
    }
    out.push_str(&format!(
        "<p>{} finding(s) matched ({}); {} asset(s); {} unverified.</p>\n",
        report.summary.findings_total,
        escape_html(&severity_counts_line(report)),
        report.summary.assets,
        report.summary.unverified
    ));
    out.push_str("<h2>Findings summary</h2>\n<table><tr><th>Severity</th><th>Count</th></tr>");
    for sev in ["critical", "high", "medium", "low", "info"] {
        out.push_str(&format!(
            "<tr><td class=\"sev {sev}\">{sev}</td><td>{}</td></tr>",
            report.summary.by_severity.get(sev).copied().unwrap_or(0)
        ));
    }
    out.push_str("</table>\n<h2>Findings</h2>\n");
    let executive = report.report_type == ReportType::Executive;
    for f in &report.findings {
        html_finding(&mut out, f, report, executive);
    }
    if !report.appendix_findings.is_empty() && !executive {
        out.push_str(
            "<h2>Appendix — UNVERIFIED findings</h2><p>These findings are NOT confirmed.</p>\n",
        );
        for f in &report.appendix_findings {
            html_finding(&mut out, f, report, false);
        }
    }
    if report.report_type != ReportType::BugBounty && !report.prioritization.is_empty() {
        out.push_str("<h2>Prioritized next steps (deterministic)</h2><p>Rust scoring; not model-ranked. Suggestions only.</p><ul>");
        for item in &report.prioritization {
            out.push_str(&format!(
                "<li>[{}] <code>{}</code> {} score={} — {}</li>",
                escape_html(&item.severity),
                escape_html(&item.finding_id),
                escape_html(&item.title),
                item.score,
                escape_html(&item.next_step)
            ));
        }
        out.push_str("</ul>");
    }
    if report.report_type != ReportType::BugBounty {
        out.push_str("<h2>Coverage and gaps (deterministic)</h2><ul>");
        for phase in &report.coverage.phases {
            out.push_str(&format!(
                "<li>{}: {} ({})</li>",
                escape_html(&phase.phase),
                if phase.covered {
                    "covered"
                } else {
                    "NOT covered"
                },
                escape_html(&phase.evidence)
            ));
        }
        for gap in &report.coverage.gaps {
            out.push_str(&format!("<li>Gap: {}</li>", escape_html(gap)));
        }
        out.push_str("</ul>");
    }
    html_synthesis(&mut out, report);
    out.push_str("<h2>Limitations</h2><ul>");
    for l in &report.limitations {
        out.push_str(&format!("<li>{}</li>", escape_html(l)));
    }
    out.push_str("</ul>\n");
    if let Some(usage) = &report.usage {
        out.push_str(&format!(
            "<h2>Token and cost usage</h2><p>Calls {} · Input {} · Output {} · Cached {} · Estimated cost ${:.4} (estimate)</p>\n",
            usage.calls,
            usage.input_tokens,
            usage.output_tokens,
            usage.cached_tokens,
            usage.estimated_cost_usd
        ));
    }
    out.push_str("</body>\n</html>\n");
    out
}

fn html_finding(out: &mut String, f: &ReportFinding, report: &Report, executive: bool) {
    out.push_str(&format!(
        "<h3>{} — {}{}</h3>\n",
        escape_html(fstr(f, "id")),
        escape_html(fstr(f, "title")),
        if f.unverified { " (UNVERIFIED)" } else { "" }
    ));
    out.push_str(&format!(
        "<p><span class=\"sev {}\">{}</span> · Confidence {} · Status {}<br>Asset: {}</p>\n",
        escape_html(fstr(f, "severity")),
        escape_html(fstr(f, "severity")),
        escape_html(fstr(f, "confidence")),
        escape_html(fstr(f, "status")),
        escape_html(fstr(f, "asset"))
    ));
    if !f.knowledge.cwe_ids.is_empty() || !f.knowledge.cve_ids.is_empty() {
        out.push_str(&format!(
            "<p>CWE: {} · CVE: {} (mapping: {})</p>\n",
            escape_html(&f.knowledge.cwe_ids.join(", ")),
            escape_html(&f.knowledge.cve_ids.join(", ")),
            escape_html(&f.knowledge.mapping_source)
        ));
    }
    if executive {
        return;
    }
    if let Some(cvss) = cvss_line(f) {
        out.push_str(&format!("<p>CVSS: {}</p>\n", escape_html(&cvss)));
    }
    if let Some(steps) = f.finding.get("reproduction").and_then(|v| v.as_array()) {
        out.push_str("<p>Reproduction:</p><ol>");
        for step in steps {
            if let Some(step) = step.as_str() {
                out.push_str(&format!("<li>{}</li>", escape_html(step)));
            }
        }
        out.push_str("</ol>\n");
    }
    out.push_str(&format!(
        "<p>Impact: {}</p><p>Remediation: {} (source: {})</p>\n",
        escape_html(fstr(f, "impact")),
        escape_html(&f.remediation),
        escape_html(&f.remediation_source)
    ));
    if let Some(polished) = report
        .narrative
        .as_ref()
        .and_then(|n| n.polish.get(fstr(f, "id")))
    {
        out.push_str(&format!(
            "<p>AI-drafted polish (verify before submission): {}</p>\n",
            escape_html(polished)
        ));
    }
    out.push_str("<p>Evidence: ");
    if f.evidence.is_empty() {
        out.push_str("(none — unverified)");
    }
    for ev in &f.evidence {
        out.push_str(&format!("<code>{}</code> ", escape_html(&ev.id)));
        if let Some(excerpt) = &ev.excerpt {
            out.push_str(&format!("<pre>{}</pre>", escape_html(excerpt)));
        }
    }
    out.push_str("</p>\n");
    if !f.proof.is_empty() {
        out.push_str("<p>Proof: ");
        for p in &f.proof {
            out.push_str(&format!(
                "<code>{}</code> source={} capture={}{} ",
                escape_html(&p.id),
                escape_html(&p.source),
                escape_html(p.capture_id.as_deref().unwrap_or("-")),
                p.verbatim_quote
                    .as_ref()
                    .map(|q| format!(" quote: \"{}\"", escape_html(q)))
                    .unwrap_or_default()
            ));
        }
        out.push_str("</p>\n");
    }
    let refs = references_of(f);
    if !refs.is_empty() {
        out.push_str("<p>References (operator-recorded): ");
        for r in refs {
            // URLs rendered as text, never anchors (plan §5.3).
            out.push_str(&format!("<code>{}</code> ", escape_html(&r)));
        }
        out.push_str("</p>\n");
    }
}

// ------------------------------------------------------------ csv

pub fn render_csv(report: &Report) -> String {
    let mut out = String::from(
        "id,title,severity,cvss_score,cvss_vector,status,confidence,asset,source,rule_id,seen_count,first_seen_at,last_seen_at,evidence_ids,unverified,cwe_ids,cve_ids,package,fixed_version\n",
    );
    let mut rows: Vec<&ReportFinding> = report.findings.iter().collect();
    rows.extend(report.appendix_findings.iter());
    for f in rows {
        let vector = f
            .finding
            .get("cvss")
            .and_then(|c| c.get("vector"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let score = f
            .cvss_score_recomputed
            .map(|s| format!("{s:.1}"))
            .unwrap_or_default();
        let cells = [
            fstr(f, "id").to_string(),
            fstr(f, "title").to_string(),
            fstr(f, "severity").to_string(),
            score,
            vector.to_string(),
            fstr(f, "status").to_string(),
            fstr(f, "confidence").to_string(),
            fstr(f, "asset").to_string(),
            f.provenance.source_class.clone(),
            f.provenance.rule_id.clone().unwrap_or_default(),
            f.provenance.seen_count.to_string(),
            f.provenance.first_seen_at.clone(),
            f.provenance.last_seen_at.clone(),
            f.evidence
                .iter()
                .map(|e| e.id.clone())
                .collect::<Vec<_>>()
                .join(";"),
            f.unverified.to_string(),
            f.knowledge.cwe_ids.join(";"),
            f.knowledge.cve_ids.join(";"),
            f.knowledge.package.clone().unwrap_or_default(),
            f.knowledge.fixed_version.clone().unwrap_or_default(),
        ];
        out.push_str(
            &cells
                .iter()
                .map(|c| escape_csv_cell(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

// ------------------------------------------------------------ sarif

fn is_code_finding(f: &ReportFinding) -> bool {
    matches!(
        f.provenance.source_class.as_str(),
        "semgrep" | "gitleaks" | "manual" | "trivy"
    ) && !fstr(f, "asset").contains("://")
}

pub fn render_sarif(report: &Report) -> String {
    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut rule_ids: Vec<String> = Vec::new();
    let mut results: Vec<serde_json::Value> = Vec::new();
    let mut excluded = 0u64;
    let mut all: Vec<&ReportFinding> = report.findings.iter().collect();
    all.extend(report.appendix_findings.iter());
    for f in all {
        if !is_code_finding(f) {
            excluded += 1;
            continue;
        }
        let rule_id = f
            .provenance
            .rule_id
            .clone()
            .or_else(|| cwe_of(f).into_iter().next())
            .unwrap_or_else(|| "rustysec-finding".to_string());
        if !rule_ids.contains(&rule_id) {
            rule_ids.push(rule_id.clone());
            rules.push(serde_json::json!({
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": fstr(f, "title")},
                "fullDescription": {"text": fstr(f, "impact")},
                "help": {"text": f.remediation},
            }));
        }
        let level = match fstr(f, "severity") {
            "critical" | "high" => "error",
            "medium" => "warning",
            _ => "note",
        };
        // Asset may carry :line suffix.
        let asset = fstr(f, "asset");
        let (uri, line) = match asset.rsplit_once(':') {
            Some((path, n)) if n.chars().all(|c| c.is_ascii_digit()) && !path.is_empty() => {
                (path.to_string(), n.parse::<u64>().unwrap_or(1))
            }
            _ => (asset.to_string(), 1),
        };
        results.push(serde_json::json!({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": format!("{}{}", fstr(f, "title"), if f.unverified { " (UNVERIFIED)" } else { "" })},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line}
                }
            }],
            "partialFingerprints": {"rustysec/fingerprint/v1": f.provenance.fingerprint},
            "properties": {
                "findingId": fstr(f, "id"),
                "status": fstr(f, "status"),
                "evidenceIds": f.evidence.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
                "cweIds": f.knowledge.cwe_ids,
                "cveIds": f.knowledge.cve_ids,
            }
        }));
    }
    let doc = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "RustySec",
                "version": report.generator.rustysec_version,
                "informationUri": "https://example.invalid/rustysec",
                "rules": rules,
            }},
            "results": results,
            "properties": {
                "reportId": report.report_id,
                "excludedNonCodeFindings": excluded,
                "containsTargetData": true,
            }
        }]
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}
