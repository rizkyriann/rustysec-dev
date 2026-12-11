//! Phase 8 golden / hostile / redaction / scale tests (plan §11).
use rustysec_report::model::*;
use rustysec_report::render::{escape_csv_cell, redaction_gate, render};
use rustysec_storage::FindingRow;
use std::collections::BTreeMap;

fn row(id: &str, title: &str, severity: &str, status: &str, asset: &str) -> FindingRow {
    FindingRow {
        id: id.into(),
        fingerprint: format!("fp-{id}"),
        fingerprint_version: "v1".into(),
        project_id: None,
        source_class: "semgrep".into(),
        rule_id: Some("hardcoded-secret".into()),
        title: title.into(),
        severity: severity.into(),
        confidence: "high".into(),
        status: status.into(),
        asset: asset.into(),
        cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N".into()),
        cvss_score: Some(6.1),
        detail_json: serde_json::json!({
            "impact": "Demonstrated impact.",
            "remediation": "Rotate and remove.",
            "reproduction": ["step one"],
            "cwe_ids": ["CWE-798"],
            "references": ["https://cwe.mitre.org/data/definitions/798.html"]
        })
        .to_string(),
        first_seen_at: "2026-12-10T00:00:00Z".into(),
        last_seen_at: "2026-12-10T01:00:00Z".into(),
        seen_count: 2,
        regressed_at: None,
        created_at: "2026-12-10T00:00:00Z".into(),
        updated_at: "2026-12-10T01:00:00Z".into(),
        evidence_ids: vec!["ev_FIX1".into()],
    }
}

fn fixture() -> Report {
    let mut validated = row(
        "find_FIX1",
        "Hardcoded secret in config",
        "medium",
        "validated",
        "src/config.rs:10",
    );
    validated.evidence_ids = vec!["ev_FIX1".into()];
    let mut unverified = row(
        "find_FIX2",
        "Possible missing header",
        "low",
        "unverified",
        "https://app.example.com",
    );
    unverified.source_class = "httpx".into();
    unverified.evidence_ids = vec![];
    unverified.cvss_vector = None;
    unverified.cvss_score = None;
    let mut fp = row(
        "find_FIX3",
        "False alarm",
        "info",
        "rejected-false-positive",
        "src/x.rs:1",
    );
    fp.detail_json = serde_json::json!({"false_positive_notes": "test fixture only"}).to_string();
    let mut evidence_meta = BTreeMap::new();
    evidence_meta.insert(
        "ev_FIX1".to_string(),
        EvidenceMeta {
            id: "ev_FIX1".into(),
            tool: Some("semgrep".into()),
            captured_at: Some("2026-12-10T00:30:00Z".into()),
            ..Default::default()
        },
    );
    assemble(
        ReportData {
            findings: vec![validated, unverified, fp],
            evidence_meta,
            ..Default::default()
        },
        &ReportOptions {
            generated_at: "2026-12-10T02:00:00Z".into(),
            ..Default::default()
        },
    )
}

#[test]
fn golden_all_formats_and_types() {
    for ty in [
        ReportType::Findings,
        ReportType::Session,
        ReportType::Project,
        ReportType::BugBounty,
        ReportType::Audit,
        ReportType::Executive,
    ] {
        let mut opts = ReportOptions {
            generated_at: "2026-12-10T02:00:00Z".into(),
            ..Default::default()
        };
        opts.report_type = ty;
        let base = fixture();
        // Re-assemble same data with type via model clone is not
        // possible; use fixture findings through render of base for
        // format goldens and type-specific checks on base.
        let _ = base;
        let report = assemble(
            ReportData {
                findings: vec![row(
                    "find_FIX1",
                    "Hardcoded secret in config",
                    "medium",
                    "validated",
                    "src/config.rs:10",
                )],
                ..Default::default()
            },
            &opts,
        );
        for format in [
            ReportFormat::Markdown,
            ReportFormat::Json,
            ReportFormat::Html,
            ReportFormat::Csv,
            ReportFormat::Sarif,
        ] {
            let text = render(&report, format);
            assert!(!text.is_empty(), "{ty:?} {format:?}");
            assert!(redaction_gate(&text).is_none(), "{ty:?} {format:?}");
        }
        if ty == ReportType::BugBounty {
            assert!(report.usage.is_none());
            assert!(!render(&report, ReportFormat::Markdown).contains("Token and cost"));
        }
    }
    let report = fixture();
    let md = render(&report, ReportFormat::Markdown);
    assert!(md.contains("Appendix — UNVERIFIED"), "{md}");
    assert!(md.contains("ev_FIX1"));
    assert!(md.contains("False positives (rejected)"));
    assert!(md.contains("Scope attestation states configured-scope"));
    let json: serde_json::Value =
        serde_json::from_str(&render(&report, ReportFormat::Json)).unwrap();
    assert_eq!(json["schema_version"], "report/v1");
    assert_eq!(
        json["findings"][0]["finding"]["schema_version"],
        "finding/v1"
    );
    let html = render(&report, ReportFormat::Html);
    assert!(html.contains("Content-Security-Policy"));
    assert!(!html.contains("<script"));
    let sarif: serde_json::Value =
        serde_json::from_str(&render(&report, ReportFormat::Sarif)).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);
    assert_eq!(sarif["runs"][0]["properties"]["excludedNonCodeFindings"], 1);
}

#[test]
fn hostile_finding_text_inert_everywhere() {
    let hostile = row(
        "find_EVIL",
        "</title><script>alert(1)</script> [click](javascript:alert(1))",
        "high",
        "validated",
        "=cmd|' /C calc'!A0",
    );
    let report = assemble(
        ReportData {
            findings: vec![hostile],
            ..Default::default()
        },
        &ReportOptions::default(),
    );
    let html = render(&report, ReportFormat::Html);
    assert!(!html.contains("<script>alert"), "{html}");
    assert!(html.contains("&lt;script&gt;"));
    let md = render(&report, ReportFormat::Markdown);
    assert!(!md.contains("[click](javascript:"), "{md}");
    let csv = render(&report, ReportFormat::Csv);
    assert!(csv.contains("'=cmd"), "{csv}");
    assert_eq!(escape_csv_cell("=1+1"), "'=1+1");
    assert_eq!(escape_csv_cell("@SUM(A1)"), "'@SUM(A1)");
}

#[test]
fn redaction_gate_blocks_surviving_secret() {
    // private_key assignment survives the redactor's key list but
    // matches the gate pattern class.
    let mut r = row(
        "find_SEC",
        "Leak private_key = abcdefgh12345678 in notes",
        "high",
        "validated",
        "src/a.rs:1",
    );
    r.detail_json = serde_json::json!({
        "impact": "private_key = abcdefgh12345678",
        "remediation": "rotate"
    })
    .to_string();
    let report = assemble(
        ReportData {
            findings: vec![r],
            ..Default::default()
        },
        &ReportOptions::default(),
    );
    // Assembly redaction removes the value from every format.
    for format in [
        ReportFormat::Markdown,
        ReportFormat::Json,
        ReportFormat::Html,
    ] {
        let text = render(&report, format);
        assert!(!text.contains("abcdefgh12345678"), "{format:?}: {text}");
    }
    // A secret pattern surviving into final bytes (e.g. literal in
    // an operator template) is blocked by the gate (D8-12).
    let templated = rustysec_report::template::render_template(
        &report,
        "# {{title}}\npasswd = abcdefgh12345678\n",
    )
    .unwrap();
    assert_eq!(redaction_gate(&templated), Some("secret-assignment"));
}

#[test]
fn redaction_gate_allows_already_redacted_finding_title() {
    // Live Phase 8 false positive (exit 3): semgrep finding whose
    // title is already redacted; no secret value present.
    let r = row(
        "find_LIVE",
        "home.operator..config.rustysec.semgrep-rules.rustysec-verify-hardcoded-api-key: [REDACTED] api_key assignment (live verification fixture rule)",
        "high",
        "unverified",
        "config.txt:1",
    );
    let report = assemble(
        ReportData {
            findings: vec![r],
            ..Default::default()
        },
        &ReportOptions::default(),
    );
    for format in [
        ReportFormat::Markdown,
        ReportFormat::Json,
        ReportFormat::Html,
        ReportFormat::Csv,
        ReportFormat::Sarif,
    ] {
        let text = render(&report, format);
        assert_eq!(redaction_gate(&text), None, "{format:?}: {text}");
    }
    // Real key-shaped values still block.
    assert!(redaction_gate("api_key = abcdefgh12345678").is_some());
    assert!(redaction_gate("leaked sk-abcdefgh12345678").is_some());
}

#[test]
fn completeness_blocks_confirmed_without_evidence() {
    let mut r = row(
        "find_NOEV",
        "No evidence",
        "high",
        "validated",
        "example.com",
    );
    r.evidence_ids = vec![];
    let report = assemble(
        ReportData {
            findings: vec![r],
            ..Default::default()
        },
        &ReportOptions::default(),
    );
    assert!(
        report
            .completeness
            .errors
            .iter()
            .any(|e| e.contains("without evidence")),
        "{:?}",
        report.completeness
    );
}

#[test]
fn determinism_and_cap_disclosed() {
    let a = fixture();
    let b = fixture();
    assert_eq!(a.report_id, b.report_id);
    assert_eq!(
        render(&a, ReportFormat::Markdown),
        render(&b, ReportFormat::Markdown)
    );
    let many: Vec<FindingRow> = (0..5000)
        .map(|i| {
            row(
                &format!("find_S{i}"),
                "Scale finding",
                "low",
                "validated",
                "src/a.rs:1",
            )
        })
        .collect();
    let report = assemble(
        ReportData {
            findings: many,
            ..Default::default()
        },
        &ReportOptions::default(),
    );
    assert!(report.truncated);
    assert_eq!(report.findings.len(), 500);
    assert_eq!(report.total_matching, 5000);
    let md = render(&report, ReportFormat::Markdown);
    assert!(md.contains("truncated"));
}
