//! Fixture-tree integration tests: compatibility report over a divergent
//! synthetic collection; files never modified by validation.

use rustysec_skills::Verdict;
use rustysec_skills::discovery::{SkillRoot, Source, scan_roots};
use rustysec_skills::report::{ReportKind, render_report, report_exit_code, report_json};
use std::collections::HashSet;
use std::path::PathBuf;

fn fixture_index() -> rustysec_skills::SkillIndex {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/skills");
    let tools: HashSet<String> = [
        "fs_search",
        "fs_read",
        "fs_hash",
        "fs_list",
        "fs_diff",
        "shell_template",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    scan_roots(
        &[SkillRoot {
            path: root,
            source: Source::Flag,
            trusted: true,
            explicit: true,
            compat: false,
        }],
        &tools,
    )
    .unwrap()
}

#[test]
fn fixture_collection_verdicts() {
    let index = fixture_index();
    let hs = index.get("hardcoded-secrets").unwrap();
    assert_eq!(hs.verdict, Verdict::Valid, "{:?}", hs.issues);
    assert_eq!(
        index.get("concept-explanation").unwrap().verdict,
        Verdict::Valid
    );
    match &index.get("subdomain-enumeration").unwrap().verdict {
        Verdict::Unavailable { missing_tools } => {
            assert_eq!(missing_tools, &vec!["subfinder".to_string()])
        }
        other => panic!("expected unavailable, got {other:?}"),
    }
    assert_eq!(
        index.get("broken-frontmatter").unwrap().verdict,
        Verdict::Invalid
    );
    // Escalation body: index-valid (metadata only), invalid under full
    // validation — and never loadable.
    let bad = index.get("bad-escalation").unwrap();
    assert!(rustysec_skills::discovery::load_skill_body(bad).is_err());

    let report = render_report(&index, ReportKind::Validate);
    assert!(report.contains("UNAVAILABLE"), "{report}");
    assert!(report.contains("subfinder"), "{report}");
    assert!(report.contains("INVALID"), "{report}");
    assert!(report.contains("required_tools"), "{report}"); // typo suggestion
    assert_eq!(report_exit_code(&index, ReportKind::Validate, false), 2);

    let json = report_json(&index, ReportKind::Validate);
    assert_eq!(json["counts"]["unavailable"], 1);
    assert!(json["counts"]["invalid"].as_u64().unwrap() >= 2);
}

#[test]
fn validation_does_not_modify_files() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/skills");
    let before: Vec<(PathBuf, Vec<u8>)> = walk(&root);
    let index = fixture_index();
    let _ = render_report(&index, ReportKind::Validate);
    let _ = report_json(&index, ReportKind::Lint);
    let after = walk(&root);
    assert_eq!(before, after);
}

fn walk(dir: &std::path::Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.push((path.clone(), std::fs::read(&path).unwrap()));
            }
        }
    }
    out.sort();
    out
}
