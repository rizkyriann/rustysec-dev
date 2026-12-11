//! Skills compat adapter integration tests (DC-1..DC-14): synthetic
//! foreign fixtures, mixed native+compat dirs, trust, routing, slicing,
//! reference sections, export-native, and the gated real-corpus test
//! (DC-11, `RUSTYSEC_SKILL_CORPUS=<dir>`; read-only, hashes asserted).

use rustysec_core::{Autonomy, Mode};
use rustysec_skills::discovery::{SkillRoot, Source, load_skill_body_for, scan_roots};
use rustysec_skills::{RoutingInput, Verdict, route};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn tools() -> HashSet<String> {
    [
        "fs_search",
        "fs_read",
        "gitleaks_scan",
        "semgrep_scan",
        "subfinder_enum",
        "httpx_probe",
        "nuclei_scan",
        "nmap_scan",
        "katana_crawl",
        "ffuf_discover",
        "whatweb_fingerprint",
        "trivy_scan",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

const FOREIGN_SSRF: &str = "---\nname: hunt-ssrf\ndescription: Hunting skill for ssrf. Built from 9 public reports including Example ($10k). Use when hunting SSRF on any target with OOB confirmation.\nsources: github, hackerone_public\nreport_count: 9\nlicense: MIT\n---\n# SSRF\n\n> **Bug bounty safety:** only assets explicitly in scope.\n\n## Step-by-Step Hunting Methodology\n\nProbe URL parameters with a collaborator. CANARY-SSRF-BODY\n\n## Validation\n\nConfirm OOB callback twice.\n\n## Bypass Techniques\n\nTry redirect chains and DNS rebinding.\n\n## Related Skills & Chains\n\n- `hunt-idor` for chained impact\n";

const FOREIGN_IDOR: &str = "---\nname: hunt-idor\ndescription: Use when testing IDOR and broken object authorization on APIs.\n---\n# IDOR\n\n## Methodology\n\nSwap object ids between two accounts.\n\n## Related Skills & Chains\n\n- `hunt-ssrf`\n";

const FOREIGN_BB: &str = "---\nname: bb-methodology\ndescription: Use at the START of any bug bounty hunting session, or when asking what should I do next. Routes to all other skills.\n---\n# Methodology\n\n## Workflow\n\nPick a phase, then a playbook.\n";

const NATIVE: &str = "---\nname: hardcoded-secrets\nversion: 0.1.0\ncategory: source-code-security\ndescription: Find hardcoded secrets in source code using pattern search.\nmodes: [audit]\nrequired_tools: [fs_search]\nrisk_class: read-only\nestimated_context_tokens: 100\nsafety:\n  requires_scope: false\n  approval: assisted-auto\noutput_format: findings-v1\n---\n# Body\n\nSearch for secret patterns.\n";

fn collection(root: &Path) {
    write(root, "playbooks/hunt-ssrf/SKILL.md", FOREIGN_SSRF);
    write(root, "playbooks/hunt-idor/SKILL.md", FOREIGN_IDOR);
    write(root, "core/bb-methodology/SKILL.md", FOREIGN_BB);
    write(root, "AGENTS.md", "# collection rules CANARY-AGENTS\n");
    write(root, "SOUL.md", "CANARY-SOUL\n");
}

fn compat_root(root: &Path) -> SkillRoot {
    SkillRoot {
        path: root.to_path_buf(),
        source: Source::Flag,
        trusted: true,
        explicit: true,
        compat: true,
    }
}

fn input(prompt: &str) -> RoutingInput {
    RoutingInput {
        prompt: prompt.into(),
        mode: Mode::BugBounty,
        autonomy: Autonomy::Assisted,
        classification: "general".into(),
        needs_tools: true,
        pinned: vec![],
        allow_missing_tools: false,
        max_skills: 2,
        has_scope: true,
        guided_synthesis: false,
    }
}

#[test]
fn foreign_collection_derives_and_routes() {
    let dir = tempfile::tempdir().unwrap();
    collection(dir.path());
    let index = scan_roots(&[compat_root(dir.path())], &tools()).unwrap();
    let (valid, compat, _unavailable, invalid, _untrusted, _shadowed) = index.counts();
    assert_eq!(
        (valid, compat, invalid),
        (0, 3, 0),
        "{:?}",
        index
            .entries
            .iter()
            .map(|e| (&e.name, e.verdict.as_str()))
            .collect::<Vec<_>>()
    );
    // Sibling AGENTS.md/SOUL.md are never indexed.
    assert!(index.entries.iter().all(|e| !e.name.contains("AGENTS")));
    let ssrf = index.get("hunt-ssrf").unwrap();
    let meta = ssrf.metadata.as_ref().unwrap();
    assert_eq!(meta.category, "web-security");
    assert!(meta.description.starts_with("Use when hunting SSRF"));
    assert!(meta.description.chars().count() <= 200);
    // Related candidates resolved, capped; mutual relatedness becomes
    // one directed edge, never a cycle invalidating both.
    let idor_deps = &index
        .get("hunt-idor")
        .unwrap()
        .metadata
        .as_ref()
        .unwrap()
        .dependencies;
    assert!(
        meta.dependencies == vec!["hunt-idor".to_string()]
            || idor_deps == &vec!["hunt-ssrf".to_string()],
        "ssrf deps {:?}, idor deps {:?}",
        meta.dependencies,
        idor_deps
    );
    let bb = index.get("bb-methodology").unwrap();
    assert!(bb.metadata.as_ref().unwrap().dependencies.is_empty());

    // Routing examples: name token wins; bb-methodology only when
    // methodology-shaped; pin wins.
    let d = route(&index, &input("hunt SSRF on a cloud target"));
    assert_eq!(
        d.selected.first().map(|s| s.as_str()),
        Some("hunt-ssrf"),
        "{:?}",
        d.candidates.iter().take(3).collect::<Vec<_>>()
    );
    let d = route(&index, &input("test IDOR in the API"));
    // Top-scored candidate is hunt-idor (dependency expansion may order
    // its related skill first in `selected`).
    assert_eq!(
        d.candidates.first().map(|c| c.name.as_str()),
        Some("hunt-idor")
    );
    assert!(d.selected.contains(&"hunt-idor".to_string()));
    let d = route(&index, &input("what should I do next on a new program"));
    assert_eq!(d.selected, vec!["bb-methodology".to_string()]);
    let mut pinned = input("anything");
    pinned.pinned = vec!["bb-methodology".into()];
    let d = route(&index, &pinned);
    assert_eq!(d.selected, vec!["bb-methodology".to_string()]);

    // Slice load: banner + disclosure, under cap, body canary present.
    let segment = load_skill_body_for(ssrf, "ssrf bypass").unwrap();
    assert!(segment.est_tokens <= 1200, "{}", segment.est_tokens);
    assert!(segment.text.contains("only assets explicitly in scope"));
    assert!(segment.text.contains("compat, derived metadata"));
    assert!(!segment.text.contains("CANARY-AGENTS"));

    // Omitted section via the reference mechanism.
    let slices = rustysec_skills::references::reference_slices(
        &[ssrf],
        "bypass",
        600,
        &["hunt-ssrf:bypass-techniques".to_string()],
    );
    assert_eq!(slices.len(), 1);
    assert!(slices[0].text.contains("DNS rebinding"));
    assert_eq!(slices[0].priority, 7);
}

#[test]
fn routing_precision_triage_payload_and_guided() {
    // DVWA live regression fixtures: triage + payload + irrelevant
    // network skill must not outrank the hunt playbook.
    let dir = tempfile::tempdir().unwrap();
    collection(dir.path());
    write(
        dir.path(),
        "core/recon-scope-triage/SKILL.md",
        "---\nname: recon-scope-triage\ndescription: Use at the START of any engagement on receiving an ASM recon OSINT dataset, before testing.\n---\n## Workflow\n\nTriage scope.\n",
    );
    write(
        dir.path(),
        "playbooks/payload-ssrf/SKILL.md",
        "---\nname: payload-ssrf\ndescription: SSRF payload library for internal targets and protocol abuse.\n---\n## Payloads\n\nInternal URLs.\n",
    );
    write(
        dir.path(),
        "optional/m365-entra-attack/SKILL.md",
        "---\nname: m365-entra-attack\ndescription: Use for M365 Entra credential attack and password spray scenarios.\n---\n## Methodology\n\nSpray.\n",
    );
    let index = scan_roots(&[compat_root(dir.path())], &tools()).unwrap();

    // Indonesian plan prompt, negated payload, IP:port present.
    let mut inp = input(
        "buat rencana pengujian SSRF yang aman dan ter-scope untuk DVWA di 127.0.0.1:8080. Jangan eksekusi payload, cukup rencana dan langkah validasi.",
    );
    inp.classification = "vuln-hunt".into();
    let d = route(&index, &inp);
    assert_eq!(
        d.selected.first().map(|s| s.as_str()),
        Some("hunt-ssrf"),
        "{:?}",
        d.candidates.iter().take(4).collect::<Vec<_>>()
    );
    assert!(!d.selected.contains(&"recon-scope-triage".to_string()));
    assert!(!d.selected.contains(&"payload-ssrf".to_string()));

    // Explicit payload request may load the payload skill.
    let mut inp = input("show payload list for SSRF internal targets");
    inp.classification = "vuln-hunt".into();
    let d = route(&index, &inp);
    assert!(
        d.selected.contains(&"payload-ssrf".to_string()),
        "{:?}",
        d.candidates.iter().take(4).collect::<Vec<_>>()
    );

    // Triage prompt still routes triage.
    let mut inp = input("triage this ASM dataset at the start of the engagement");
    inp.classification = "recon-scope".into();
    let d = route(&index, &inp);
    assert_eq!(
        d.selected.first().map(|s| s.as_str()),
        Some("recon-scope-triage"),
        "{:?}",
        d.candidates.iter().take(4).collect::<Vec<_>>()
    );

    // Guided synthesis prompt: no auto-routing at all.
    let mut inp = input(
        "Summarize the deterministic scanner results for the in-scope target 127.0.0.1 (steps: httpx_probe). Cite evidence IDs, disclose errors, blocked steps, and cache status.",
    );
    inp.classification = "recon-scope".into();
    inp.guided_synthesis = true;
    let d = route(&index, &inp);
    assert!(d.selected.is_empty(), "{:?}", d.selected);
}

#[test]
fn mixed_dir_native_stays_strict_and_foreign_without_optin_invalid() {
    let dir = tempfile::tempdir().unwrap();
    collection(dir.path());
    write(
        dir.path(),
        "source-code-security/hardcoded-secrets/SKILL.md",
        NATIVE,
    );
    // Native-shaped file (all required fields) with an unknown field
    // inside a compat dir: strict native path, invalid.
    write(
        dir.path(),
        "source-code-security/broken-native/SKILL.md",
        &NATIVE
            .replace("hardcoded-secrets", "broken-native")
            .replace("output_format:", "sources: github\noutput_format:"),
    );
    let index = scan_roots(&[compat_root(dir.path())], &tools()).unwrap();
    assert_eq!(
        index.get("hardcoded-secrets").unwrap().verdict,
        Verdict::Valid
    );
    assert_eq!(
        index.get("broken-native").unwrap().verdict,
        Verdict::Invalid
    );
    assert_eq!(index.get("hunt-ssrf").unwrap().verdict, Verdict::Compat);

    // Same foreign collection via a plain (non-compat) root: strict.
    let strict = SkillRoot {
        compat: false,
        ..compat_root(dir.path())
    };
    let index = scan_roots(&[strict], &tools()).unwrap();
    assert_eq!(index.get("hunt-ssrf").unwrap().verdict, Verdict::Invalid);
    assert_eq!(
        index.get("hardcoded-secrets").unwrap().verdict,
        Verdict::Valid
    );
}

#[test]
fn project_compat_dir_untrusted_until_trusted() {
    let dir = tempfile::tempdir().unwrap();
    collection(dir.path());
    let root = SkillRoot {
        source: Source::Project,
        trusted: false,
        ..compat_root(dir.path())
    };
    let index = scan_roots(&[root], &tools()).unwrap();
    assert!(
        index
            .entries
            .iter()
            .all(|e| e.verdict == Verdict::Untrusted)
    );
    assert!(index.entries.iter().all(|e| !e.is_routable(true)));
}

#[test]
fn export_native_writes_new_dir_and_refuses_source() {
    let dir = tempfile::tempdir().unwrap();
    collection(dir.path());
    let index = scan_roots(&[compat_root(dir.path())], &tools()).unwrap();
    let ssrf = index.get("hunt-ssrf").unwrap();
    // Inside the source collection: refused.
    assert!(rustysec_skills::compat::export_native(ssrf, &dir.path().join("exported")).is_err());
    let out = tempfile::tempdir().unwrap();
    let path = rustysec_skills::compat::export_native(ssrf, out.path()).unwrap();
    assert!(path.is_file());
    // Exported copy passes strict native validation.
    let strict = SkillRoot {
        path: out.path().to_path_buf(),
        source: Source::Flag,
        trusted: true,
        explicit: true,
        compat: false,
    };
    let index = scan_roots(&[strict], &tools()).unwrap();
    assert_eq!(index.get("hunt-ssrf").unwrap().verdict, Verdict::Valid);
    // Second export refuses to overwrite.
    assert!(rustysec_skills::compat::export_native(ssrf, out.path()).is_err());
    // Source untouched.
    assert_eq!(
        std::fs::read_to_string(dir.path().join("playbooks/hunt-ssrf/SKILL.md")).unwrap(),
        FOREIGN_SSRF
    );
}

#[test]
fn fallback_prompt_caps_top_twelve_metadata() {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..20 {
        write(
            dir.path(),
            &format!("playbooks/hunt-topic{i}/SKILL.md"),
            &format!(
                "---\nname: hunt-topic{i}\ndescription: Use when hunting topic{i} ssrf idor jwt graphql oauth saml flaws.\n---\n## Methodology\n\nBody {i}.\n"
            ),
        );
    }
    let index = scan_roots(&[compat_root(dir.path())], &tools()).unwrap();
    let decision = route(&index, &input("ssrf idor jwt graphql oauth saml"));
    let prompt = rustysec_skills::routing::fallback_prompt(&decision, &index, "task");
    let candidates = prompt.lines().filter(|l| l.starts_with("- hunt-")).count();
    assert_eq!(candidates, 12, "{prompt}");
    assert!(!prompt.contains("Body 1."), "metadata only");
}

/// Real-corpus test (DC-11): gated by RUSTYSEC_SKILL_CORPUS. Asserts
/// ≥180 compat, every default slice ≤1,200 est. tokens, routing
/// examples, and byte-identical source files (hashes before/after).
#[test]
fn corpus_compat() {
    let Ok(corpus) = std::env::var("RUSTYSEC_SKILL_CORPUS") else {
        return;
    };
    let root = PathBuf::from(corpus);
    let hash_all = |root: &Path| -> Vec<(String, String)> {
        let mut files = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.file_name().is_some_and(|n| n == "SKILL.md") {
                    let bytes = std::fs::read(&path).unwrap();
                    files.push((
                        path.display().to_string(),
                        rustysec_skills::sha256_hex(&bytes),
                    ));
                }
            }
        }
        files.sort();
        files
    };
    let before = hash_all(&root);
    assert!(before.len() >= 180, "corpus skills: {}", before.len());

    let started = std::time::Instant::now();
    let index = scan_roots(&[compat_root(&root)], &tools()).unwrap();
    let discovery_ms = started.elapsed().as_millis();
    let (_valid, compat, _unavailable, invalid, _untrusted, _shadowed) = index.counts();
    let started = std::time::Instant::now();
    let _cached = scan_roots(&[compat_root(&root)], &tools()).unwrap();
    let cached_ms = started.elapsed().as_millis();
    eprintln!(
        "corpus: {} found, {compat} compat, {invalid} invalid, discovery {discovery_ms} ms cold, {cached_ms} ms cached",
        index.entries.len()
    );
    assert!(compat >= 180, "compat={compat} invalid={invalid}");
    for entry in &index.entries {
        if entry.verdict == Verdict::Compat {
            let compat_info = entry.compat.as_ref().unwrap();
            assert!(
                compat_info.slice_est_tokens <= 1200,
                "{} slice {}",
                entry.name,
                compat_info.slice_est_tokens
            );
            let segment = load_skill_body_for(entry, "ssrf idor jwt").unwrap();
            assert!(
                segment.est_tokens <= 1200,
                "{} segment {}",
                entry.name,
                segment.est_tokens
            );
        }
    }
    let d = route(&index, &input("hunt SSRF on a cloud target"));
    assert_eq!(d.selected.first().map(|s| s.as_str()), Some("hunt-ssrf"));
    // Routing precision on the real corpus (DVWA live regression).
    let mut inp = input(
        "buat rencana pengujian SSRF yang aman dan ter-scope untuk DVWA di 127.0.0.1:8080. Jangan eksekusi payload, cukup rencana dan langkah validasi.",
    );
    inp.classification = "vuln-hunt".into();
    let d = route(&index, &inp);
    assert_eq!(
        d.selected.first().map(|s| s.as_str()),
        Some("hunt-ssrf"),
        "{:?}",
        d.candidates.iter().take(4).collect::<Vec<_>>()
    );
    assert!(!d.selected.contains(&"recon-scope-triage".to_string()));
    let mut inp = input("test IDOR in the API");
    inp.classification = "vuln-hunt".into();
    let d = route(&index, &inp);
    assert!(
        d.selected.contains(&"hunt-idor".to_string()),
        "{:?}",
        d.candidates.iter().take(4).collect::<Vec<_>>()
    );
    let mut inp = input("enumerate subdomains for the in-scope target");
    inp.classification = "recon-scope".into();
    let d = route(&index, &inp);
    assert!(
        d.selected
            .iter()
            .any(|n| n.contains("subdomain") || n.contains("recon")),
        "{:?}",
        d.candidates.iter().take(4).collect::<Vec<_>>()
    );
    assert!(!d.selected.contains(&"m365-entra-attack".to_string()));
    let d = route(&index, &input("write the report with CVSS scoring"));
    assert!(
        d.selected.iter().any(|n| n.contains("report")),
        "{:?}",
        d.candidates.iter().take(4).collect::<Vec<_>>()
    );
    let mut inp = input(
        "Summarize the deterministic scanner results for the in-scope target 127.0.0.1 (steps: httpx_probe). Cite evidence IDs, disclose errors, blocked steps, and cache status.",
    );
    inp.classification = "recon-scope".into();
    inp.guided_synthesis = true;
    let d = route(&index, &inp);
    assert!(d.selected.is_empty(), "guided: {:?}", d.selected);
    let d = route(&index, &input("what should I do next on a new program"));
    assert_eq!(
        d.selected.first().map(|s| s.as_str()),
        Some("bb-methodology")
    );
    assert_eq!(before, hash_all(&root), "corpus files must be unchanged");
}
