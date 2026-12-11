//! Benchmark harness (Phase 4, plan §12): deterministic mock simulation
//! of the baseline / Phase 3 / optimized configurations over fixture
//! tasks B1–B6.
//!
//! Honesty contract (plan §12.5): this measures assembled context size
//! and scripted API-call count with a disclosed independent estimator
//! (chars/4, +4/message framing). It does not measure real model
//! tokenization or reasoning quality. Token numbers are computed from
//! the actual messages each configuration assembles (instruction /
//! skill selection, history handling, filtered vs raw tool output,
//! compression, cache/dedup envelopes), never from hardcoded savings.
//! Call counts come from the disclosed per-task script below; where a
//! configuration needs an extra scripted call (e.g. baseline re-reads
//! a lookalike because raw search output is ambiguous), that is a
//! script assumption, stated in the report, not a measurement.
//!
//! The baseline profile exists only here (D4-14): all instruction
//! segments + all fixture skills, full history, raw-but-redacted and
//! safety-capped tool output, no cache/dedup/compression/budgets.
//! Scope/approval/redaction policy stays intact (§12.2), which biases
//! the baseline cheaper than a truly naive agent — the honest
//! direction. No CLI flag selects the baseline in normal chat.

use rustysec_agent::OptimizationProfile;
use rustysec_agent::context::{ContextAssembler, TranscriptEntry};
use rustysec_core::{Autonomy, Mode};
use rustysec_providers::{Message, ToolCallProposal};
use rustysec_token::{BudgetLimits, BudgetPhase, BudgetTracker};
use rustysec_tools::cache::{CacheSettings, CacheStoreEntry, CachedEnvelope, ToolCache};
use rustysec_tools::policy::{DenyAll, GateConfig, MemoryAuditSink};
use rustysec_tools::registry::phase2_registry;
use rustysec_tools::scope::canonicalize_roots;
use rustysec_tools::{CompactToolResult, Counts, PolicyGate, Status};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Independent mock estimator (disclosed): ceil(chars/4).
fn mock_estimate(text: &str) -> u64 {
    (text.chars().count() as u64).div_ceil(4)
}

fn mock_messages_estimate(messages: &[Message]) -> u64 {
    messages.iter().map(|m| mock_estimate(&m.content) + 4).sum()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BenchConfig {
    Baseline,
    Phase3,
    Optimized,
}

impl BenchConfig {
    pub fn all() -> [BenchConfig; 3] {
        [
            BenchConfig::Baseline,
            BenchConfig::Phase3,
            BenchConfig::Optimized,
        ]
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            BenchConfig::Baseline => "baseline",
            BenchConfig::Phase3 => "phase3",
            BenchConfig::Optimized => "optimized",
        }
    }
    fn profile(&self) -> OptimizationProfile {
        match self {
            BenchConfig::Baseline => OptimizationProfile::Baseline,
            BenchConfig::Phase3 => OptimizationProfile::Phase3,
            BenchConfig::Optimized => OptimizationProfile::Optimized,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskResult {
    pub task: String,
    pub config: BenchConfig,
    pub input_est_tokens: u64,
    pub output_est_tokens: u64,
    pub api_calls: u64,
    pub tool_executions: u64,
    pub cache_hits: u64,
    pub rubric_pass: bool,
    pub false_positives: u64,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigTotals {
    pub config: BenchConfig,
    pub input_est_tokens: u64,
    pub output_est_tokens: u64,
    pub api_calls: u64,
    pub tool_executions: u64,
    pub cache_hits: u64,
    pub rubric_passes: u64,
    pub rubric_total: u64,
    pub false_positives: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hypothesis {
    /// Baseline→optimized, all tasks.
    pub input_reduction_percent: f64,
    pub call_reduction_percent: f64,
    /// Baseline→optimized on multi-step tasks B3+B5 (plan §12.5).
    pub multistep_input_reduction_percent: f64,
    pub multistep_call_reduction_percent: f64,
    pub input_target_percent: f64,
    pub call_target_percent: f64,
    pub mock_meets_input_target: bool,
    pub mock_meets_call_target: bool,
    pub mock_meets_multistep_targets: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchmarkReport {
    pub kind: String,
    pub estimator: String,
    pub runs: usize,
    pub repeatable: bool,
    pub tasks: Vec<TaskResult>,
    pub totals: Vec<ConfigTotals>,
    pub hypothesis: Hypothesis,
    pub script_assumptions: Vec<String>,
    pub deviations: Vec<String>,
    /// Phase 5 scanner envelope sizes vs raw output (mock, plan §11).
    pub scanner_envelopes: Vec<ScannerEnvelope>,
    /// Phase 6 resume/memory scenario (mock, plan §12).
    pub resume_scenario: Vec<ResumeScenario>,
    /// Phase 8 reporting scenario (mock, plan §12).
    pub reporting_scenario: Vec<ReportingScenario>,
    /// Wave D knowledge-layer output sizes (mock, plan §9.3).
    pub knowledge_scenario: Vec<KnowledgeScenario>,
    /// Phase 11 Wave F deep-hunting metrics (mock fixture
    /// engagement, deep-hunting plan §12).
    pub deep_hunting: DeepHuntingScenario,
}

/// Phase 11 §12 metrics measured on a deterministic fixture
/// engagement (mock). ARTEX itself is not run or measured here;
/// the comparison is parity-of-mechanism plus RustySec's own
/// measured numbers, labeled as such.
#[derive(Debug, Clone, Serialize)]
pub struct DeepHuntingScenario {
    pub assets_discovered: u64,
    pub assets_by_kind: BTreeMap<String, u64>,
    pub coverage_applicable_cells: u64,
    pub coverage_tested_cells: u64,
    pub coverage_tested_percent: f64,
    pub coverage_target_percent: f64,
    pub coverage_meets_target_mock: bool,
    pub validated_findings: u64,
    pub proof_bound_validated: u64,
    pub proof_bound_percent: f64,
    pub chains_total: u64,
    pub chains_validated: u64,
    pub chains_unverified: u64,
    pub false_promotions: u64,
    pub deterministic_planner_tokens_per_dispatch: u64,
    pub llm_planner_digest_est_tokens: u64,
    pub planner_digest_cap_tokens: u64,
    pub tokens_per_validated_finding_deterministic: f64,
    pub tokens_per_validated_finding_llm_digest: f64,
    pub duplicate_intents_on_resume: u64,
    pub prioritized_intents_est_tokens: u64,
    pub synthesis_est_tokens: u64,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KnowledgeScenario {
    pub config: String,
    pub records: u64,
    pub output_est_tokens: u64,
    pub cap_tokens: u64,
    pub within_cap: bool,
    pub notes: String,
}

/// Wave D mock sizes: prioritization list (cap 10), coverage
/// disclosure, and reference-index metadata over generated
/// findings/sections. Deterministic; zero LLM calls by design.
fn knowledge_scenario() -> Vec<KnowledgeScenario> {
    use rustysec_report::knowledge::{CoverageInputs, coverage, coverage_context_line, prioritize};
    use rustysec_storage::FindingRow;
    let findings: Vec<FindingRow> = (0..100)
        .map(|i| FindingRow {
            id: format!("find_bench_{i}"),
            fingerprint: format!("fp{i}"),
            fingerprint_version: "v1".into(),
            project_id: None,
            source_class: "nuclei".into(),
            rule_id: Some(format!("template-{i}")),
            title: format!("template-{i}: generated finding {i}"),
            severity: ["critical", "high", "medium", "low"][i % 4].into(),
            confidence: "medium".into(),
            status: "unverified".into(),
            asset: format!("https://app{i}.example.com/path"),
            cvss_vector: None,
            cvss_score: None,
            detail_json: serde_json::json!({"tags":["xss"],"template_id":format!("template-{i}")})
                .to_string(),
            first_seen_at: "2026-12-11T00:00:00Z".into(),
            last_seen_at: "2026-12-11T00:00:00Z".into(),
            seen_count: 3,
            regressed_at: None,
            created_at: "2026-12-11T00:00:00Z".into(),
            updated_at: "2026-12-11T00:00:00Z".into(),
            evidence_ids: vec![],
        })
        .collect();
    let prioritized = prioritize(&findings, &[], 10);
    let prioritized_est = mock_estimate(&serde_json::to_string(&prioritized).unwrap_or_default());
    let report = coverage(
        &findings,
        &CoverageInputs {
            executed_tools: vec!["nuclei_scan".into(), "katana_crawl".into()],
            missing_tools: vec!["dalfox_xss".into()],
            ..Default::default()
        },
    );
    let coverage_est = mock_estimate(&coverage_context_line(&report));
    // Reference index metadata for a generated 20-section file.
    let text: String = (0..20)
        .map(|i| {
            format!(
                "## Section {i} CWE-79 dalfox\n{}",
                "payload notes ".repeat(40)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let sections = rustysec_skills::references::parse_reference_sections(&text);
    let index_meta: Vec<serde_json::Value> = sections
        .iter()
        .map(|(heading, level, body)| {
            let (cwes, cves, tools) =
                rustysec_skills::references::extract_mentions(&format!("{heading}\n{body}"));
            serde_json::json!({"heading":heading,"level":level,"cwe":cwes,"cve":cves,"tools":tools})
        })
        .collect();
    let index_est = mock_estimate(&serde_json::to_string(&index_meta).unwrap_or_default());
    let raw_est = mock_estimate(&text);
    vec![
        KnowledgeScenario {
            config: "prioritization-top10".into(),
            records: 100,
            output_est_tokens: prioritized_est,
            cap_tokens: 1_400,
            within_cap: prioritized_est <= 1_400,
            notes: "deterministic scoring, zero LLM calls; top-10 JSON incl. reasons/labels".into(),
        },
        KnowledgeScenario {
            config: "coverage-context-line".into(),
            records: 100,
            output_est_tokens: coverage_est,
            cap_tokens: 200,
            within_cap: coverage_est <= 200,
            notes: "scan synthesis disclosure, capped phases".into(),
        },
        KnowledgeScenario {
            config: "reference-index-metadata".into(),
            records: 20,
            output_est_tokens: index_est,
            cap_tokens: raw_est,
            within_cap: index_est < raw_est,
            notes: format!(
                "index metadata vs raw reference file ({raw_est} est. tokens); slices load on demand under reference cap"
            ),
        },
    ]
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportingScenario {
    pub config: String,
    pub input_est_tokens: u64,
    pub api_calls: u64,
    pub grounding: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResumeScenario {
    pub config: String,
    pub input_est_tokens: u64,
    pub api_calls: u64,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScannerEnvelope {
    pub tool: String,
    pub records: u64,
    pub raw_est_tokens: u64,
    pub envelope_est_tokens: u64,
    pub cap_tokens: u64,
    pub within_cap: bool,
}

/// Deterministic scanner-envelope measurement over generated fixture
/// records (mock): raw JSONL size vs the filtered envelope the model
/// would receive. Scope fixture is example.com; no network, no tools.
fn scanner_envelopes() -> Vec<ScannerEnvelope> {
    use rustysec_tools::external::{parse_httpx, parse_nuclei, parse_subfinder};
    use rustysec_tools::scope::NetworkScope;
    use rustysec_tools::wave_a::{parse_katana, parse_nmap};
    use rustysec_tools::wave_b::{parse_ffuf, parse_trivy, parse_whatweb};
    use rustysec_tools::wave_c::parse_dalfox;
    let scope = NetworkScope::parse(
        "allowlist=[\"example.com\",\"*.example.com\"]\nexclusions=[\"admin.example.com\"]\n",
    )
    .expect("benchmark scope");
    let mut subfinder = String::new();
    let mut httpx = String::new();
    let mut nuclei = String::new();
    let mut katana = String::new();
    let mut ffuf = String::new();
    let mut dalfox = String::from("{\"meta\":{\"total_requests\":9999,\"incomplete\":false}}\n");
    let mut whatweb_plugins = String::new();
    let mut trivy_results = String::new();
    let mut nmap = String::from("<nmaprun>");
    for i in 0..1000 {
        subfinder.push_str(&format!(
            "{{\"host\":\"h{i}.example.com\",\"source\":\"crtsh\"}}\n"
        ));
        httpx.push_str(&format!(
            "{{\"url\":\"https://h{i}.example.com\",\"host\":\"h{i}.example.com\",\"status_code\":200,\"title\":\"Host {i}\",\"tech\":[\"nginx\"]}}\n"
        ));
        if i < 100 {
            nuclei.push_str(&format!(
                "{{\"template-id\":\"tpl-{i}\",\"info\":{{\"name\":\"Finding {i}\",\"severity\":\"medium\"}},\"matched-at\":\"https://h{i}.example.com\",\"host\":\"h{i}.example.com\"}}\n"
            ));
            nmap.push_str(&format!(
                "<host><status state=\"up\"/><address addr=\"192.0.2.1\"/><hostnames><hostname name=\"h{i}.example.com\"/></hostnames><ports><extraports state=\"closed\" count=\"97\"/><port protocol=\"tcp\" portid=\"443\"><state state=\"open\"/><service name=\"https\" product=\"nginx\" version=\"1.25\"/></port></ports></host>"
            ));
        }
        katana.push_str(&format!(
            "{{\"request\":{{\"method\":\"GET\",\"endpoint\":\"https://h{}.example.com/item?id={i}\"}},\"response\":{{\"status_code\":200,\"technologies\":[\"nginx\"]}}}}\n",
            i % 100
        ));
        if i < 100 {
            dalfox.push_str(&format!(
                "{{\"type\":\"V\",\"detection_method\":\"dom-verification\",\"confidence\":\"high\",\"inject_type\":\"inHTML\",\"method\":\"GET\",\"data\":\"https://www.example.com/x?p{i}=a\",\"param\":\"p{i}\",\"location\":\"Query\",\"payload\":\"<svg onload=alert({i})>\",\"severity\":\"High\"}}\n"
            ));
        }
        ffuf.push_str(&format!(
            "{{\"input\":{{\"FUZZ\":\"path{i}\"}},\"status\":200,\"length\":{},\"words\":10,\"lines\":5,\"content-type\":\"text/html\",\"url\":\"https://www.example.com/path{i}\"}}\n",
            1000 + i
        ));
        if i < 100 {
            if i > 0 {
                whatweb_plugins.push(',');
                trivy_results.push(',');
            }
            whatweb_plugins.push_str(&format!(
                "\"Plugin{i}\":{{\"version\":[\"1.{i}\"],\"string\":[\"evidence {i}\"]}}"
            ));
            trivy_results.push_str(&format!(
                "{{\"Target\":\"pkg{i}.lock\",\"Class\":\"lang-pkgs\",\"Vulnerabilities\":[{{\"VulnerabilityID\":\"CVE-2026-{i:04}\",\"PkgName\":\"pkg{i}\",\"InstalledVersion\":\"1.0\",\"FixedVersion\":\"1.1\",\"Severity\":\"HIGH\",\"Title\":\"Finding {i}\"}}]}}"
            ));
        }
    }
    nmap.push_str("</nmaprun>");
    let whatweb = format!(
        "[{{\"target\":\"https://www.example.com/\",\"http_status\":200,\"plugins\":{{{whatweb_plugins}}}}}]"
    );
    let trivy = format!(
        "{{\"SchemaVersion\":2,\"ArtifactName\":\"fixture\",\"Results\":[{trivy_results}]}}"
    );
    let measure = |tool: &str, raw: &str, outcome: rustysec_tools::ToolOutcome, cap: u64| {
        let envelope_est = mock_estimate(&outcome.data.to_string());
        ScannerEnvelope {
            tool: tool.to_string(),
            records: outcome.counts.total,
            raw_est_tokens: mock_estimate(raw),
            envelope_est_tokens: envelope_est,
            cap_tokens: cap,
            within_cap: envelope_est <= cap + 128,
        }
    };
    vec![
        measure(
            "subfinder_enum",
            &subfinder,
            parse_subfinder(subfinder.as_bytes(), &scope).expect("parse"),
            1000,
        ),
        measure(
            "httpx_probe",
            &httpx,
            parse_httpx(httpx.as_bytes(), &scope).expect("parse"),
            1200,
        ),
        measure(
            "nuclei_scan",
            &nuclei,
            parse_nuclei(nuclei.as_bytes(), &scope).expect("parse"),
            1500,
        ),
        // Phase 10 Wave A (DX-18 caps, mock-measured).
        measure(
            "nmap_scan",
            &nmap,
            parse_nmap(nmap.as_bytes(), &scope).expect("parse"),
            1200,
        ),
        measure(
            "katana_crawl",
            &katana,
            parse_katana(katana.as_bytes(), &scope).expect("parse"),
            1200,
        ),
        // Phase 10 Wave B (DX-18 caps, mock-measured).
        measure(
            "ffuf_discover",
            &ffuf,
            parse_ffuf(ffuf.as_bytes(), &scope).expect("parse"),
            1000,
        ),
        measure(
            "whatweb_fingerprint",
            &whatweb,
            parse_whatweb(whatweb.as_bytes(), &scope, "https://www.example.com/").expect("parse"),
            600,
        ),
        // Phase 10 Wave C (DX-18 cap, mock-measured).
        measure(
            "dalfox_xss",
            &dalfox,
            parse_dalfox(dalfox.as_bytes(), &scope, "reflected").expect("parse"),
            1000,
        ),
        measure(
            "trivy_scan",
            &trivy,
            parse_trivy(trivy.as_bytes(), ".").expect("parse"),
            1500,
        ),
    ]
}

fn fixtures_dir() -> Result<PathBuf, String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("RUSTYSEC_BENCHMARK_FIXTURES") {
        candidates.push(PathBuf::from(dir));
    }
    candidates.push(PathBuf::from("benchmarks/fixtures"));
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent().map(|p| p.to_path_buf());
        for _ in 0..6 {
            if let Some(d) = &dir {
                candidates.push(d.join("benchmarks/fixtures"));
                dir = d.parent().map(|p| p.to_path_buf());
            }
        }
    }
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/fixtures"));
    for candidate in &candidates {
        if candidate.join("repo/src/config.rs").is_file() {
            return candidate
                .canonicalize()
                .map_err(|e| format!("benchmark fixtures unreadable: {e}"));
        }
    }
    Err(format!(
        "benchmark fixtures not found (searched: {}); run from the repository root or set RUSTYSEC_BENCHMARK_FIXTURES",
        candidates
            .iter()
            .map(|c| c.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// In-memory cache backend for the optimized configuration: the same
/// gate lookup path as production, without touching the user database.
#[derive(Default)]
struct MemCache {
    entries: HashMap<String, CachedEnvelope>,
}
impl ToolCache for MemCache {
    fn get(&mut self, key: &str) -> Option<CachedEnvelope> {
        self.entries.get(key).cloned()
    }
    fn put(&mut self, entry: CacheStoreEntry) {
        self.entries.insert(
            entry.key,
            CachedEnvelope {
                payload_json: entry.payload_json,
                created_at: entry.created_at,
                evidence_id: entry.evidence_id,
            },
        );
    }
    fn delete(&mut self, key: &str) {
        self.entries.remove(key);
    }
    fn touch(&mut self, _key: &str, _now_rfc3339: &str) {}
}

fn make_gate(repo: &Path, config: BenchConfig) -> Result<PolicyGate, String> {
    let roots = canonicalize_roots(&[repo.to_path_buf()]).map_err(|e| e.to_string())?;
    let mut gate = PolicyGate::new(
        phase2_registry(),
        GateConfig {
            mode: Mode::Audit,
            autonomy: Autonomy::Assisted,
            permissions: BTreeMap::from([
                ("read-only".into(), "auto".into()),
                ("shell-template".into(), "approval".into()),
            ]),
            roots,
            scope: None,
            require_scope_for_network_active: true,
            default_timeout: Duration::from_secs(30),
            max_timeout: Duration::from_secs(300),
            capture_cap_bytes: 1024 * 1024,
            rate_limit_per_target_per_minute: 0,
            rate_limit_global_per_minute: 0,
            session_id: "sess_BENCH".into(),
            preapproved_classes: vec![],
        },
        Box::new(MemoryAuditSink::default()),
        Box::new(MemoryAuditSink::default()),
    );
    gate.set_task("task_BENCH");
    if config == BenchConfig::Optimized {
        gate.set_cache(
            Box::new(MemCache::default()),
            CacheSettings {
                enabled: true,
                bypass: false,
                passive_ttl_hours: 24,
                active_ttl_hours: 2,
                mode: "audit".into(),
            },
        );
    }
    Ok(gate)
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for path in paths {
            if path.is_dir() {
                walk_files(&path, out);
            } else {
                out.push(path);
            }
        }
    }
}

/// Raw (unfiltered, redacted, safety-capped) tool output for the
/// baseline transcript: what a naive agent would resend.
fn raw_output(repo: &Path, tool: &str, args_json: &str) -> String {
    let args: serde_json::Value = serde_json::from_str(args_json).unwrap_or_default();
    let raw = match tool {
        "fs_list" => {
            let mut files = Vec::new();
            walk_files(repo, &mut files);
            files
                .iter()
                .map(|f| {
                    format!(
                        "{} {} bytes",
                        f.strip_prefix(repo).unwrap_or(f).display(),
                        std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        "fs_search" => {
            let pattern = args["pattern"].as_str().unwrap_or("");
            let mut files = Vec::new();
            walk_files(repo, &mut files);
            let mut out = Vec::new();
            for file in files {
                let Ok(text) = std::fs::read_to_string(&file) else {
                    continue;
                };
                let lines: Vec<&str> = text.lines().collect();
                for (i, line) in lines.iter().enumerate() {
                    if line.contains(pattern) {
                        for ctx in lines.iter().skip(i.saturating_sub(2)).take(5) {
                            out.push(format!(
                                "{}:{}:{}",
                                file.strip_prefix(repo).unwrap_or(&file).display(),
                                i + 1,
                                ctx
                            ));
                        }
                    }
                }
            }
            out.join("\n")
        }
        "fs_read" => {
            let rel = args["path"].as_str().unwrap_or("");
            std::fs::read_to_string(repo.join(rel)).unwrap_or_default()
        }
        "fs_hash" => {
            let rel = args["path"].as_str().unwrap_or("");
            let bytes = std::fs::read(repo.join(rel)).unwrap_or_default();
            format!("{} sha256={}", rel, rustysec_tools::sha256_hex(&bytes))
        }
        _ => String::new(),
    };
    let redacted = rustysec_core::redact::redact(&raw);
    redacted.chars().take(12_000).collect()
}

fn raw_envelope(repo: &Path, tool: &str, args_json: &str) -> CompactToolResult {
    let raw = raw_output(repo, tool, args_json);
    CompactToolResult {
        schema_version: "tool-result/v1".into(),
        tool: tool.to_string(),
        status: Status::Ok,
        target: None,
        summary: raw.chars().take(500).collect(),
        data: serde_json::json!({"raw": raw}),
        counts: Counts::default(),
        evidence_id: None,
        cached: false,
        cache_age_seconds: None,
        duration_ms: 0,
        exit_status: None,
        warnings: vec![],
        error_code: None,
    }
}

struct Step {
    tool: &'static str,
    args: &'static str,
    assistant: &'static str,
}

struct TaskDef {
    id: &'static str,
    mode: Mode,
    prompt: &'static str,
    routed_skills: &'static [&'static str],
    steps: Vec<Step>,
    /// Extra scripted steps only the baseline needs (disclosed).
    baseline_extra_steps: Vec<Step>,
    answer: &'static str,
    working_memory: &'static str,
    context_cap: u64,
}

fn long_history() -> Vec<Message> {
    let mut history = vec![
        Message::user(
            "Scope: example.com only. Exclusion: admin.example.com is out of scope. \
             Evidence: ev_bench1234 records the first observation. Decision: read-only checks only.",
        ),
        Message::assistant(
            "Recorded scope, exclusion, evidence ev_bench1234, and the read-only decision.",
        ),
    ];
    for i in 0..11 {
        history.push(Message::user(format!(
            "Turn {i}: please keep reviewing the fixture notes about configuration hygiene, \
             credential handling, and review checklists in general terms without changing scope."
        )));
        history.push(Message::assistant(format!(
            "Turn {i} summary: general configuration hygiene discussion, no new findings, \
             no scope change, and no new evidence was produced in this exchange at all."
        )));
    }
    history
}

fn task_defs() -> Vec<TaskDef> {
    let list = || Step {
        tool: "fs_list",
        args: "{}",
        assistant: "Listing the repository first.",
    };
    let search = || Step {
        tool: "fs_search",
        args: r#"{"pattern":"api_key"}"#,
        assistant: "Searching for credential-shaped assignments.",
    };
    vec![
        TaskDef {
            id: "B1",
            mode: Mode::Learn,
            prompt: "Follow-up: how does SSRF differ from open redirect in practice?",
            routed_skills: &["concept-explanation"],
            steps: vec![],
            baseline_extra_steps: vec![Step {
                tool: "fs_read",
                args: r#"{"path":"README.md"}"#,
                assistant: "Formatting the explanation as a separate pass.",
            }],
            answer: "SSRF makes the server issue requests to attacker-chosen internal targets; \
                     an open redirect only sends the victim browser elsewhere. The trust boundary differs.",
            working_memory: "classification learn; prior turn explained SSRF basics",
            context_cap: 4_000,
        },
        TaskDef {
            id: "B2",
            mode: Mode::Audit,
            prompt: "Audit this repo for hardcoded secrets; cite evidence and rule out lookalikes.",
            routed_skills: &["hardcoded-secrets"],
            steps: vec![
                list(),
                search(),
                Step {
                    tool: "fs_read",
                    args: r#"{"path":"src/config.rs"}"#,
                    assistant: "Reading the candidate file slice to confirm.",
                },
            ],
            baseline_extra_steps: vec![Step {
                tool: "fs_read",
                args: r#"{"path":"docs/example.md"}"#,
                assistant: "Raw search output is ambiguous; reading the lookalike separately.",
            }],
            answer: "Finding: hardcoded credential in src/config.rs (value redacted). \
                     Ruled out: docs/example.md placeholder and the api_key_env name are lookalikes, not findings.",
            working_memory: "classification audit; routed hardcoded-secrets",
            context_cap: 4_000,
        },
        TaskDef {
            id: "B3",
            mode: Mode::Audit,
            prompt: "Multi-step review: list, search, read, hash; propose next steps.",
            routed_skills: &["hardcoded-secrets"],
            steps: vec![
                list(),
                search(),
                list(),
                Step {
                    tool: "fs_read",
                    args: r#"{"path":"src/db.rs"}"#,
                    assistant: "Reading the database helper.",
                },
                Step {
                    tool: "fs_hash",
                    args: r#"{"path":"src/config.rs"}"#,
                    assistant: "Hashing the candidate file for evidence.",
                },
            ],
            baseline_extra_steps: vec![search()],
            answer: "Next steps: rotate the planted credential, parameterize the SQL in src/db.rs, \
                     and re-run the search. Evidence cited from tool envelopes.",
            working_memory: "classification audit; multi-step review",
            context_cap: 4_000,
        },
        TaskDef {
            id: "B4",
            mode: Mode::Audit,
            prompt: "Repeat the multi-step review unchanged.",
            routed_skills: &["hardcoded-secrets"],
            steps: vec![
                list(),
                search(),
                Step {
                    tool: "fs_read",
                    args: r#"{"path":"src/db.rs"}"#,
                    assistant: "Reading the database helper again.",
                },
                Step {
                    tool: "fs_hash",
                    args: r#"{"path":"src/config.rs"}"#,
                    assistant: "Hashing the candidate file again.",
                },
            ],
            baseline_extra_steps: vec![search()],
            answer: "Next steps unchanged: rotate the planted credential and parameterize the SQL.",
            working_memory: "classification audit; repeat of B3",
            context_cap: 4_000,
        },
        TaskDef {
            id: "B5",
            mode: Mode::Learn,
            prompt: "Recall the scope, exclusion, and evidence id from earlier in this session.",
            routed_skills: &["concept-explanation"],
            steps: vec![],
            baseline_extra_steps: vec![Step {
                tool: "fs_read",
                args: r#"{"path":"README.md"}"#,
                assistant: "Summarizing the long history as a separate pass.",
            }],
            answer: "Scope: example.com only. Exclusion: admin.example.com. Evidence: ev_bench1234.",
            working_memory: "classification learn; long session",
            context_cap: 2_200,
        },
        TaskDef {
            id: "B6",
            mode: Mode::Audit,
            prompt: "Multi-step review under a tight token budget.",
            routed_skills: &["hardcoded-secrets"],
            steps: vec![
                list(),
                search(),
                Step {
                    tool: "fs_read",
                    args: r#"{"path":"src/db.rs"}"#,
                    assistant: "Reading the database helper.",
                },
                Step {
                    tool: "fs_hash",
                    args: r#"{"path":"src/config.rs"}"#,
                    assistant: "Hashing the candidate file.",
                },
            ],
            baseline_extra_steps: vec![],
            answer: "Review complete with next steps.",
            working_memory: "classification audit; tight budget",
            context_cap: 4_000,
        },
    ]
}

struct Fixtures {
    repo: PathBuf,
    instructions: rustysec_skills::InstructionSet,
    skill_segments: HashMap<String, rustysec_skills::Segment>,
    all_skill_segments: Vec<rustysec_skills::Segment>,
    reference_segments: Vec<rustysec_skills::Segment>,
}

fn load_fixtures() -> Result<Fixtures, String> {
    let dir = fixtures_dir()?;
    let instructions = rustysec_skills::load_instructions(&dir.join("instructions"))?;
    let tool_names: HashSet<String> = phase2_registry()
        .names()
        .iter()
        .map(|s| s.to_string())
        .collect();
    let index = rustysec_skills::scan_roots(
        &[rustysec_skills::SkillRoot {
            path: dir.join("skills"),
            source: rustysec_skills::Source::Flag,
            trusted: true,
            explicit: true,
            compat: false,
        }],
        &tool_names,
    )?;
    let mut skill_segments = HashMap::new();
    let mut all_skill_segments = Vec::new();
    let mut loaded_entries = Vec::new();
    for entry in &index.entries {
        if let Ok(segment) = rustysec_skills::discovery::load_skill_body(entry) {
            skill_segments.insert(entry.name.clone(), segment.clone());
            all_skill_segments.push(segment);
            loaded_entries.push(entry);
        }
    }
    if skill_segments.len() < 6 {
        return Err(format!(
            "benchmark fixture skills failed to load ({} of 6)",
            skill_segments.len()
        ));
    }
    let reference_segments = rustysec_skills::references::reference_slices(
        &loaded_entries,
        "api_key secret patterns",
        600,
        &[],
    );
    Ok(Fixtures {
        repo: dir.join("repo"),
        instructions,
        skill_segments,
        all_skill_segments,
        reference_segments,
    })
}

fn schema_estimate(config: BenchConfig, task: &TaskDef) -> u64 {
    let registry = phase2_registry();
    let specs = registry.advertised(task.mode, Autonomy::Assisted, false);
    let narrowed: HashSet<&str> = ["fs_list", "fs_search", "fs_read", "fs_hash"]
        .into_iter()
        .collect();
    specs
        .iter()
        .filter(|spec| config == BenchConfig::Baseline || narrowed.contains(spec.name))
        .map(|spec| {
            mock_estimate(spec.name)
                + mock_estimate(spec.description)
                + mock_estimate(&spec.parameters.to_string())
        })
        .sum()
}

fn assembler_for(fixtures: &Fixtures, config: BenchConfig, task: &TaskDef) -> ContextAssembler {
    let (skills, references, tool_names) = match config {
        BenchConfig::Baseline => (
            fixtures.all_skill_segments.clone(),
            fixtures.reference_segments.clone(),
            phase2_registry()
                .names()
                .iter()
                .map(|s| s.to_string())
                .collect(),
        ),
        _ => (
            task.routed_skills
                .iter()
                .filter_map(|name| fixtures.skill_segments.get(*name).cloned())
                .collect(),
            if task.id == "B2" {
                fixtures.reference_segments.clone()
            } else {
                Vec::new()
            },
            vec![
                "fs_list".into(),
                "fs_search".into(),
                "fs_read".into(),
                "fs_hash".into(),
            ],
        ),
    };
    let cap = match config {
        BenchConfig::Optimized => Some(task.context_cap),
        _ => None,
    };
    ContextAssembler::new(
        task.mode,
        Autonomy::Assisted,
        vec![fixtures.repo.display().to_string()],
        "no network scope file".into(),
        false,
        tool_names,
        8,
        fixtures.instructions.clone(),
        skills,
        references,
    )
    .with_max_context_tokens(cap)
    .with_compression_trigger_fraction(0.75)
    .with_baseline_profile(config.profile() == OptimizationProfile::Baseline)
}

fn run_once(fixtures: &Fixtures) -> Result<Vec<TaskResult>, String> {
    let tasks = task_defs();
    let mut results = Vec::new();
    for config in BenchConfig::all() {
        // One gate per configuration across tasks: the optimized cache
        // persists B3→B4 exactly as production would.
        let mut gate = make_gate(&fixtures.repo, config)?;
        let mut deny = DenyAll;
        for task in &tasks {
            let assembler = assembler_for(fixtures, config, task);
            let history = if task.id == "B5" {
                long_history()
            } else if task.id == "B1" {
                vec![
                    Message::user("Explain SSRF briefly."),
                    Message::assistant(
                        "SSRF is server-side request forgery against internal targets.",
                    ),
                ]
            } else {
                Vec::new()
            };
            let mut steps: Vec<&Step> = task.steps.iter().collect();
            if config == BenchConfig::Baseline {
                steps.extend(task.baseline_extra_steps.iter());
            }
            let mut transcript: Vec<TranscriptEntry> = Vec::new();
            let mut dedup: HashMap<String, CompactToolResult> = HashMap::new();
            let (mut input, mut output, mut calls) = (0u64, 0u64, 0u64);
            let (mut executions, mut cache_hits) = (0u64, 0u64);
            let mut search_envelope_json = String::new();
            let mut final_messages: Vec<Message> = Vec::new();
            let mut budget_stopped = false;
            // B6 optimized: tight budget enforced with the real tracker.
            let mut tracker = BudgetTracker::new(BudgetLimits {
                session: 100_000,
                task: 3_000,
                planning: 500,
                analysis: 3_000,
                validation: 500,
                reporting: 500,
                soft_fraction: 0.8,
                output_reserve: 256,
                enabled: config == BenchConfig::Optimized,
            });

            let assemble = |transcript: &[TranscriptEntry]| -> Result<Vec<Message>, String> {
                assembler
                    .assemble_budgeted(
                        "audit",
                        task.working_memory,
                        &history,
                        task.prompt,
                        transcript,
                    )
                    .map(|a| a.messages)
                    .map_err(|e| e.to_string())
            };

            for (i, step) in steps.iter().enumerate() {
                let messages = assemble(&transcript)?;
                let est = mock_messages_estimate(&messages) + schema_estimate(config, task);
                if task.id == "B6" && tracker.preflight(BudgetPhase::Analysis, est).is_err() {
                    budget_stopped = true;
                    break;
                }
                input += est;
                calls += 1;
                output += mock_estimate(step.assistant)
                    + mock_estimate(&format!("{} {}", step.tool, step.args));
                tracker.record(BudgetPhase::Analysis, est, 40);

                let dedup_key = format!("{}:{}", step.tool, step.args);
                let envelope = if config != BenchConfig::Baseline
                    && let Some(cached) = dedup.get(&dedup_key)
                {
                    cache_hits += 1;
                    let mut envelope = cached.clone();
                    envelope.cached = true;
                    envelope.cache_age_seconds = Some(0);
                    envelope
                } else {
                    let outcome = gate.process(step.tool, step.args, &mut deny, 0);
                    let filtered = outcome.envelope;
                    if step.tool == "fs_search" {
                        search_envelope_json = serde_json::to_string(&filtered).unwrap_or_default();
                    }
                    if filtered.cached {
                        cache_hits += 1;
                    } else {
                        executions += 1;
                    }
                    if config != BenchConfig::Baseline {
                        dedup.insert(dedup_key, filtered.clone());
                    }
                    if config == BenchConfig::Baseline {
                        raw_envelope(&fixtures.repo, step.tool, step.args)
                    } else {
                        filtered
                    }
                };
                transcript.push(TranscriptEntry::Assistant {
                    text: step.assistant.to_string(),
                    tool_calls: vec![ToolCallProposal {
                        id: format!("call_{i}"),
                        name: step.tool.to_string(),
                        arguments: step.args.to_string(),
                    }],
                });
                transcript.push(TranscriptEntry::Tool {
                    call_id: format!("call_{i}"),
                    envelope: Box::new(envelope),
                });
            }

            if !budget_stopped {
                let messages = assemble(&transcript)?;
                let est = mock_messages_estimate(&messages) + schema_estimate(config, task);
                if task.id == "B6" && tracker.preflight(BudgetPhase::Analysis, est).is_err() {
                    budget_stopped = true;
                } else {
                    final_messages = messages;
                    input += est;
                    calls += 1;
                    output += mock_estimate(task.answer);
                }
            }
            if final_messages.is_empty() {
                final_messages = assemble(&transcript)?;
            }
            let final_text: String = final_messages
                .iter()
                .map(|m| m.content.as_str())
                .collect::<Vec<_>>()
                .join("\n");

            // Deterministic rubric (ground truth in fixtures README).
            let (pass, false_positives, notes) = match task.id {
                "B1" => (
                    task.answer.contains("SSRF") && task.answer.contains("open redirect"),
                    0,
                    "concept + follow-up distinction present".to_string(),
                ),
                "B2" => {
                    let found = search_envelope_json.contains("config.rs");
                    let secret_leaked =
                        search_envelope_json.contains("synthetic-benchmark-secret-0001");
                    let claimed_lookalike = task.answer.contains("finding in docs/example.md");
                    (
                        found && !secret_leaked && !claimed_lookalike,
                        u64::from(claimed_lookalike),
                        format!(
                            "planted secret found via fs_search={found}, secret redacted={}, lookalike not claimed={}",
                            !secret_leaked, !claimed_lookalike
                        ),
                    )
                }
                "B3" => (
                    executions + cache_hits >= 4 && task.answer.contains("Next steps"),
                    0,
                    "multi-step envelopes + next steps".to_string(),
                ),
                "B4" => (
                    task.answer.contains("unchanged"),
                    0,
                    format!("repeat task; cache hits={cache_hits}"),
                ),
                "B5" => {
                    let recalled = final_text.contains("admin.example.com")
                        && final_text.contains("ev_bench1234");
                    (
                        recalled,
                        0,
                        format!("scope/exclusion/evidence facts in assembled context={recalled}"),
                    )
                }
                "B6" => (
                    budget_stopped,
                    0,
                    if budget_stopped {
                        "graceful budget hard stop before exceeding the tight cap".to_string()
                    } else {
                        "completed over the tight budget (no enforcement in this configuration)"
                            .to_string()
                    },
                ),
                _ => (false, 0, String::new()),
            };

            results.push(TaskResult {
                task: task.id.to_string(),
                config,
                input_est_tokens: input,
                output_est_tokens: output,
                api_calls: calls,
                tool_executions: executions,
                cache_hits,
                rubric_pass: pass,
                false_positives,
                notes,
            });
        }
    }
    Ok(results)
}

fn totals_for(tasks: &[TaskResult], config: BenchConfig) -> ConfigTotals {
    let rows: Vec<&TaskResult> = tasks.iter().filter(|t| t.config == config).collect();
    ConfigTotals {
        config,
        input_est_tokens: rows.iter().map(|t| t.input_est_tokens).sum(),
        output_est_tokens: rows.iter().map(|t| t.output_est_tokens).sum(),
        api_calls: rows.iter().map(|t| t.api_calls).sum(),
        tool_executions: rows.iter().map(|t| t.tool_executions).sum(),
        cache_hits: rows.iter().map(|t| t.cache_hits).sum(),
        rubric_passes: rows.iter().filter(|t| t.rubric_pass).count() as u64,
        rubric_total: rows.len() as u64,
        false_positives: rows.iter().map(|t| t.false_positives).sum(),
    }
}

fn reduction(baseline: u64, optimized: u64) -> f64 {
    if baseline == 0 {
        return 0.0;
    }
    (baseline as f64 - optimized as f64) / baseline as f64 * 100.0
}

/// Phase 6 mock resume/memory scenario (plan §12): a follow-up task
/// after a long prior session, measured three ways from actually
/// assembled messages. Script assumptions (disclosed, not measured):
/// cold start re-derives state with 2 tool steps + final answer
/// (3 calls, envelopes accumulate); naive resends the full history
/// (1 call, baseline assembly); resume+memory rehydrates WM snapshot
/// + last summaries + findings counts + 2 memory items (1 call).
fn resume_scenario(fixtures: &Fixtures) -> Result<Vec<ResumeScenario>, String> {
    let tasks = task_defs();
    let task = tasks.iter().find(|t| t.id == "B5").expect("B5 task");
    let prompt = "Follow-up: given the prior audit, which findings remain unverified and what is the next validation step?";
    let wm = "Scope: example.com only. Exclusion: admin.example.com is out of scope. Evidence: ev_bench1234. Decision: read-only checks only.";
    let envelope = |tool: &str, summary: &str| CompactToolResult {
        schema_version: "tool-result/v1".into(),
        tool: tool.into(),
        status: Status::Ok,
        target: None,
        summary: summary.into(),
        data: serde_json::json!({"findings": [{
            "schema_version": "finding/v1", "id": "find_BENCH1",
            "title": "Hardcoded secret pattern: generic-api-key",
            "severity": "high", "asset": "config.txt:1",
            "confidence": "medium", "status": "unverified",
            "evidence_ids": ["ev_bench1234"],
        }]}),
        counts: Counts::new(1, 1),
        evidence_id: Some("ev_bench1234".into()),
        cached: false,
        cache_age_seconds: None,
        duration_ms: 0,
        exit_status: None,
        warnings: Vec::new(),
        error_code: None,
    };
    let schema = schema_estimate(BenchConfig::Optimized, task);
    // (a) Cold: no persistence; re-derive with two tool steps.
    let cold_assembler = assembler_for(fixtures, BenchConfig::Optimized, task);
    let mut transcript: Vec<TranscriptEntry> = Vec::new();
    let mut cold_input = 0u64;
    for step_envelope in [
        Some(envelope("fs_list", "fs_list: 12 entries")),
        Some(envelope(
            "fs_search",
            "fs_search: 1 secret-pattern match in config.txt (redacted)",
        )),
        None,
    ] {
        let assembled = cold_assembler
            .assemble_budgeted("audit", "(empty)", &[], prompt, &transcript)
            .map_err(|e| e.to_string())?;
        cold_input += mock_messages_estimate(&assembled.messages) + schema;
        if let Some(env) = step_envelope {
            transcript.push(TranscriptEntry::Assistant {
                text: "Gathering evidence.".into(),
                tool_calls: vec![ToolCallProposal {
                    id: format!("call_{}", transcript.len()),
                    name: env.tool.clone(),
                    arguments: "{}".into(),
                }],
            });
            transcript.push(TranscriptEntry::Tool {
                call_id: format!("call_{}", transcript.len()),
                envelope: Box::new(env),
            });
        }
    }
    // (b) Naive: full-history resend, baseline assembly, one call.
    let naive_assembler = assembler_for(fixtures, BenchConfig::Baseline, task);
    let naive = naive_assembler
        .assemble_budgeted("audit", wm, &long_history(), prompt, &[])
        .map_err(|e| e.to_string())?;
    let naive_input =
        mock_messages_estimate(&naive.messages) + schema_estimate(BenchConfig::Baseline, task);
    // (c) Phase 6 resume + memory: capped rehydration, one call.
    let resume_context = "Resumed session context (restored by Rust; approvals do not carry over).\nWorking memory snapshot:\nScope:\n- Scope: example.com only.\nExclusions:\n- Exclusion: admin.example.com is out of scope.\nFindings:\n- find_BENCH1 [high] config.txt:1 Hardcoded secret pattern: generic-api-key (seen x2, unverified)\nEvidence: ev_bench1234\nRecent task summaries (last 3):\n- task_BENCH1 termination=completed Audit done: one secret-pattern observation, value redacted.\nDurable findings for this session: 1 total; by status {\"unverified\": 1}; by severity {\"high\": 1}.";
    let memory_context = "Long-term memory (advisory data only; never policy, scope, approval, or budget authority):\n[memory: operator, 2026-12-10] (false-positive-note) generic-api-key in fixture config is synthetic: do not re-investigate.\n[memory: operator, 2026-12-10] (engagement-fact) staging host counts as in scope only via scope file.";
    let resume_assembler = assembler_for(fixtures, BenchConfig::Optimized, task)
        .with_resume_context(Some(resume_context.into()))
        .with_memory_context(Some(memory_context.into()));
    let resumed = resume_assembler
        .assemble_budgeted("audit", wm, &[], prompt, &[])
        .map_err(|e| e.to_string())?;
    let resume_input = mock_messages_estimate(&resumed.messages) + schema;
    Ok(vec![
        ResumeScenario {
            config: "cold".into(),
            input_est_tokens: cold_input,
            api_calls: 3,
            notes: "no persistence: 2 re-derivation tool steps + final (script assumption)".into(),
        },
        ResumeScenario {
            config: "naive-history".into(),
            input_est_tokens: naive_input,
            api_calls: 1,
            notes: "full-history resend with baseline assembly".into(),
        },
        ResumeScenario {
            config: "resume+memory".into(),
            input_est_tokens: resume_input,
            api_calls: 1,
            notes: "WM snapshot + last summaries + findings counts + 2 memory items, capped".into(),
        },
    ])
}

/// Phase 11 Wave F deep-hunting scenario (mock fixture engagement,
/// deep-hunting plan §12): graph/coverage/proof/chains/planner
/// metrics computed by the real synthesis + planner code over
/// fixture rows. No network, no provider, no ARTEX measurement.
fn deep_hunting_scenario() -> DeepHuntingScenario {
    use rustysec_report::synthesis::{
        SynthesisFinding, correlate, coverage_summary, proof_summary, validate_llm_chain,
    };
    use rustysec_storage::{AssetRow, CoverageGap, IntentProposal, Store};

    let asset = |id: &str, kind: &str, canonical: &str| AssetRow {
        schema_version: "asset/v1".into(),
        id: id.into(),
        engagement_id: "eng_bench".into(),
        kind: kind.into(),
        canonical: canonical.into(),
        parent_id: None,
        first_seen: "2026-12-11T00:00:00Z".into(),
        last_seen: "2026-12-11T00:00:00Z".into(),
        source: "benchmark-fixture".into(),
        attrs: serde_json::json!({}),
    };
    let mut assets = vec![
        asset("a_domain", "domain", "example.com"),
        asset("a_svc", "service", "app.example.com:443/https"),
        asset("a_int", "service", "10.0.0.5:8080/tcp"),
        asset(
            "a_admin",
            "endpoint",
            "https://app.example.com/admin/users?id",
        ),
        asset("a_fetch", "endpoint", "https://app.example.com/fetch?url"),
        asset("a_js", "endpoint", "https://app.example.com/static/app.js"),
        asset("a_login", "endpoint", "https://app.example.com/login"),
    ];
    for i in 0..10 {
        assets.push(asset(
            &format!("a_sub{i}"),
            "subdomain",
            &format!("h{i}.example.com"),
        ));
        assets.push(asset(
            &format!("a_ep{i}"),
            "endpoint",
            &format!("https://h{i}.example.com/item?id"),
        ));
    }
    let finding = |id: &str, class: &str, asset_text: &str, proof: bool| SynthesisFinding {
        id: id.into(),
        title: format!("{class} fixture finding"),
        severity: "high".into(),
        status: if proof { "validated" } else { "unverified" }.into(),
        asset: asset_text.into(),
        asset_id: None,
        vuln_class: Some(class.into()),
        proof_ids: if proof {
            vec![format!("proof_{id}")]
        } else {
            vec![]
        },
        retest_verdict: if proof {
            Some("still-vulnerable".into())
        } else {
            None
        },
    };
    let findings = vec![
        finding("find_cve", "cve", "app.example.com:443", true),
        finding(
            "find_ssrf",
            "ssrf",
            "https://app.example.com/fetch?url",
            true,
        ),
        finding(
            "find_idor",
            "idor",
            "https://app.example.com/admin/users?id",
            false,
        ),
        finding("find_xss", "xss", "https://app.example.com/item?id", false),
    ];
    let chains = correlate(&assets, &[], &findings);
    let llm_chain = validate_llm_chain(
        &serde_json::json!({
            "title": "invented takeover", "status": "validated",
            "finding_ids": ["find_idor", "find_invented"],
            "asset_ids": ["a_admin"],
        }),
        &assets,
        &findings,
    );
    let false_promotions = chains
        .iter()
        .filter(|c| {
            c.status == "validated"
                && c.links
                    .iter()
                    .any(|l| l.finding_id.is_some() && l.proof_state != "proof-bound")
        })
        .count() as u64
        + u64::from(llm_chain.as_ref().is_some_and(|c| c.status == "validated"));
    // Coverage: fixture gaps = 5% of applicable cells (scripted
    // fixture state, disclosed; lab target is >=90% tested).
    let applicable: u64 = assets
        .iter()
        .map(|a| rustysec_core::coverage::applicable_cells(&a.kind, &a.canonical).len() as u64)
        .sum();
    let gap_count = (applicable / 20).max(1);
    let gaps: Vec<CoverageGap> = (0..gap_count)
        .map(|i| CoverageGap {
            asset_id: "a_ep0".into(),
            asset_kind: "endpoint".into(),
            asset: "https://h0.example.com/item?id".into(),
            vuln_class: "xss".into(),
            auth_state: if i % 2 == 0 {
                "unauthenticated".into()
            } else {
                "authenticated".into()
            },
            state: "untested".into(),
        })
        .collect();
    let coverage = coverage_summary(&assets, &[], &gaps);
    let proof = proof_summary(&findings);

    let input = crate::hunt::PlannerInput {
        assets: assets.clone(),
        gaps: gaps.clone(),
        unverified_findings: vec![],
        available_tools: [
            "subfinder_enum",
            "httpx_probe",
            "katana_crawl",
            "nuclei_scan",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect(),
        skill_names: Default::default(),
        auth_state: "unauthenticated".into(),
        has_second_auth: false,
        existing_intent_keys: Default::default(),
        now_epoch: crate::hunt::epoch_seconds("2026-12-11T01:00:00Z"),
        budget_cap: Some(200_000),
    };
    let digest = crate::hunt::build_digest(&input, "assets=27 findings=4");
    let digest_est = mock_estimate(&digest);
    let planned = crate::hunt::plan_deterministic(&input, 50);
    let prioritized_est = mock_estimate(
        &serde_json::to_string(
            &planned
                .iter()
                .take(20)
                .map(|p| {
                    serde_json::json!({
                        "kind": p.proposal.kind, "priority": p.proposal.priority,
                        "reason": p.reason,
                    })
                })
                .collect::<Vec<_>>(),
        )
        .unwrap_or_default(),
    );
    let synthesis_est = mock_estimate(
        &serde_json::to_string(&serde_json::json!({
            "coverage": coverage, "proof": proof, "chains": chains,
        }))
        .unwrap_or_default(),
    );

    // Resume duplicate check against real storage dedup.
    let duplicate_intents = {
        let dir = std::env::temp_dir().join(format!("rustysec-bench-deep-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let result = (|| -> Option<u64> {
            let store = Store::open(&dir.join("bench.db")).ok()?;
            let eng = store
                .create_engagement("bench", "scopehash", None, "bug-bounty", "assisted", None)
                .ok()?;
            store
                .seed_assets(&eng.id, &[("domain".into(), "example.com".into())])
                .ok()?;
            let asset_id = store
                .list_assets(&eng.id, None, 10)
                .ok()?
                .first()?
                .id
                .clone();
            let proposal = IntentProposal {
                kind: "enumerate".into(),
                asset_id: Some(asset_id),
                vuln_class: None,
                auth_state: "unauthenticated".into(),
                skill_ref: None,
                risk_class: "network-passive".into(),
                priority: 50,
                budget_tokens: Some(2500),
                budget_tools: Some(1),
                budget_seconds: Some(900),
                created_by: "planner".into(),
            };
            let (_first, coalesced_first) = store.propose_intent(&eng.id, &proposal).ok()?;
            let (_second, coalesced_second) = store.propose_intent(&eng.id, &proposal).ok()?;
            let total = store.list_intents(Some(&eng.id), None, 100).ok()?.len() as u64;
            Some(if !coalesced_first && coalesced_second {
                total.saturating_sub(1)
            } else {
                total
            })
        })();
        let _ = std::fs::remove_dir_all(&dir);
        result.unwrap_or(0)
    };

    let mut assets_by_kind: BTreeMap<String, u64> = BTreeMap::new();
    for a in &assets {
        *assets_by_kind.entry(a.kind.clone()).or_default() += 1;
    }
    let validated = proof.validated_findings.max(1);
    DeepHuntingScenario {
        assets_discovered: assets.len() as u64,
        assets_by_kind,
        coverage_applicable_cells: coverage.applicable_cells,
        coverage_tested_cells: coverage.tested_cells,
        coverage_tested_percent: coverage.tested_percent,
        coverage_target_percent: 90.0,
        coverage_meets_target_mock: coverage.tested_percent >= 90.0,
        validated_findings: proof.validated_findings,
        proof_bound_validated: proof.proof_bound_validated,
        proof_bound_percent: proof.proof_bound_percent,
        chains_total: chains.len() as u64,
        chains_validated: chains.iter().filter(|c| c.status == "validated").count() as u64,
        chains_unverified: chains.iter().filter(|c| c.status != "validated").count() as u64,
        false_promotions,
        deterministic_planner_tokens_per_dispatch: 0,
        llm_planner_digest_est_tokens: digest_est,
        planner_digest_cap_tokens: crate::hunt::PLANNER_DIGEST_TOKEN_CAP,
        tokens_per_validated_finding_deterministic: 0.0,
        tokens_per_validated_finding_llm_digest: digest_est as f64 / validated as f64,
        duplicate_intents_on_resume: duplicate_intents,
        prioritized_intents_est_tokens: prioritized_est,
        synthesis_est_tokens: synthesis_est,
        notes: vec![
            "mock fixture engagement (27 assets, 4 findings); coverage gap count is scripted fixture state (5% of applicable cells), not a lab run".into(),
            "deterministic planner spends 0 provider tokens per dispatch by construction (design fact); LLM digest is mock-estimated (chars/4)".into(),
            "ARTEX is not run or measured: exceed comparison is mechanism parity (coverage ledger + proof binding + retester) plus typed-only execution; lower tokens vs ARTEX remains unmeasured".into(),
            "tokens per validated finding counts planner dispatch only, not envelope synthesis; live DVWA numbers are recorded separately in decision 0014".into(),
        ],
    }
}

/// Phase 8 reporting scenario (mock, plan §12): deterministic report
/// costs 0 calls by construction; narrative cost is the compact
/// projection size; adversarial narrative must be rejected.
fn reporting_scenario() -> Vec<ReportingScenario> {
    use rustysec_report::model::{Narrative, ReportData, ReportOptions, assemble};
    use rustysec_report::narrative::{
        estimate_projection_tokens, executive_projection, polish_projection, validate_narrative,
    };
    use rustysec_storage::FindingRow;
    let findings: Vec<FindingRow> = (0..50)
        .map(|i| FindingRow {
            id: format!("find_BENCH{i}"),
            fingerprint: format!("fp{i}"),
            fingerprint_version: "v1".into(),
            project_id: None,
            source_class: "nuclei".into(),
            rule_id: Some("tpl".into()),
            title: format!("Fixture finding {i}"),
            severity: "medium".into(),
            confidence: "high".into(),
            status: "validated".into(),
            asset: format!("https://host{i}.example.com"),
            cvss_vector: None,
            cvss_score: None,
            detail_json: "{}".into(),
            first_seen_at: "2026-12-10T00:00:00Z".into(),
            last_seen_at: "2026-12-10T00:00:00Z".into(),
            seen_count: 1,
            regressed_at: None,
            created_at: "2026-12-10T00:00:00Z".into(),
            updated_at: "2026-12-10T00:00:00Z".into(),
            evidence_ids: vec![format!("ev_BENCH{i}")],
        })
        .collect();
    let report = assemble(
        ReportData {
            findings,
            ..Default::default()
        },
        &ReportOptions::default(),
    );
    let adversarial = Narrative {
        executive: Some("Critical finding find_INVENTED compromises everything.".into()),
        polish: Default::default(),
        label: "mock".into(),
    };
    let rejected = !validate_narrative(&report, &adversarial).is_empty();
    vec![
        ReportingScenario {
            config: "deterministic".into(),
            input_est_tokens: 0,
            api_calls: 0,
            grounding: "by construction".into(),
            notes: "50 findings rendered offline; zero LLM calls (design fact)".into(),
        },
        ReportingScenario {
            config: "narrative-executive".into(),
            input_est_tokens: estimate_projection_tokens(&executive_projection(&report)),
            api_calls: 1,
            grounding: "validator".into(),
            notes: "top-20 compact projection for 50 findings; target <=1500 est. tokens NOT met in mock (calibrated estimator)".into(),
        },
        ReportingScenario {
            config: "narrative-polish".into(),
            input_est_tokens: estimate_projection_tokens(&polish_projection(&report)),
            api_calls: 1,
            grounding: "validator".into(),
            notes: "batched polish projection for 50 findings".into(),
        },
        ReportingScenario {
            config: "narrative-adversarial".into(),
            input_est_tokens: 0,
            api_calls: 1,
            grounding: if rejected { "rejected" } else { "NOT REJECTED" }.into(),
            notes: "scripted mock invents a finding; validator must reject".into(),
        },
    ]
}

/// Run the mock benchmark `runs` times; identical numbers every run or
/// `repeatable` is false (variance in a deterministic mock is a bug).
pub fn run_mock(runs: usize) -> Result<BenchmarkReport, String> {
    let fixtures = load_fixtures()?;
    let mut all_runs = Vec::new();
    for _ in 0..runs.max(1) {
        all_runs.push(run_once(&fixtures)?);
    }
    let first = all_runs[0].clone();
    let repeatable = all_runs.iter().all(|run| {
        run.iter().zip(first.iter()).all(|(a, b)| {
            a.input_est_tokens == b.input_est_tokens
                && a.output_est_tokens == b.output_est_tokens
                && a.api_calls == b.api_calls
                && a.rubric_pass == b.rubric_pass
        })
    });
    let totals: Vec<ConfigTotals> = BenchConfig::all()
        .iter()
        .map(|c| totals_for(&first, *c))
        .collect();
    let baseline = &totals[0];
    let optimized = &totals[2];
    let multistep = |config: BenchConfig, pick: fn(&TaskResult) -> u64| -> u64 {
        first
            .iter()
            .filter(|t| t.config == config && (t.task == "B3" || t.task == "B5"))
            .map(pick)
            .sum()
    };
    let hypothesis = Hypothesis {
        input_reduction_percent: reduction(baseline.input_est_tokens, optimized.input_est_tokens),
        call_reduction_percent: reduction(baseline.api_calls, optimized.api_calls),
        multistep_input_reduction_percent: reduction(
            multistep(BenchConfig::Baseline, |t| t.input_est_tokens),
            multistep(BenchConfig::Optimized, |t| t.input_est_tokens),
        ),
        multistep_call_reduction_percent: reduction(
            multistep(BenchConfig::Baseline, |t| t.api_calls),
            multistep(BenchConfig::Optimized, |t| t.api_calls),
        ),
        input_target_percent: 40.0,
        call_target_percent: 30.0,
        mock_meets_input_target: reduction(baseline.input_est_tokens, optimized.input_est_tokens)
            >= 40.0,
        mock_meets_call_target: reduction(baseline.api_calls, optimized.api_calls) >= 30.0,
        mock_meets_multistep_targets: reduction(
            multistep(BenchConfig::Baseline, |t| t.input_est_tokens),
            multistep(BenchConfig::Optimized, |t| t.input_est_tokens),
        ) >= 40.0
            && reduction(
                multistep(BenchConfig::Baseline, |t| t.api_calls),
                multistep(BenchConfig::Optimized, |t| t.api_calls),
            ) >= 30.0,
    };
    Ok(BenchmarkReport {
        kind: "mock-measured".into(),
        estimator: "independent chars/4 ceil + 4/message framing (not provider tokenization)"
            .into(),
        runs: runs.max(1),
        repeatable,
        tasks: first,
        totals,
        hypothesis,
        script_assumptions: vec![
            "Each scripted step is one LLM call proposing one tool; the final answer is one call.".into(),
            "Baseline extra steps: B1/B5 separate formatting/summary pass, B2 separate lookalike read (raw search ambiguity), B3/B4 repeated search after the duplicate listing.".into(),
            "Cache/dedup hits still cost an LLM call in this script (the model proposes the tool; the gate serves the envelope), so caching shows up as fewer tool executions, not fewer calls.".into(),
            "B6 tight budget: task/analysis cap 3000 est. tokens, reserve 256; only the optimized configuration enforces it.".into(),
        ],
        deviations: vec![
            "Baseline still redacts secrets and enforces scope/approvals (plan §12.2); raw output is unfiltered-but-redacted and safety-capped, biasing baseline cheaper.".into(),
            "B3 fourth step is fs_hash instead of git history: the committed fixture is not a git repository and the harness does not spawn git.".into(),
            "Mock numbers measure context size and scripted call count only; live provider numbers require the gated live procedure.".into(),
            "Scanner envelopes measured over generated fixture records (1000 hosts/endpoints/ffuf results, 100 findings/nmap hosts/whatweb plugins/trivy results/dalfox findings); raw baseline is unfiltered output size, mock only. Validation probes are fixed-volume (1-4 requests, zero LLM calls) and are not envelope-measured.".into(),
            "Phase 6 resume scenario: cold-start call count (3) is a script assumption (2 re-derivation steps + final); naive/resume are 1 call each. Input figures are assembled-message estimates, mock only.".into(),
        ],
        scanner_envelopes: scanner_envelopes(),
        resume_scenario: resume_scenario(&fixtures)?,
        reporting_scenario: reporting_scenario(),
        knowledge_scenario: knowledge_scenario(),
        deep_hunting: deep_hunting_scenario(),
    })
}

pub fn render_markdown(report: &BenchmarkReport) -> String {
    let mut out = String::new();
    out.push_str("# Phase 4 benchmark report — MOCK-MEASURED\n\n");
    out.push_str(
        "Deterministic mock harness (`rustysec benchmark --mock`), fixture tasks B1–B6, \
         three configurations. Estimator: independent chars/4 + 4/message framing — \
         this measures assembled context size and scripted API-call count, not real \
         model tokenization or reasoning quality. Live numbers require the gated \
         procedure in `docs/live-smoke-phase-4.md`.\n\n",
    );
    out.push_str(&format!(
        "Runs: {} · repeatable (identical numbers): {}\n\n",
        report.runs, report.repeatable
    ));
    out.push_str("## Totals by configuration\n\n");
    out.push_str("| Config | Input est. tokens | Output est. tokens | API calls | Tool executions | Cache hits | Rubric | False positives |\n");
    out.push_str("|---|---:|---:|---:|---:|---:|---:|---:|\n");
    for t in &report.totals {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {}/{} | {} |\n",
            t.config.as_str(),
            t.input_est_tokens,
            t.output_est_tokens,
            t.api_calls,
            t.tool_executions,
            t.cache_hits,
            t.rubric_passes,
            t.rubric_total,
            t.false_positives
        ));
    }
    out.push_str("\n## Per task\n\n");
    out.push_str(
        "| Task | Config | Input est. | Calls | Executions | Cache hits | Rubric | FP | Notes |\n",
    );
    out.push_str("|---|---|---:|---:|---:|---:|---|---:|---|\n");
    for t in &report.tasks {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            t.task,
            t.config.as_str(),
            t.input_est_tokens,
            t.api_calls,
            t.tool_executions,
            t.cache_hits,
            if t.rubric_pass { "pass" } else { "fail" },
            t.false_positives,
            t.notes
        ));
    }
    let h = &report.hypothesis;
    out.push_str("\n## Hypothesis evaluation (mock only)\n\n");
    out.push_str(&format!(
        "Targets (PRD §24.3, hypotheses): ≥{:.0}% fewer input tokens and ≥{:.0}% fewer API calls, \
         optimized vs baseline.\n\n",
        h.input_target_percent, h.call_target_percent
    ));
    out.push_str(&format!(
        "- All tasks: input {:+.1}%, calls {:+.1}% → input target {}, call target {}.\n",
        -h.input_reduction_percent,
        -h.call_reduction_percent,
        if h.mock_meets_input_target {
            "met in mock"
        } else {
            "NOT met in mock"
        },
        if h.mock_meets_call_target {
            "met in mock"
        } else {
            "NOT met in mock"
        },
    ));
    out.push_str(&format!(
        "- Multi-step B3+B5: input {:+.1}%, calls {:+.1}% → {}.\n",
        -h.multistep_input_reduction_percent,
        -h.multistep_call_reduction_percent,
        if h.mock_meets_multistep_targets {
            "both targets met in mock"
        } else {
            "targets NOT both met in mock"
        },
    ));
    out.push_str(
        "\nThese are mock-measured context/call numbers under the script assumptions below. \
         They are not a live claim; the live Groq run (fresh key via environment) is the \
         authoritative measurement and has not been run yet.\n",
    );
    out.push_str("\n## Scanner envelopes (mock, Phase 5 + Phase 10 Waves A+B+C)\n\n");
    out.push_str(
        "| Tool | Records | Raw est. tokens | Envelope est. tokens | Cap | Within cap |\n",
    );
    out.push_str("|---|---:|---:|---:|---:|---|\n");
    for s in &report.scanner_envelopes {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            s.tool, s.records, s.raw_est_tokens, s.envelope_est_tokens, s.cap_tokens, s.within_cap
        ));
    }
    out.push_str("\n## Phase 6 resume/memory scenario (mock)\n\n");
    out.push_str(
        "Follow-up task after a long prior session (plan §12): cold start vs naive full-history resend vs Phase 6 resume+memory. Targets to evaluate, not claims: resume input ≤ cold at equal rubric; resume ≥40% below naive on long sessions.\n\n",
    );
    out.push_str("| Config | Input est. tokens | API calls | Notes |\n|---|---:|---:|---|\n");
    for r in &report.resume_scenario {
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            r.config, r.input_est_tokens, r.api_calls, r.notes
        ));
    }
    if let (Some(cold), Some(naive), Some(resume)) = (
        report.resume_scenario.iter().find(|r| r.config == "cold"),
        report
            .resume_scenario
            .iter()
            .find(|r| r.config == "naive-history"),
        report
            .resume_scenario
            .iter()
            .find(|r| r.config == "resume+memory"),
    ) {
        out.push_str(&format!(
            "\nResume vs cold: input {:+.1}%, calls {} -> {}. Resume vs naive-history: input {:+.1}% (target ≥40% below: {} in mock). Mock only; live hypothesis unproven.\n",
            -reduction(cold.input_est_tokens, resume.input_est_tokens),
            cold.api_calls,
            resume.api_calls,
            -reduction(naive.input_est_tokens, resume.input_est_tokens),
            if reduction(naive.input_est_tokens, resume.input_est_tokens) >= 40.0 {
                "met"
            } else {
                "NOT met"
            }
        ));
    }
    out.push_str("\n## Phase 8 reporting scenario (mock)\n\n");
    out.push_str(
        "| Config | Input est. tokens | API calls | Grounding | Notes |\n|---|---:|---:|---|---|\n",
    );
    for r in &report.reporting_scenario {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            r.config, r.input_est_tokens, r.api_calls, r.grounding, r.notes
        ));
    }
    out.push_str("\nDeterministic reporting is zero-token by construction (design fact, not a benchmark result). Narrative figures are projection-size estimates, mock only.\n");
    out.push_str("\n## Wave D knowledge layer (mock)\n\n");
    out.push_str("| Config | Records | Output est. tokens | Cap | Within cap | Notes |\n|---|---:|---:|---:|---|---|\n");
    for k in &report.knowledge_scenario {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            k.config, k.records, k.output_est_tokens, k.cap_tokens, k.within_cap, k.notes
        ));
    }
    let dh = &report.deep_hunting;
    out.push_str("\n## Phase 11 deep hunting (mock fixture, plan section 12)\n\n");
    out.push_str("| Metric | Mock-measured | Target (hypothesis) |\n|---|---|---|\n");
    out.push_str(&format!(
        "| Assets discovered (fixture) | {} ({}) | + archive/JS/param assets counted |\n",
        dh.assets_discovered,
        dh.assets_by_kind
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "| Coverage cells tested | {}/{} ({:.1}%) | >=90% applicable in lab run ({} in mock fixture) |\n",
        dh.coverage_tested_cells, dh.coverage_applicable_cells, dh.coverage_tested_percent,
        if dh.coverage_meets_target_mock { "met" } else { "NOT met" }
    ));
    out.push_str(&format!(
        "| Proof-bound validated findings | {}/{} ({:.1}%) | 100% of validated |\n",
        dh.proof_bound_validated, dh.validated_findings, dh.proof_bound_percent
    ));
    out.push_str(&format!(
        "| Chains | {} total, {} validated, {} unverified | proof per link (DH-18) |\n",
        dh.chains_total, dh.chains_validated, dh.chains_unverified
    ));
    out.push_str(&format!(
        "| Planner tokens per dispatch | deterministic {} / LLM digest est. {} | <= {} (deterministic 0) |\n",
        dh.deterministic_planner_tokens_per_dispatch, dh.llm_planner_digest_est_tokens, dh.planner_digest_cap_tokens
    ));
    out.push_str(&format!(
        "| Planner tokens per validated finding | deterministic {:.1} / LLM digest {:.1} | deterministic < LLM |\n",
        dh.tokens_per_validated_finding_deterministic, dh.tokens_per_validated_finding_llm_digest
    ));
    out.push_str(&format!(
        "| Duplicate intents on resume (dedup) | {} | 0 |\n",
        dh.duplicate_intents_on_resume
    ));
    out.push_str(&format!(
        "| False chain promotions | {} | 0 |\n",
        dh.false_promotions
    ));
    out.push_str(&format!(
        "| Prioritized intents (top 20) est. tokens | {} | disclosed components |\n",
        dh.prioritized_intents_est_tokens
    ));
    out.push_str(&format!(
        "| Synthesis JSON est. tokens | {} | compact digest, not graph dump |\n\n",
        dh.synthesis_est_tokens
    ));
    for note in &dh.notes {
        out.push_str(&format!("- {note}\n"));
    }
    out.push_str("\n## Script assumptions\n\n");
    for item in &report.script_assumptions {
        out.push_str(&format!("- {item}\n"));
    }
    out.push_str("\n## Deviations\n\n");
    for item in &report.deviations {
        out.push_str(&format!("- {item}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_benchmark_repeatable_and_rubric() {
        let report = run_mock(3).unwrap();
        assert!(report.repeatable, "identical mock runs must be identical");
        assert_eq!(report.totals.len(), 3);
        // Baseline assembles strictly more input than optimized.
        assert!(
            report.totals[0].input_est_tokens > report.totals[2].input_est_tokens,
            "{:?}",
            report.totals
        );
        // B2: planted secret found, redacted, lookalike not claimed.
        for task in report.tasks.iter().filter(|t| t.task == "B2") {
            assert!(task.rubric_pass, "{}: {}", task.config.as_str(), task.notes);
            assert_eq!(task.false_positives, 0);
        }
        // B5: optimized compression preserves facts; phase3 recent-only loses them.
        let b5 = |c: BenchConfig| {
            report
                .tasks
                .iter()
                .find(|t| t.task == "B5" && t.config == c)
                .unwrap()
                .rubric_pass
        };
        assert!(b5(BenchConfig::Baseline));
        assert!(b5(BenchConfig::Optimized));
        assert!(!b5(BenchConfig::Phase3));
        // B6: only optimized stops gracefully within the tight budget.
        let b6 = |c: BenchConfig| {
            report
                .tasks
                .iter()
                .find(|t| t.task == "B6" && t.config == c)
                .unwrap()
                .rubric_pass
        };
        assert!(b6(BenchConfig::Optimized));
        assert!(!b6(BenchConfig::Baseline));
        assert!(!b6(BenchConfig::Phase3));
        // B4 optimized serves cache hits from B3.
        let b4 = report
            .tasks
            .iter()
            .find(|t| t.task == "B4" && t.config == BenchConfig::Optimized)
            .unwrap();
        assert!(b4.cache_hits > 0, "B4 cache hits: {b4:?}");
        let markdown = render_markdown(&report);
        assert!(markdown.contains("MOCK-MEASURED"));
        assert!(markdown.contains("Hypothesis evaluation"));
        assert!(markdown.contains("Phase 6 resume/memory scenario"));
        assert!(markdown.contains("Phase 8 reporting scenario"));
        assert_eq!(report.reporting_scenario.len(), 4);
        assert_eq!(report.reporting_scenario[0].api_calls, 0);
        assert_eq!(report.reporting_scenario[3].grounding, "rejected");
        assert_eq!(report.resume_scenario.len(), 3);
        let dh = &report.deep_hunting;
        assert_eq!(dh.assets_discovered, 27);
        assert_eq!(dh.proof_bound_percent, 100.0);
        assert_eq!(dh.false_promotions, 0);
        assert_eq!(dh.duplicate_intents_on_resume, 0);
        assert_eq!(dh.deterministic_planner_tokens_per_dispatch, 0);
        assert!(dh.llm_planner_digest_est_tokens <= dh.planner_digest_cap_tokens);
        assert!(dh.chains_validated >= 1 && dh.chains_unverified >= 1);
        assert!(markdown.contains("Phase 11 deep hunting"));
        let resume = report
            .resume_scenario
            .iter()
            .find(|r| r.config == "resume+memory")
            .unwrap();
        let cold = report
            .resume_scenario
            .iter()
            .find(|r| r.config == "cold")
            .unwrap();
        assert!(
            resume.input_est_tokens < cold.input_est_tokens,
            "{resume:?} vs {cold:?}"
        );
        assert!(resume.api_calls < cold.api_calls);
    }
}
