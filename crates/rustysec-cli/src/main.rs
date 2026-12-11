//! RustySec CLI (Phase 4): agent chat with policy-gated typed tools,
//! instruction-file context, skills engine, enforced token budgets
//! (exit 4), persistent tool cache, evidence slices, usage depth, and
//! a hidden mock benchmark, Phase 5 external adapters + guided scan,
//! Phase 6 sessions/findings/memory/data commands.
//! No raw shell path exists here; tools run only through the policy gate.

mod benchmark;
mod config_load;
mod hunt;
mod phase10_cli;
mod phase11_cli;
mod phase6_cli;
mod phase8_cli;
mod proxy_cli;
#[cfg(feature = "tui")]
mod tui_backend;

use clap::{Parser, Subcommand};
use config_load::{Loaded, Overrides, flatten, load};
use rustysec_agent::{
    Agent, AgentConfig, AgentEvent, CancelToken, EventHandler, GuidedToolCall, OptimizationProfile,
    RecordedUsage, SkillEngineConfig, UsageEvent, UsageRecorder,
};
use rustysec_core::{Autonomy, Mode, RiskClass, Tier};
use rustysec_providers::{
    CompletionRequest, LlmProvider, Message, OpenAiCompatibleProvider, ProviderSettings,
};
use rustysec_storage::{
    ApprovalRow, AuditEventRow, CacheEntry, Store, ToolExecutionRow, Totals, UsageRow,
};
use rustysec_token::{
    BudgetEvent, BudgetLimits, BudgetPhase, BudgetTracker, ESTIMATOR_VERSION, ParseCache,
    RecordParams, Role, build_record, estimate_messages_tokens, estimate_tokens, parse_cache_key,
    route as route_role,
};
use rustysec_tools::cache::{CacheSettings, CacheStoreEntry, CachedEnvelope, ToolCache};
use rustysec_tools::evidence::{EvidenceBlob, EvidenceProvider};
use rustysec_tools::external::ExternalSettings;
use rustysec_tools::policy::{
    ApprovalDecision, ApprovalHandler, ApprovalRecord, ApprovalRequest, AuditRecord, AuditSink,
    EvidenceSink, ExecutionRecord, GateConfig,
};
use rustysec_tools::registry::phase5_registry;
use rustysec_tools::scope::{NetworkScope, canonicalize_roots};
use rustysec_tools::{PolicyGate, sha256_hex};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const EXAMPLE_CONFIG: &str = include_str!("../../../examples/config.toml");

const DEFAULT_AUDIT_PROMPT: &str = "Audit this local path read-only: summarize its structure, flag secret-pattern matches (never print secret values), risky configuration, and obvious security issues. Cite evidence IDs for observations. This is a basic guided review only.";

#[derive(Debug, Default, Clone)]
pub(crate) struct ChatOptions {
    pub(crate) no_tools: bool,
    pub(crate) roots: Vec<PathBuf>,
    pub(crate) approve_class: Vec<String>,
    pub(crate) audit_path: Option<PathBuf>,
    pub(crate) mode_override: Option<Mode>,
    pub(crate) pinned_skills: Vec<String>,
    pub(crate) no_skills: bool,
    pub(crate) skills_dirs: Vec<PathBuf>,
    pub(crate) skills_compat_dirs: Vec<PathBuf>,
    pub(crate) trust_project_skills: bool,
    pub(crate) allow_missing_tools: bool,
    pub(crate) forced_references: Vec<String>,
    pub(crate) guided_tools: Vec<GuidedToolCall>,
    /// Phase 6: resume this session id/prefix instead of creating one.
    pub(crate) session: Option<String>,
    /// Phase 6: operator session title.
    pub(crate) title: Option<String>,
    /// Phase 6: transcript mode override (full|off from flags).
    pub(crate) transcript_mode: Option<String>,
    /// Phase 6: network work requires a scope (scan); resume without
    /// a matching scope exits 3 instead of local-only resume.
    pub(crate) require_scope: bool,
    /// Phase 10 Wave A operator auth profile label (`--auth`).
    pub(crate) auth_profile: Option<String>,
    /// Phase 11 Wave E second auth profile (`--auth-b`, IDOR).
    pub(crate) auth_b_profile: Option<String>,
    /// Phase 11 Wave A engagement id/name (`--engagement`): binds
    /// graph writes + finding links; scope hash must match.
    pub(crate) engagement: Option<String>,
}

#[derive(Parser, Debug)]
#[command(
    name = "rustysec",
    version,
    about = "RustySec — CLI-first, token-efficient AI cybersecurity agent (Phase 9 TUI; Phase 6 sessions/findings/memory/data; Phase 5 adapters/scan)",
    long_about = "RustySec provides a bounded agent loop with policy-gated typed tools \
(read-only filesystem tools and Git read-only shell templates), instruction-file context \
(instructions/*.md), a skills engine that discovers/validates/routes your existing SKILL.md \
skills (no catalog is shipped), enforced token budgets with soft warnings and hard stops, \
budgeted context assembly with deterministic compression, a persistent tool-output cache \
with age disclosure, evidence-slice retrieval, approval prompts, scope enforcement, a basic \
guided audit command, configuration management, and token/cost usage reporting by phase/task \
with cache and estimator statistics. Phase 6 adds session list/show/resume/delete/export/import, a durable findings store, explicit long-term memory, and data status/check/prune/backup/restore/audit-verify (offline). Phase 5 adds external adapters (gitleaks, semgrep, subfinder, httpx, nuclei; user-installed only), a guided scan command, and tools list|doctor. Phase 10 Wave A adds nmap/katana adapters and an auth-session vault (auth add|list|show|forget; scan/chat --auth <profile>, header values never model-visible). Wave B adds ffuf/whatweb/trivy adapters (operator wordlist + volume estimate, aggression-gated fingerprinting, offline-DB local SCA/misconfig). Wave C adds the dalfox_xss adapter (dalfox v3, reflected-only default, intrusive approve-each, no cache) and the findings validation engine (findings validate: safe deterministic re-probes, promotion only with probe evidence, zero LLM calls). Wave D adds the knowledge layer: skill reference indexing/slicing (skills show/explain, --reference <skill>:<file>#<section>), deterministic CWE/CVE mapping, engagement prioritization (findings prioritize), and coverage-gap disclosure (findings coverage, scan/report), plus recon-full/web-authenticated/validate-findings workflows. Phase 11 adds the engagement graph/coverage/intents, planner-worker hunt loop, Wave C recording proxy (loopback, scope-bound, operator CA never auto-installed) with proof binding (validated requires proof) and the replay-diff retester, and Wave D deep recon (archive_urls/gau, cert_mining/crt.sh native, dns_resolve/dnsx + takeover candidates, js_analyze + optional offline jsluice, param_discover typed probe, ffuf vhost mode), and Wave E active validation (ssrf_probe operator callback, ssti_probe canary, sqlmap_detect + nuclei sqli/ssti tags, idor_probe two-account, race/cache/smuggling safe probes; all intrusive approve-each, detection-only), and Wave F synthesis (deterministic chaining with proof-per-link, transparent intent prioritization, graph chains|prioritize, report --engagement coverage/proof/chain sections, TUI Engage screen + proof viewer; zero LLM tokens).\n\n\
Exit codes: 0 success · 1 general error · 2 usage/config/not-found error · \
3 policy/scope block · 4 budget/context hard stop · 5 provider error · \
6 tool/no-progress/limit · 130 user interrupt · 141 broken pipe (SIGPIPE).\n\n\
Prompts and compact tool-result envelopes are sent to the provider endpoint you configure; \
raw tool output stays in the local evidence store. API keys are read only from the \
environment variable named by provider.api_key_env."
)]
pub(crate) struct Cli {
    /// Use this config file instead of user/project config
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Model name override (keeps the selected tier's pricing)
    #[arg(long, global = true)]
    pub(crate) model: Option<String>,
    /// Model tier: cheap|standard|strong
    #[arg(long, global = true)]
    pub(crate) tier: Option<String>,
    /// Operation mode: learn|lab|bug-bounty|audit
    #[arg(long, global = true)]
    pub(crate) mode: Option<String>,
    /// Autonomy: manual|assisted|autonomous
    #[arg(long, global = true)]
    autonomy: Option<String>,
    /// Machine-readable JSON output (one-shot chat, usage, config show)
    #[arg(long, global = true)]
    pub(crate) json: bool,
    /// Verbose (debug) logging to stderr
    #[arg(long, global = true)]
    verbose: bool,
    /// Suppress status and usage lines
    #[arg(long, global = true)]
    quiet: bool,
    /// Override the task token budget for this run (phase caps scale;
    /// operator-only, audit-logged)
    #[arg(long = "budget-tokens", global = true, conflicts_with = "no_budget")]
    budget_tokens: Option<u64>,
    /// Disable hard budget stops for this run (soft warnings remain;
    /// operator-only, audit-logged; never settable by prompt/skill)
    #[arg(long = "no-budget", global = true)]
    no_budget: bool,
    /// Network scope file (allowlist/exclusions TOML)
    #[arg(long, global = true)]
    pub(crate) scope: Option<PathBuf>,
    /// Bypass the tool-output cache (read and write) for this run
    #[arg(long = "no-cache", global = true)]
    no_cache: bool,
    #[command(subcommand)]
    command: Option<Command>,
    /// Compat dirs from `tui --skills-compat`, threaded to the backend.
    #[arg(skip)]
    pub(crate) skills_compat_dirs: Vec<PathBuf>,
}

#[cfg(feature = "tui")]
impl Cli {
    /// Field copy for the Phase 9 TUI backend thread (global flags
    /// apply as in `chat`; subcommand cleared).
    pub(crate) fn for_tui_backend(&self) -> Cli {
        Cli {
            config: self.config.clone(),
            model: self.model.clone(),
            tier: self.tier.clone(),
            mode: self.mode.clone(),
            autonomy: self.autonomy.clone(),
            json: false,
            verbose: self.verbose,
            quiet: self.quiet,
            budget_tokens: self.budget_tokens,
            no_budget: self.no_budget,
            scope: self.scope.clone(),
            no_cache: self.no_cache,
            command: None,
            skills_compat_dirs: self.skills_compat_dirs.clone(),
        }
    }
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Chat with the agent (REPL, one-shot, or piped stdin)
    Chat {
        /// Prompt for one-shot mode; omit for interactive REPL
        prompt: Vec<String>,
        /// Plain Phase 1 chat: no tools advertised or executed
        #[arg(long = "no-tools")]
        no_tools: bool,
        /// Additional filesystem scope root (repeatable)
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        /// Pre-approve a risk class for this run (repeatable; intrusive and
        /// filesystem-write can never be pre-approved)
        #[arg(long = "approve-class")]
        approve_class: Vec<String>,
        /// Pin a skill by name (repeatable; wins over routing)
        #[arg(long = "skill")]
        skills: Vec<String>,
        /// Disable skill routing/loading for this run
        #[arg(long = "no-skills")]
        no_skills: bool,
        /// Additional skills directory (repeatable, highest precedence)
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        /// Opt-in compat skills directory: foreign Claude-style
        /// name+description collection, derived metadata (repeatable)
        #[arg(long = "skills-compat")]
        skills_compat: Vec<PathBuf>,
        /// Trust project .rustysec/skills (default: untrusted, non-routable)
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
        /// Allow pinning skills whose required tools are not implemented yet
        #[arg(long = "allow-missing-tools")]
        allow_missing_tools: bool,
        /// Force a reference slice: <skill>:<file> (repeatable, debugging)
        #[arg(long = "reference")]
        references: Vec<String>,
        /// Auth profile label from `rustysec auth add` (operator-only;
        /// model sees the label, never header values)
        #[arg(long = "auth")]
        auth: Option<String>,
        /// Second auth profile label (Wave E IDOR two-account)
        #[arg(long = "auth-b")]
        auth_b: Option<String>,
        /// Engagement id/name: graph writes + coverage (Phase 11)
        #[arg(long = "engagement")]
        engagement: Option<String>,
        /// Resume an existing session by id/prefix (Phase 6)
        #[arg(long = "session")]
        session: Option<String>,
        /// Session title (display-only)
        #[arg(long)]
        title: Option<String>,
        /// Store full redacted transcript for this session
        #[arg(long = "store-transcript", conflicts_with = "no_transcript")]
        store_transcript: bool,
        /// Store no prompt/answer text (metadata + working memory)
        #[arg(long = "no-transcript")]
        no_transcript: bool,
    },
    /// Inspect and manage configuration (offline, no API key needed)
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Token/cost usage report (offline, no API key needed)
    Usage {
        /// Only this session id
        #[arg(long)]
        session: Option<String>,
        /// From this local date (YYYY-MM-DD)
        #[arg(long)]
        since: Option<String>,
    },
    /// Guided external-tool scan of an in-scope target (requires --scope; deterministic pipeline, one synthesis call)
    Scan {
        /// Target domain/host/URL (must be in the scope file)
        target: String,
        /// Pin a scanner step (repeatable, executed deterministically by Rust before synthesis): subfinder_enum|httpx_probe|nuclei_scan|nmap_scan|katana_crawl|ffuf_discover|whatweb_fingerprint|dalfox_xss|archive_urls|cert_mining|dns_resolve|js_analyze|param_discover|ssrf_probe|ssti_probe|sqlmap_detect|idor_probe|race_probe|cache_probe|smuggling_probe
        #[arg(long = "tool")]
        tools: Vec<String>,
        /// Pre-approve a risk class for this run (repeatable)
        #[arg(long = "approve-class")]
        approve_class: Vec<String>,
        #[arg(long = "skill")]
        skills: Vec<String>,
        #[arg(long = "no-skills")]
        no_skills: bool,
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        #[arg(long = "skills-compat")]
        skills_compat: Vec<PathBuf>,
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
        #[arg(long = "allow-missing-tools")]
        allow_missing_tools: bool,
        #[arg(long = "reference")]
        references: Vec<String>,
        /// Auth profile label from `rustysec auth add` (authenticated scan)
        #[arg(long = "auth")]
        auth: Option<String>,
        /// Second auth profile label (Wave E IDOR two-account)
        #[arg(long = "auth-b")]
        auth_b: Option<String>,
        /// Engagement id/name: graph writes + coverage (Phase 11)
        #[arg(long = "engagement")]
        engagement: Option<String>,
        /// Resume an existing session by id/prefix (scope hash must match)
        #[arg(long = "session")]
        session: Option<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long = "store-transcript", conflicts_with = "no_transcript")]
        store_transcript: bool,
        #[arg(long = "no-transcript")]
        no_transcript: bool,
    },
    /// External tool adapters: list/doctor (offline, no API key needed)
    Tools {
        #[command(subcommand)]
        action: ToolsAction,
    },
    /// Auth-session vault: add/list/show/forget (offline; material
    /// via stdin/--from-file only, bound to scope + hosts + expiry)
    Auth {
        #[command(subcommand)]
        action: phase10_cli::AuthAction,
    },
    /// Basic guided read-only audit of a local path
    Audit {
        /// Directory (or file) to audit; becomes a filesystem scope root
        path: PathBuf,
        /// Custom audit prompt (default: structure + secret-pattern review)
        #[arg(long)]
        prompt: Option<String>,
        /// Plain chat about the path: no tools advertised or executed
        #[arg(long = "no-tools")]
        no_tools: bool,
        /// Additional filesystem scope root (repeatable)
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        /// Pre-approve a risk class for this run (repeatable)
        #[arg(long = "approve-class")]
        approve_class: Vec<String>,
        /// Pin a skill by name (repeatable; wins over routing)
        #[arg(long = "skill")]
        skills: Vec<String>,
        /// Disable skill routing/loading for this run
        #[arg(long = "no-skills")]
        no_skills: bool,
        /// Additional skills directory (repeatable, highest precedence)
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        /// Opt-in compat skills directory: foreign Claude-style
        /// name+description collection, derived metadata (repeatable)
        #[arg(long = "skills-compat")]
        skills_compat: Vec<PathBuf>,
        /// Trust project .rustysec/skills (default: untrusted, non-routable)
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
        /// Allow pinning skills whose required tools are not implemented yet
        #[arg(long = "allow-missing-tools")]
        allow_missing_tools: bool,
        /// Force a reference slice: <skill>:<file> (repeatable, debugging)
        #[arg(long = "reference")]
        references: Vec<String>,
        /// Pin a local scanner step (repeatable, executed deterministically by Rust before synthesis): gitleaks_scan|semgrep_scan|trivy_scan
        #[arg(long = "tool")]
        tools: Vec<String>,
        /// Engagement id/name: graph writes + coverage (Phase 11)
        #[arg(long = "engagement")]
        engagement: Option<String>,
        /// Resume an existing session by id/prefix (Phase 6)
        #[arg(long = "session")]
        session: Option<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long = "store-transcript", conflicts_with = "no_transcript")]
        store_transcript: bool,
        #[arg(long = "no-transcript")]
        no_transcript: bool,
    },
    /// Skills engine: list/show/validate/lint/explain/export-native (offline)
    Skills {
        #[command(subcommand)]
        action: SkillsAction,
    },
    /// Benchmark harness (hidden; mock by default acknowledgement)
    #[command(hide = true)]
    Benchmark {
        /// Deterministic mock benchmark: no network, no API key
        #[arg(long)]
        mock: bool,
        /// Acknowledge a live benchmark (requires a fresh API key in
        /// the environment; see docs/live-smoke-phase-4.md)
        #[arg(long)]
        live: bool,
        /// Repeat runs (mock runs must be identical)
        #[arg(long, default_value_t = 3)]
        runs: u64,
        /// Write the report to this path instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Sessions: list/show/resume/rename/archive/delete/export/import (Phase 6)
    Session {
        #[command(subcommand)]
        action: phase6_cli::SessionAction,
    },
    /// Durable findings store: list/show/status/validate/merge/add/delete/export
    Findings {
        #[command(subcommand)]
        action: phase6_cli::FindingsAction,
    },
    /// Explicit long-term memory: list/show/add/forget (offline)
    Memory {
        #[command(subcommand)]
        action: phase6_cli::MemoryAction,
    },
    /// Storage operations: status/check/prune/backup/restore/vacuum/audit-verify/cache/wipe (offline)
    Data {
        #[command(subcommand)]
        action: phase6_cli::DataAction,
    },
    /// Deterministic reports from the findings store (offline; narrative opt-in, Phase 8)
    #[command(args_conflicts_with_subcommands = true)]
    Report {
        #[command(flatten)]
        args: Box<phase8_cli::ReportArgs>,
        #[command(subcommand)]
        action: Option<phase8_cli::ReportAction>,
    },
    /// Terminal UI over the same core as the CLI (Phase 9; requires a TTY)
    Tui {
        /// Opt-in compat skills directory (repeatable)
        #[arg(long = "skills-compat")]
        skills_compat: Vec<PathBuf>,
    },
    /// Deterministic workflow templates over guided tools + report (Phase 8)
    Workflow {
        #[command(subcommand)]
        action: phase8_cli::WorkflowAction,
    },
    /// Engagements: new/list/show/archive/export (Phase 11 Wave A, offline)
    Engagement {
        #[command(subcommand)]
        action: phase11_cli::EngagementAction,
    },
    /// Engagement graph: assets/edges/coverage/gaps/exploration (offline)
    Graph {
        #[command(subcommand)]
        action: phase11_cli::GraphAction,
    },
    /// Intents: list/show/approve/skip/propose (offline)
    Intent {
        #[command(subcommand)]
        action: phase11_cli::IntentAction,
    },
    /// Planner-worker hunt loop over an engagement (Phase 11 Wave B;
    /// deterministic planner default, zero-token routine decisions)
    Hunt {
        #[command(flatten)]
        args: Box<hunt::HuntArgs>,
    },
    /// Recording proxy: ca init/show, run (loopback, scope-bound),
    /// captures (Phase 11 Wave C; zero LLM calls)
    Proxy {
        #[command(subcommand)]
        action: proxy_cli::ProxyAction,
    },
    /// Proof binding: bind/list recorded request/response proof
    /// (verbatim-quote checked; required for validated, DH-10)
    Proof {
        #[command(subcommand)]
        action: proxy_cli::ProofAction,
    },
}

#[derive(Subcommand, Debug)]
enum SkillsAction {
    /// List discovered skills with verdicts (metadata only)
    List {
        /// Include shadowed copies
        #[arg(long)]
        all: bool,
        /// Additional skills directory (repeatable, highest precedence)
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        #[arg(long = "skills-compat")]
        skills_compat: Vec<PathBuf>,
        /// Trust project .rustysec/skills for this listing
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
    },
    /// Show one skill's metadata and issues
    Show {
        name: String,
        /// Also print the (redacted) body
        #[arg(long)]
        body: bool,
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        #[arg(long = "skills-compat")]
        skills_compat: Vec<PathBuf>,
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
    },
    /// Compatibility report for a skill collection (never modifies files)
    Validate {
        /// Unavailable skills also fail validation
        #[arg(long)]
        strict: bool,
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        #[arg(long = "skills-compat")]
        skills_compat: Vec<PathBuf>,
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
    },
    /// Body/size/escalation lint (never modifies files)
    Lint {
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        #[arg(long = "skills-compat")]
        skills_compat: Vec<PathBuf>,
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
    },
    /// Explain deterministic routing for a task (no model call by default)
    Explain {
        /// Task text to route
        task: Vec<String>,
        /// Pin a skill by name (repeatable)
        #[arg(long = "skill")]
        skills: Vec<String>,
        #[arg(long = "allow-missing-tools")]
        allow_missing_tools: bool,
        /// Also run the capped cheap-model fallback when ambiguous (needs API key)
        #[arg(long = "with-model")]
        with_model: bool,
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        #[arg(long = "skills-compat")]
        skills_compat: Vec<PathBuf>,
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
    },
    /// Export a compat skill as a new native-format copy (never in place)
    ExportNative {
        name: String,
        /// Output directory (new; must not be inside the source collection)
        #[arg(long)]
        out: PathBuf,
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
        #[arg(long = "skills-compat")]
        skills_compat: Vec<PathBuf>,
        #[arg(long = "trust-project-skills")]
        trust_project_skills: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ToolsAction {
    /// List adapters with risk class and availability
    List,
    /// Version probes, paths, and install hints (offline)
    Doctor,
}

#[derive(Subcommand, Debug)]
enum ConfigAction {
    /// Show effective config with sources, secrets masked
    Show,
    /// Print resolved config/data paths
    Path,
    /// Validate config; unknown keys warn, invalid values error
    Validate,
    /// Scaffold the example config (refuses to overwrite)
    Init,
}

pub(crate) struct CliError {
    code: u8,
    message: String,
}
impl CliError {
    pub(crate) fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
pub(crate) type CliResult<T> = Result<T, CliError>;

/// Rust ignores SIGPIPE by default, so `rustysec usage | head`
/// panics in stdio printing. Restore the Unix default: the
/// process dies quietly with SIGPIPE (shell status 141), the
/// conventional CLI behavior. No new dependency: libc `signal`
/// via FFI on Unix only.
#[cfg(unix)]
fn reset_sigpipe() {
    unsafe extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }
    const SIGPIPE: i32 = 13;
    const SIG_DFL: usize = 0;
    // SAFETY: installing SIG_DFL for SIGPIPE before any output or
    // threads; standard practice for CLI tools.
    unsafe {
        signal(SIGPIPE, SIG_DFL);
    }
}

#[cfg(not(unix))]
fn reset_sigpipe() {}

fn main() {
    reset_sigpipe();
    let cli = Cli::parse();
    let code = match run(&cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("rustysec: {}", rustysec_core::redact::redact(&e.message));
            e.code
        }
    };
    std::process::exit(code as i32);
}

fn overrides(cli: &Cli) -> Overrides {
    Overrides {
        config_path: cli.config.clone(),
        model: cli.model.clone(),
        tier: cli.tier.clone(),
        mode: cli.mode.clone(),
        autonomy: cli.autonomy.clone(),
    }
}

thread_local! {
    /// Phase 9: while the TUI owns the terminal, stderr notices
    /// would corrupt the alternate screen; the backend sets this
    /// on its thread and surfaces errors in scrollback instead.
    pub(crate) static SUPPRESS_STDERR_NOTICES: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

pub(crate) fn stderr_notices_suppressed() -> bool {
    SUPPRESS_STDERR_NOTICES.with(|q| q.get())
}

pub(crate) fn load_config(cli: &Cli) -> CliResult<Loaded> {
    let loaded = load(&overrides(cli)).map_err(|e| CliError::new(2, e))?;
    if !cli.quiet && !stderr_notices_suppressed() {
        for w in &loaded.warnings {
            eprintln!("rustysec: {w}");
        }
    }
    Ok(loaded)
}

/// Fatal validation for commands that act on config (chat, usage, validate).
pub(crate) fn require_valid(loaded: &Loaded) -> CliResult<()> {
    let (errors, warnings) = loaded.config.validate();
    let mut all_errors = errors;
    for v in &loaded.secret_violations {
        all_errors.push(format!(
            "{v} contains a secret value in a config file; remove it and use the environment variable named by provider.api_key_env"
        ));
    }
    if !stderr_notices_suppressed() {
        for w in &warnings {
            eprintln!("rustysec: warning: {w}");
        }
        for k in &loaded.unknown_keys {
            eprintln!("rustysec: warning: unknown config key: {k}");
        }
    }
    if all_errors.is_empty() {
        Ok(())
    } else {
        Err(CliError::new(
            2,
            format!("invalid config:\n  - {}", all_errors.join("\n  - ")),
        ))
    }
}

fn init_logging(cli: &Cli, loaded: &Loaded) {
    let level = if cli.verbose {
        "debug"
    } else if cli.quiet {
        "error"
    } else {
        loaded.config.logging.level.as_str()
    };
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if stderr_notices_suppressed() {
        // TUI owns the terminal; logs must not corrupt the
        // alternate screen (plan §9.3).
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::sink)
            .with_ansi(false)
            .try_init();
        return;
    }
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false);
    if loaded.config.logging.format == "json" {
        let _ = builder.json().try_init();
    } else {
        let _ = builder.try_init();
    }
}

fn transcript_flag(store_transcript: bool, no_transcript: bool) -> Option<String> {
    if store_transcript {
        Some("full".to_string())
    } else if no_transcript {
        Some("off".to_string())
    } else {
        None
    }
}

fn run(cli: &Cli) -> CliResult<u8> {
    if cli.budget_tokens == Some(0) {
        return Err(CliError::new(
            2,
            "--budget-tokens must be at least 1 (use --no-budget to disable hard stops)",
        ));
    }
    match &cli.command {
        Some(Command::Benchmark {
            mock,
            live,
            runs,
            out,
        }) => benchmark_command(cli, *mock, *live, *runs, out.as_deref()),
        Some(Command::Scan {
            target,
            tools,
            approve_class,
            skills,
            no_skills,
            skills_dirs,
            skills_compat,
            trust_project_skills,
            allow_missing_tools,
            references,
            auth,
            auth_b,
            engagement,
            session,
            title,
            store_transcript,
            no_transcript,
        }) => scan_command(
            cli,
            target,
            tools,
            &ChatOptions {
                no_tools: false,
                roots: Vec::new(),
                approve_class: approve_class.clone(),
                audit_path: None,
                mode_override: if cli.mode.is_none() {
                    Some(Mode::BugBounty)
                } else {
                    None
                },
                pinned_skills: skills.clone(),
                no_skills: *no_skills,
                skills_dirs: skills_dirs.clone(),
                skills_compat_dirs: skills_compat.clone(),
                trust_project_skills: *trust_project_skills,
                allow_missing_tools: *allow_missing_tools,
                forced_references: references.clone(),
                guided_tools: Vec::new(),
                session: session.clone(),
                title: title.clone(),
                transcript_mode: transcript_flag(*store_transcript, *no_transcript),
                require_scope: true,
                auth_profile: auth.clone(),
                auth_b_profile: auth_b.clone(),
                engagement: engagement.clone(),
            },
        ),
        Some(Command::Tools { action }) => tools_command(cli, action),
        Some(Command::Auth { action }) => phase10_cli::auth_command(cli, action),
        Some(Command::Skills { action }) => skills_command(cli, action),
        Some(Command::Session { action }) => phase6_cli::session_command(cli, action),
        Some(Command::Findings { action }) => phase6_cli::findings_command(cli, action),
        Some(Command::Memory { action }) => phase6_cli::memory_command(cli, action),
        Some(Command::Data { action }) => phase6_cli::data_command(cli, action),
        Some(Command::Report { args, action }) => match action {
            Some(phase8_cli::ReportAction::Check { args }) => {
                phase8_cli::report_command(cli, args, true)
            }
            None => phase8_cli::report_command(cli, args, false),
        },
        Some(Command::Tui { skills_compat }) => tui_command(cli, skills_compat),
        Some(Command::Workflow { action }) => phase8_cli::workflow_command(cli, action),
        Some(Command::Engagement { action }) => phase11_cli::engagement_command(cli, action),
        Some(Command::Graph { action }) => phase11_cli::graph_command(cli, action),
        Some(Command::Intent { action }) => phase11_cli::intent_command(cli, action),
        Some(Command::Hunt { args }) => hunt::hunt_command(cli, args),
        Some(Command::Proxy { action }) => proxy_cli::proxy_command(cli, action),
        Some(Command::Proof { action }) => proxy_cli::proof_command(cli, action),
        Some(Command::Config { action }) => config_command(cli, action),
        Some(Command::Usage { session, since }) => usage_command(cli, session, since),
        Some(Command::Chat {
            prompt,
            no_tools,
            roots,
            approve_class,
            skills,
            no_skills,
            skills_dirs,
            skills_compat,
            trust_project_skills,
            allow_missing_tools,
            references,
            auth,
            auth_b,
            engagement,
            session,
            title,
            store_transcript,
            no_transcript,
        }) => chat_command(
            cli,
            prompt,
            &ChatOptions {
                no_tools: *no_tools,
                roots: roots.clone(),
                approve_class: approve_class.clone(),
                audit_path: None,
                mode_override: None,
                pinned_skills: skills.clone(),
                no_skills: *no_skills,
                skills_dirs: skills_dirs.clone(),
                skills_compat_dirs: skills_compat.clone(),
                trust_project_skills: *trust_project_skills,
                allow_missing_tools: *allow_missing_tools,
                forced_references: references.clone(),
                guided_tools: Vec::new(),
                session: session.clone(),
                title: title.clone(),
                transcript_mode: transcript_flag(*store_transcript, *no_transcript),
                require_scope: false,
                auth_profile: auth.clone(),
                auth_b_profile: auth_b.clone(),
                engagement: engagement.clone(),
            },
        ),
        Some(Command::Audit {
            path,
            prompt,
            no_tools,
            roots,
            approve_class,
            skills,
            no_skills,
            skills_dirs,
            skills_compat,
            trust_project_skills,
            allow_missing_tools,
            references,
            tools,
            engagement,
            session,
            title,
            store_transcript,
            no_transcript,
        }) => {
            if *no_tools && !tools.is_empty() {
                return Err(CliError::new(
                    2,
                    "--tool cannot be combined with --no-tools (pinned tools execute deterministically)",
                ));
            }
            for tool in tools {
                if !matches!(
                    tool.as_str(),
                    "gitleaks_scan" | "semgrep_scan" | "trivy_scan"
                ) {
                    return Err(CliError::new(
                        2,
                        format!(
                            "unknown local scanner tool '{tool}' (gitleaks_scan|semgrep_scan|trivy_scan)"
                        ),
                    ));
                }
            }
            let (audit_prompt, audit_guided) = guided_audit_plan(path, tools, prompt.as_deref());
            let words: Vec<String> = audit_prompt
                .clone()
                .unwrap_or_else(|| DEFAULT_AUDIT_PROMPT.to_string())
                .split_whitespace()
                .map(|w| w.to_string())
                .collect();
            chat_command(
                cli,
                &words,
                &ChatOptions {
                    no_tools: *no_tools,
                    roots: roots.clone(),
                    approve_class: approve_class.clone(),
                    audit_path: Some(path.clone()),
                    mode_override: if cli.mode.is_none() {
                        Some(Mode::Audit)
                    } else {
                        None
                    },
                    pinned_skills: skills.clone(),
                    no_skills: *no_skills,
                    skills_dirs: skills_dirs.clone(),
                    skills_compat_dirs: skills_compat.clone(),
                    trust_project_skills: *trust_project_skills,
                    allow_missing_tools: *allow_missing_tools,
                    forced_references: references.clone(),
                    guided_tools: audit_guided,
                    session: session.clone(),
                    title: title.clone(),
                    transcript_mode: transcript_flag(*store_transcript, *no_transcript),
                    require_scope: false,
                    auth_profile: None,
                    auth_b_profile: None,
                    engagement: engagement.clone(),
                },
            )
        }
        None => chat_command(cli, &[], &ChatOptions::default()),
    }
}

/// Effective budget limits for this run (D4-4): config budgets, with
/// `--budget-tokens` scaling phase caps and `--no-budget` disabling
/// hard stops. Operator CLI/config only — no prompt path exists.
/// `rustysec tui` (Phase 9, D9-2/D9-3/D9-10): explicit subcommand,
/// global flags apply as in `chat`; --json/--quiet are usage errors;
/// no stdin+stdout TTY exits 2 with a CLI pointer; a build without
/// the default-on `tui` feature reports that instead of hiding the
/// subcommand from help.
fn tui_command(cli: &Cli, skills_compat: &[PathBuf]) -> CliResult<u8> {
    if cli.json || cli.quiet {
        return Err(CliError::new(
            2,
            "--json/--quiet cannot be combined with tui (the TUI is interactive; use usage/chat/session/findings/tools/report for scripted output)",
        ));
    }
    #[cfg(not(feature = "tui"))]
    {
        let _ = cli;
        Err(CliError::new(
            2,
            "this build has no TUI support (built without the default `tui` feature); use the CLI: usage, chat, session list, findings list, tools doctor, report",
        ))
    }
    #[cfg(feature = "tui")]
    {
        // No-TTY check before config load: scripts get the CLI
        // pointer immediately (D9-10).
        rustysec_tui::check_tty(
            std::io::stdin().is_terminal(),
            std::io::stdout().is_terminal(),
        )
        .map_err(|e| CliError::new(2, e))?;
        let loaded = load_config(cli)?;
        require_valid(&loaded)?;
        let cfg = &loaded.config;
        // Scope precedence matches scan/chat: --scope > [scope]
        // scope_file > security.default_scope_path.
        let scope_path = cli
            .scope
            .clone()
            .or_else(|| {
                cfg.scope
                    .scope_file
                    .as_ref()
                    .map(|p| config_load::expand_home(p))
            })
            .or_else(|| {
                cfg.security
                    .default_scope_path
                    .as_ref()
                    .map(|p| config_load::expand_home(p))
            });
        let (scope, scope_source) = match &scope_path {
            Some(path) => {
                let text = std::fs::read_to_string(path).map_err(|e| {
                    CliError::new(2, format!("cannot read scope file {}: {e}", path.display()))
                })?;
                let scope = NetworkScope::parse(&text).map_err(|e| {
                    CliError::new(2, format!("invalid scope file {}: {e}", path.display()))
                })?;
                (Some(scope), Some(path.display().to_string()))
            }
            None => (None, None),
        };
        let limits = budget_limits_for(cli, cfg);
        let tier = cfg
            .models
            .default_tier
            .parse::<Tier>()
            .unwrap_or(Tier::Standard);
        let header = rustysec_tui::Header {
            mode: cfg.agent.mode.clone(),
            autonomy: cfg.agent.autonomy.clone(),
            scope_label: scope
                .as_ref()
                .and_then(|s| s.name.clone())
                .unwrap_or_else(|| "none".to_string()),
            session_label: "latest".to_string(),
            model_label: format!("{} ({})", cfg.models.model_for(tier), tier.as_str()),
            budget_task: limits.task,
            budget_session: limits.session,
            budget_phases: BudgetPhase::all()
                .iter()
                .map(|phase| (phase.as_str().to_string(), limits.phase_limit(*phase)))
                .collect(),
        };
        rustysec_tui::run(rustysec_tui::TuiOptions {
            config: cfg.clone(),
            db_path: loaded.paths.db_path.clone(),
            external: external_settings_from_config(cfg),
            scope,
            scope_source,
            header,
            report_type: cfg.reporting.default_type.clone(),
            report_format: cfg.reporting.format.clone(),
            backend: Box::new(tui_backend::CliBackend::new({
                let mut backend_cli = cli.for_tui_backend();
                backend_cli.skills_compat_dirs = skills_compat.to_vec();
                backend_cli
            })),
        })
        .map_err(|e| CliError::new(2, e))
    }
}

/// Guided audit plan (prompt + pinned local scanners), shared by
/// `audit` and the TUI audit form.
pub(crate) fn guided_audit_plan(
    path: &std::path::Path,
    tools: &[String],
    prompt: Option<&str>,
) -> (Option<String>, Vec<GuidedToolCall>) {
    let audit_prompt = if tools.is_empty() {
        prompt.map(|p| p.to_string())
    } else {
        Some(match prompt {
            Some(custom) => format!(
                "{custom} Deterministic scanner envelopes follow; synthesize only from them, cite evidence IDs, disclose errors and cache status, and never print secret values."
            ),
            None => format!(
                "Summarize the deterministic local scanner results for {}: observations, evidence IDs, errors and cache status. Never print secret values. This is a basic guided review only.",
                path.display()
            ),
        })
    };
    let guided = tools
        .iter()
        .map(|tool| GuidedToolCall {
            tool: tool.clone(),
            arguments: serde_json::json!({"path": path.display().to_string()}),
            targets_from_previous: false,
        })
        .collect();
    (audit_prompt, guided)
}

fn budget_limits_for(cli: &Cli, cfg: &rustysec_core::Config) -> BudgetLimits {
    let mut tracker = BudgetTracker::new(BudgetLimits::from_config(&cfg.budgets));
    if let Some(n) = cli.budget_tokens {
        tracker.override_task(n);
    }
    if cli.no_budget {
        tracker.set_enabled(false);
    }
    *tracker.limits()
}

fn budget_override_detail(cli: &Cli, cfg: &rustysec_core::Config) -> Option<serde_json::Value> {
    if cli.budget_tokens.is_none() && !cli.no_budget {
        return None;
    }
    let limits = budget_limits_for(cli, cfg);
    Some(serde_json::json!({
        "budget_tokens_override": cli.budget_tokens,
        "no_budget": cli.no_budget,
        "old_task_tokens": cfg.budgets.task_tokens,
        "new_task_tokens": limits.task,
        "session_tokens": limits.session,
        "planning_tokens": limits.planning,
        "analysis_tokens": limits.analysis,
        "validation_tokens": limits.validation,
        "reporting_tokens": limits.reporting,
        "hard_stops_enabled": limits.enabled,
    }))
}

fn insert_audit(
    store: &Arc<Mutex<Store>>,
    session_id: &str,
    task_id: &str,
    event_type: &str,
    detail: serde_json::Value,
) {
    if let Ok(store) = store.lock() {
        let _ = store.insert_audit_event(&AuditEventRow {
            id: rustysec_core::new_id("aud"),
            session_id: Some(session_id.to_string()),
            task_id: Some(task_id.to_string()),
            event_type: event_type.to_string(),
            detail_redacted_json: detail.to_string(),
            created_at: rustysec_core::now_rfc3339(),
        });
    }
}

/// Per-run cache hit/miss counters (misses are not persisted; the
/// persisted hit count lives in `cache_entries.hit_count`).
#[derive(Debug, Default)]
struct CacheRunStats {
    hits: std::sync::atomic::AtomicU64,
    misses: std::sync::atomic::AtomicU64,
}
impl CacheRunStats {
    fn hits(&self) -> u64 {
        self.hits.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn misses(&self) -> u64 {
        self.misses.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// `ToolCache` over SQLite `cache_entries` (migration 0003, plan §9).
/// The gate calls this only after scope+approval; expiry is enforced
/// by `cache_get`, LRU eviction runs after every put.
struct StoreToolCache {
    store: Arc<Mutex<Store>>,
    max_bytes: u64,
    stats: Arc<CacheRunStats>,
}
impl ToolCache for StoreToolCache {
    fn get(&mut self, key: &str) -> Option<CachedEnvelope> {
        let now = rustysec_core::now_rfc3339();
        let entry = self
            .store
            .lock()
            .ok()
            .and_then(|store| store.cache_get(key, &now).ok().flatten());
        match entry {
            Some(entry) => entry.payload_json.map(|payload_json| CachedEnvelope {
                payload_json,
                created_at: entry.created_at,
                evidence_id: entry.evidence_id,
            }),
            None => {
                self.stats
                    .misses
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                None
            }
        }
    }
    fn put(&mut self, entry: CacheStoreEntry) {
        if let Ok(store) = self.store.lock() {
            let row = CacheEntry {
                key: entry.key,
                kind: entry.kind.as_str().to_string(),
                tool: Some(entry.tool),
                target: entry.target,
                scope_hash: entry.scope_hash,
                payload_json: Some(entry.payload_json),
                payload_ref: None,
                evidence_id: entry.evidence_id,
                size_bytes: entry.size_bytes,
                created_at: entry.created_at.clone(),
                expires_at: entry.expires_at,
                last_accessed_at: entry.created_at,
                hit_count: 0,
            };
            if store.cache_put(&row).is_ok() {
                let _ = store.cache_evict_lru(self.max_bytes);
            }
        }
    }
    fn delete(&mut self, key: &str) {
        if let Ok(store) = self.store.lock() {
            let _ = store.cache_delete(key);
        }
    }
    fn touch(&mut self, key: &str, now_rfc3339: &str) {
        self.stats
            .hits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Ok(store) = self.store.lock() {
            let _ = store.cache_touch(key, now_rfc3339);
        }
    }
}

/// `EvidenceProvider` over the local evidence store (plan §8). Session
/// confinement is enforced by the tool against the gate session id.
struct StoreEvidenceProvider {
    store: Arc<Mutex<Store>>,
}
impl EvidenceProvider for StoreEvidenceProvider {
    fn fetch(&self, evidence_id: &str) -> Option<EvidenceBlob> {
        let store = self.store.lock().ok()?;
        let (row, content) = store.read_evidence(evidence_id).ok().flatten()?;
        Some(EvidenceBlob {
            session_id: row.session_id,
            content,
        })
    }
}

fn cache_settings_for(cli: &Cli, cfg: &rustysec_core::Config, mode: Mode) -> CacheSettings {
    CacheSettings {
        enabled: cfg.cache.enabled && cfg.cache.tool_output_enabled,
        bypass: cli.no_cache,
        passive_ttl_hours: cfg.cache.passive_ttl_hours,
        active_ttl_hours: cfg.cache.active_ttl_hours,
        mode: mode.as_str().to_string(),
    }
}

/// Hidden benchmark subcommand (plan §12). Refused without an explicit
/// `--mock` or `--live` acknowledgement; the baseline profile exists
/// only inside this harness, never in normal chat (D4-14).
fn benchmark_command(
    cli: &Cli,
    mock: bool,
    live: bool,
    runs: u64,
    out: Option<&std::path::Path>,
) -> CliResult<u8> {
    if mock == live {
        return Err(CliError::new(
            2,
            "benchmark requires exactly one acknowledgement: --mock (deterministic, no network/key) or --live (fresh API key via environment; see docs/live-smoke-phase-4.md)",
        ));
    }
    if !(1..=20).contains(&runs) {
        return Err(CliError::new(
            2,
            "benchmark --runs must be between 1 and 20",
        ));
    }
    if live {
        let loaded = load_config(cli)?;
        require_valid(&loaded)?;
        let key_env = &loaded.config.provider.api_key_env;
        let present = std::env::var(key_env).is_ok_and(|v| !v.trim().is_empty());
        if !present {
            return Err(CliError::new(
                2,
                format!(
                    "live benchmark refused: no API key in {key_env} (environment only, fresh key; never reuse an exposed key). Use --mock for the deterministic harness."
                ),
            ));
        }
        return Err(CliError::new(
            2,
            "live benchmark is not automated in this build; follow docs/live-smoke-phase-4.md / scripts/live-smoke-phase-4.sh with the fresh key so live numbers are recorded from real runs only",
        ));
    }
    let report = benchmark::run_mock(runs as usize).map_err(|e| CliError::new(1, e))?;
    let rendered = if cli.json {
        serde_json::to_string_pretty(&report).unwrap_or_default()
    } else {
        benchmark::render_markdown(&report)
    };
    match out {
        Some(path) => {
            std::fs::write(path, format!("{rendered}\n"))
                .map_err(|e| CliError::new(1, format!("cannot write {}: {e}", path.display())))?;
            if !cli.quiet {
                eprintln!("benchmark report written to {}", path.display());
            }
        }
        None => println!("{rendered}"),
    }
    Ok(0)
}

// ---------------------------------------------------------------- skills ---

/// Operator external-adapter settings from `[tools]` config (Phase 5).
pub(crate) fn external_settings_from_config(cfg: &rustysec_core::Config) -> ExternalSettings {
    let mut settings = ExternalSettings {
        disabled: cfg.tools.disabled_tools.clone(),
        semgrep_registry_opt_in: cfg.tools.semgrep_registry_opt_in,
        rate_per_second: cfg.tools.external_rate_per_second,
        ..ExternalSettings::default()
    };
    for (tool, path) in [
        ("gitleaks_scan", &cfg.tools.gitleaks_path),
        ("semgrep_scan", &cfg.tools.semgrep_path),
        ("subfinder_enum", &cfg.tools.subfinder_path),
        ("httpx_probe", &cfg.tools.httpx_path),
        ("nuclei_scan", &cfg.tools.nuclei_path),
        ("nmap_scan", &cfg.tools.nmap_path),
        ("katana_crawl", &cfg.tools.katana_path),
        ("ffuf_discover", &cfg.tools.ffuf_path),
        ("whatweb_fingerprint", &cfg.tools.whatweb_path),
        ("trivy_scan", &cfg.tools.trivy_path),
        ("dalfox_xss", &cfg.tools.dalfox_path),
        ("archive_urls", &cfg.tools.gau_path),
        ("dns_resolve", &cfg.tools.dnsx_path),
        ("sqlmap_detect", &cfg.tools.sqlmap_path),
    ] {
        if let Some(path) = path {
            settings
                .binary_paths
                .insert(tool.to_string(), config_load::expand_home(path));
        }
    }
    settings.gitleaks_config = cfg
        .tools
        .gitleaks_config
        .as_ref()
        .map(|p| config_load::expand_home(p));
    settings.semgrep_rules_dir = cfg
        .tools
        .semgrep_rules_dir
        .as_ref()
        .map(|p| config_load::expand_home(p));
    settings.nuclei_templates_dir = cfg
        .tools
        .nuclei_templates_dir
        .as_ref()
        .map(|p| config_load::expand_home(p));
    settings.nuclei_custom_templates_dir = cfg
        .tools
        .nuclei_custom_templates_dir
        .as_ref()
        .map(|p| config_load::expand_home(p));
    settings.subfinder_provider_config = cfg
        .tools
        .subfinder_provider_config
        .as_ref()
        .map(|p| config_load::expand_home(p));
    settings.chrome_path = cfg
        .tools
        .chrome_path
        .as_ref()
        .map(|p| config_load::expand_home(p));
    settings.ffuf_wordlist = cfg
        .tools
        .ffuf_wordlist
        .as_ref()
        .map(|p| config_load::expand_home(p));
    settings.ffuf_max_wordlist_entries = cfg.tools.ffuf_max_wordlist_entries;
    settings.trivy_cache_dir = cfg
        .tools
        .trivy_cache_dir
        .as_ref()
        .map(|p| config_load::expand_home(p));
    settings.jsluice_path = cfg
        .tools
        .jsluice_path
        .as_ref()
        .map(|p| config_load::expand_home(p));
    settings.param_wordlist = cfg
        .tools
        .param_wordlist
        .as_ref()
        .map(|p| config_load::expand_home(p));
    settings.ssrf_callback_url = cfg.tools.ssrf_callback_url.clone();
    settings
}

fn available_tool_names(cfg: &rustysec_core::Config) -> std::collections::HashSet<String> {
    let settings = external_settings_from_config(cfg);
    let mut names: std::collections::HashSet<String> = phase5_registry(&settings)
        .available_names()
        .iter()
        .map(|s| s.to_string())
        .collect();
    // Skills may name the binary (e.g. `subfinder`) instead of the
    // adapter tool (`subfinder_enum`); both flip with detection.
    for d in rustysec_tools::external::descriptors(&settings) {
        if d.availability.is_available() {
            names.insert(d.binary.to_string());
        }
    }
    names
}

/// `tools list|doctor` (offline): adapter availability from binary
/// detection + version probes. Missing tools print install hints;
/// nothing is ever auto-installed (SEC-12).
fn tools_command(cli: &Cli, action: &ToolsAction) -> CliResult<u8> {
    let loaded = load_config(cli)?;
    require_valid(&loaded)?;
    let settings = external_settings_from_config(&loaded.config);
    let descriptors = rustysec_tools::external::descriptors(&settings);
    // Auth profile presence (labels/expiry only, DX-12).
    let auth_profiles = rustysec_tools::auth::AuthVault::new(&loaded.paths.data_dir)
        .list()
        .unwrap_or_default();
    if cli.json {
        let items: Vec<serde_json::Value> = descriptors
            .iter()
            .map(|d| {
                serde_json::json!({
                    "tool": d.tool,
                    "binary": d.binary,
                    "risk_class": d.risk_class.as_str(),
                    "cache_class": d.cache_class,
                    "availability": d.availability.label(),
                    "available": d.availability.is_available(),
                    "install_hint": d.install_hint,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "tools": items,
                "auth_profiles": auth_profiles.iter().map(|m| serde_json::json!({
                    "label": m.label, "kind": m.kind.as_str(),
                    "expired": m.expired(rustysec_tools::cache::now_epoch_seconds()),
                })).collect::<Vec<_>>(),
                "ffuf_wordlist": rustysec_tools::wave_b::ffuf_wordlist_status(&settings),
                "trivy_db": rustysec_tools::wave_b::trivy_db_status(&settings),
                "jsluice": rustysec_tools::deep_recon::jsluice_status(&settings),
                "ssrf_callback": match &settings.ssrf_callback_url {
                    Some(url) => serde_json::json!({"mode": "operator-url", "host": url.split('/').nth(2).unwrap_or("")}),
                    None => serde_json::json!({"mode": "loopback-listener"}),
                },
            }))
            .unwrap()
        );
        return Ok(0);
    }
    for d in &descriptors {
        println!(
            "{:<16} binary={:<10} risk={:<16} cache={:<16} {}",
            d.tool,
            d.binary,
            d.risk_class.as_str(),
            d.cache_class,
            d.availability.label()
        );
        if matches!(action, ToolsAction::Doctor) && !d.availability.is_available() {
            println!("                 hint: {}", d.install_hint);
        }
    }
    if matches!(action, ToolsAction::Doctor) {
        let now = rustysec_tools::cache::now_epoch_seconds();
        if auth_profiles.is_empty() {
            println!(
                "auth profiles: none (add with `rustysec --scope scope.toml auth add <label>`)"
            );
        } else {
            for meta in &auth_profiles {
                println!(
                    "auth profile: {} ({}, {})",
                    meta.label,
                    meta.kind.as_str(),
                    rustysec_tools::auth::expiry_phrase(meta.expires_at_epoch, now)
                );
            }
        }
        let wordlist = rustysec_tools::wave_b::ffuf_wordlist_status(&settings);
        if wordlist["configured"].as_bool() == Some(true) {
            if wordlist["ok"].as_bool() == Some(true) {
                println!(
                    "ffuf wordlist: {} ({} entries, operator-supplied)",
                    wordlist["wordlist"]["name"].as_str().unwrap_or("?"),
                    wordlist["wordlist"]["entries"].as_u64().unwrap_or(0)
                );
            } else {
                println!(
                    "ffuf wordlist: configured but invalid: {}",
                    wordlist["error"].as_str().unwrap_or("unknown error")
                );
            }
        } else {
            println!(
                "ffuf wordlist: not configured (set tools.ffuf_wordlist to an operator-supplied local wordlist; never downloaded)"
            );
        }
        let trivy_db = rustysec_tools::wave_b::trivy_db_status(&settings);
        if trivy_db["present"].as_bool() == Some(true) {
            println!(
                "trivy DB: present in {} (age {} day(s){}; offline profile, never downloaded in scan)",
                trivy_db["cache_dir"].as_str().unwrap_or("?"),
                trivy_db["age_days"]
                    .as_u64()
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "unknown".into()),
                if trivy_db["stale"].as_bool() == Some(true) {
                    ", STALE"
                } else {
                    ""
                }
            );
        } else {
            println!(
                "trivy DB: not provisioned in {} (provision as a separate explicit operator step; RustySec never downloads it during a scan)",
                trivy_db["cache_dir"].as_str().unwrap_or("?")
            );
        }
        let jsluice = rustysec_tools::deep_recon::jsluice_status(&settings);
        if jsluice["available"].as_bool() == Some(true) {
            println!(
                "jsluice: available ({}, offline JS analysis for js_analyze)",
                jsluice["path"].as_str().unwrap_or("jsluice")
            );
        } else {
            println!(
                "jsluice: not installed (optional; js_analyze Rust extractor still runs; set tools.jsluice_path)"
            );
        }
        match &settings.ssrf_callback_url {
            Some(url) => println!(
                "ssrf callback: operator-owned listener configured ({}) — public OAST denied",
                url.split('/').nth(2).unwrap_or("?")
            ),
            None => println!(
                "ssrf callback: loopback lab listener (set tools.ssrf_callback_url to your own listener for remote engagements; public OAST denied)"
            ),
        }
        println!(
            "rate cap: {} req/s injected (scope may lower); nuclei templates: {}; semgrep rules: {}",
            settings.rate_per_second,
            settings
                .nuclei_templates_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "user default dir".into()),
            settings
                .semgrep_rules_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| {
                    if settings.semgrep_registry_opt_in {
                        "registry opt-in (p/default)".into()
                    } else {
                        "not configured".into()
                    }
                })
        );
    }
    Ok(0)
}

/// Guided scan (Phase 5 §9, decision 0007): scope required before
/// any model call (exit 3), pinned missing tools exit 6, then the
/// deterministic pipeline (pinned steps, or default subfinder ->
/// httpx -> nuclei over available tools) executes in Rust through
/// the policy gate, followed by one synthesis LLM call.
/// Guided scan plan (scope validation + deterministic pipeline +
/// synthesis prompt), shared by `scan` and the TUI scan form so
/// both run identical guided paths (decision 0007).
pub(crate) fn guided_scan_plan_auth(
    cli: &Cli,
    target: &str,
    tools: &[String],
    quiet: bool,
    auth_profile: Option<&str>,
) -> CliResult<(String, Vec<GuidedToolCall>)> {
    let loaded = load_config(cli)?;
    require_valid(&loaded)?;
    let cfg = &loaded.config;
    let scope_path = cli
        .scope
        .clone()
        .or_else(|| {
            cfg.scope
                .scope_file
                .as_ref()
                .map(|p| config_load::expand_home(p))
        })
        .or_else(|| {
            cfg.security
                .default_scope_path
                .as_ref()
                .map(|p| config_load::expand_home(p))
        });
    let Some(scope_path) = scope_path else {
        return Err(CliError::new(
            3,
            "scan requires a network scope file (--scope scope.toml); network-active work without a declared scope is blocked. Scope is enforcement, not legal permission — only scan targets you are authorized to test.",
        ));
    };
    let scope_text = std::fs::read_to_string(&scope_path).map_err(|e| {
        CliError::new(
            2,
            format!("cannot read scope file {}: {e}", scope_path.display()),
        )
    })?;
    let scope = NetworkScope::parse(&scope_text).map_err(|e| {
        CliError::new(
            2,
            format!("invalid scope file {}: {e}", scope_path.display()),
        )
    })?;
    if !scope.verdict(target).allowed() && !scope.domain_query_verdict(target).allowed() {
        return Err(CliError::new(
            3,
            format!(
                "scan target {target} is not in the configured scope allowlist (or is excluded)"
            ),
        ));
    }
    // Auth binding pre-check (DX-12): fail before any provider
    // call when the profile is unknown/expired/misbound.
    let auth_label = match auth_profile {
        Some(label) => {
            let vault = rustysec_tools::auth::AuthVault::new(&loaded.paths.data_dir);
            let material = vault.load(label).map_err(|e| CliError::new(2, e))?;
            material
                .validate_binding(
                    &scope.hash,
                    &[target.to_string()],
                    rustysec_tools::cache::now_epoch_seconds(),
                )
                .map_err(|e| CliError::new(3, e))?;
            Some(material.model_label(rustysec_tools::cache::now_epoch_seconds()))
        }
        None => None,
    };
    let settings = external_settings_from_config(cfg);
    let descriptors = rustysec_tools::external::descriptors(&settings);
    for tool in tools {
        if !matches!(
            tool.as_str(),
            "subfinder_enum"
                | "httpx_probe"
                | "nuclei_scan"
                | "nmap_scan"
                | "katana_crawl"
                | "ffuf_discover"
                | "whatweb_fingerprint"
                | "dalfox_xss"
                | "archive_urls"
                | "cert_mining"
                | "dns_resolve"
                | "js_analyze"
                | "param_discover"
                | "ssrf_probe"
                | "ssti_probe"
                | "sqlmap_detect"
                | "idor_probe"
                | "race_probe"
                | "cache_probe"
                | "smuggling_probe"
        ) {
            return Err(CliError::new(
                2,
                format!(
                    "unknown scanner tool '{tool}' (subfinder_enum|httpx_probe|nuclei_scan|nmap_scan|katana_crawl|ffuf_discover|whatweb_fingerprint|dalfox_xss|archive_urls|cert_mining|dns_resolve|js_analyze|param_discover|ssrf_probe|ssti_probe|sqlmap_detect|idor_probe|race_probe|cache_probe|smuggling_probe)"
                ),
            ));
        }
        match descriptors.iter().find(|d| d.tool == tool) {
            None => {
                return Err(CliError::new(
                    2,
                    format!(
                        "unknown scanner tool '{tool}' (subfinder_enum|httpx_probe|nuclei_scan|nmap_scan|katana_crawl|ffuf_discover|whatweb_fingerprint|dalfox_xss|archive_urls|cert_mining|dns_resolve|js_analyze|param_discover|ssrf_probe|ssti_probe|sqlmap_detect|idor_probe|race_probe|cache_probe|smuggling_probe)"
                    ),
                ));
            }
            Some(d) if !d.availability.is_available() => {
                return Err(CliError::new(
                    6,
                    format!(
                        "pinned tool {tool} is {} — {}",
                        d.availability.label(),
                        d.install_hint
                    ),
                ));
            }
            _ => {}
        }
    }
    // ffuf pin pre-check (DX-7): operator wordlist must exist and
    // pass pre-flight before any provider call.
    if tools.iter().any(|t| t == "ffuf_discover") {
        let status = rustysec_tools::wave_b::ffuf_wordlist_status(&settings);
        if status["configured"].as_bool() != Some(true) {
            return Err(CliError::new(
                2,
                "ffuf_discover requires tools.ffuf_wordlist set to an operator-supplied local wordlist (never downloaded); run `rustysec tools doctor`",
            ));
        }
        if status["ok"].as_bool() != Some(true) {
            return Err(CliError::new(
                2,
                format!(
                    "ffuf wordlist pre-flight failed: {}",
                    status["error"].as_str().unwrap_or("unknown error")
                ),
            ));
        }
    }
    // Deterministic guided pipeline (decision 0007): pinned steps in
    // operator order, or the default subfinder -> httpx -> nuclei
    // pipeline over available tools. Steps execute in Rust through
    // the policy gate before one synthesis LLM call; hand-off hosts
    // come from the previous envelope, re-checked by the gate.
    let bare_domain = !target.contains("://")
        && !target.contains('/')
        && !target.contains(':')
        && target.parse::<std::net::IpAddr>().is_err();
    let available = |name: &str| {
        descriptors
            .iter()
            .any(|d| d.tool == name && d.availability.is_available())
    };
    let mut guided: Vec<GuidedToolCall> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    if tools.is_empty() {
        if bare_domain && available("subfinder_enum") {
            guided.push(GuidedToolCall {
                tool: "subfinder_enum".into(),
                arguments: serde_json::json!({"domain": target}),
                targets_from_previous: false,
            });
        } else if bare_domain {
            skipped.push("subfinder_enum (missing)".into());
        }
        for name in ["httpx_probe", "nuclei_scan"] {
            if available(name) {
                guided.push(GuidedToolCall {
                    tool: name.into(),
                    arguments: if name == "nuclei_scan" {
                        serde_json::json!({"targets": [target], "profile": "default"})
                    } else {
                        serde_json::json!({"targets": [target]})
                    },
                    targets_from_previous: !guided.is_empty(),
                });
            } else {
                skipped.push(format!("{name} (missing)"));
            }
        }
        if guided.is_empty() {
            return Err(CliError::new(
                6,
                "no scanner tools available for the default scan pipeline; run `rustysec tools doctor` for install hints",
            ));
        }
    } else {
        for (i, tool) in tools.iter().enumerate() {
            let arguments = match tool.as_str() {
                "subfinder_enum" => {
                    if !bare_domain {
                        return Err(CliError::new(
                            2,
                            "subfinder_enum requires a bare domain target (not a URL, host:port, or IP)",
                        ));
                    }
                    serde_json::json!({"domain": target})
                }
                "httpx_probe" | "katana_crawl" => serde_json::json!({"targets": [target]}),
                "nmap_scan" => {
                    serde_json::json!({"targets": [target], "profile": "connect"})
                }
                // Single-target adapters: literal scan target, no
                // hand-off list replacement. ffuf discovers under
                // the target (operator may pass a FUZZ template).
                "ffuf_discover" => {
                    let template = if target.contains("FUZZ") {
                        target.to_string()
                    } else if target.contains("://") {
                        format!("{}/FUZZ", target.trim_end_matches('/'))
                    } else if target.ends_with(":443") {
                        format!("https://{target}/FUZZ")
                    } else if target.contains(':') {
                        format!("http://{target}/FUZZ")
                    } else {
                        format!("https://{target}/FUZZ")
                    };
                    serde_json::json!({"target": template, "mode": "discover"})
                }
                "whatweb_fingerprint" => {
                    serde_json::json!({"target": target, "aggression": 1})
                }
                // Wave D deep-recon pins (plan §7).
                "archive_urls" => {
                    if !bare_domain {
                        return Err(CliError::new(
                            2,
                            "archive_urls requires a bare domain target (not a URL, host:port, or IP)",
                        ));
                    }
                    serde_json::json!({"domain": target, "include_subdomains": true})
                }
                "cert_mining" => {
                    if !bare_domain {
                        return Err(CliError::new(
                            2,
                            "cert_mining requires a bare domain target (not a URL, host:port, or IP)",
                        ));
                    }
                    serde_json::json!({"domain": target})
                }
                "dns_resolve" => {
                    if target.contains("://") || target.contains('/') || target.contains(':') {
                        return Err(CliError::new(
                            2,
                            "dns_resolve requires a bare hostname target",
                        ));
                    }
                    serde_json::json!({"targets": [target]})
                }
                "js_analyze" => {
                    if !target.contains("://") {
                        return Err(CliError::new(
                            2,
                            "js_analyze requires an http(s) JS URL target",
                        ));
                    }
                    serde_json::json!({"targets": [target]})
                }
                "param_discover" => {
                    if !target.contains("://") {
                        return Err(CliError::new(
                            2,
                            "param_discover requires an http(s) URL target (GET profile via guided scan; POST is intrusive tool-call only)",
                        ));
                    }
                    serde_json::json!({"target": target, "method": "GET"})
                }
                // Wave E active-validation pins (plan §8): all
                // intrusive approve-each at the gate; parameterized
                // URL required for ssrf/ssti/sqlmap.
                "ssrf_probe" | "ssti_probe" | "sqlmap_detect" => {
                    if !target.contains("://") || !target.contains('?') {
                        return Err(CliError::new(
                            2,
                            format!(
                                "{tool} guided pin requires a parameterized http(s) URL target (e.g. http://127.0.0.1:8080/vuln/sqli/?id=1)"
                            ),
                        ));
                    }
                    serde_json::json!({"target": target, "method": "GET"})
                }
                "idor_probe" => {
                    if !target.contains("://") {
                        return Err(CliError::new(
                            2,
                            "idor_probe requires an http(s) URL target plus --auth <profile-a> --auth-b <profile-b>",
                        ));
                    }
                    serde_json::json!({"target": target})
                }
                "race_probe" => {
                    if !target.contains("://") {
                        return Err(CliError::new(
                            2,
                            "race_probe requires an http(s) URL target",
                        ));
                    }
                    serde_json::json!({"target": target, "method": "GET", "parallel": 5})
                }
                "cache_probe" | "smuggling_probe" => {
                    if !target.contains("://") {
                        return Err(CliError::new(
                            2,
                            format!("{tool} requires an http(s) URL target"),
                        ));
                    }
                    serde_json::json!({"target": target})
                }
                // Intrusive single-target pin: reflected profile
                // only via guided scan; stored profile is a
                // separate explicit tool call. Requires a
                // parameterized URL (mining denied, DX-11).
                "dalfox_xss" => {
                    if !target.contains("://") || !target.contains('?') {
                        return Err(CliError::new(
                            2,
                            "dalfox_xss guided pin requires a parameterized http(s) URL target (e.g. http://127.0.0.1:8080/vuln/xss/?name=test); parameter mining is denied v1 — use katana inventory to find parameterized endpoints",
                        ));
                    }
                    serde_json::json!({"target": target, "profile": "reflected"})
                }
                _ => serde_json::json!({"targets": [target], "profile": "default"}),
            };
            guided.push(GuidedToolCall {
                tool: tool.clone(),
                arguments,
                targets_from_previous: i > 0
                    && matches!(
                        tool.as_str(),
                        "httpx_probe" | "nuclei_scan" | "katana_crawl" | "nmap_scan"
                    ),
            });
        }
    }
    let steps = guided
        .iter()
        .map(|g| g.tool.as_str())
        .collect::<Vec<_>>()
        .join(", then ");
    if !quiet {
        eprintln!(
            "rustysec: scan plan for {target}: {steps} (deterministic, executed by Rust; one synthesis call){}; rate cap {} req/s; approvals per autonomy; target lists are generated from scope",
            if skipped.is_empty() {
                String::new()
            } else {
                format!("; skipped: {}", skipped.join(", "))
            },
            settings.rate_per_second
        );
    }
    let auth_note = match &auth_label {
        Some(label) => format!(" Authenticated with {label}; header values are never shown."),
        None => String::new(),
    };
    // Wave D coverage disclosure: planned steps vs methodology
    // checklist + missing adapters, in synthesis context (capped).
    let coverage = rustysec_report::knowledge::coverage(
        &[],
        &rustysec_report::knowledge::CoverageInputs {
            executed_tools: guided.iter().map(|g| g.tool.clone()).collect(),
            available_tools: descriptors
                .iter()
                .filter(|d| d.availability.is_available())
                .map(|d| d.tool.to_string())
                .collect(),
            missing_tools: descriptors
                .iter()
                .filter(|d| !d.availability.is_available())
                .map(|d| d.tool.to_string())
                .collect(),
            routed_skills: Vec::new(),
            auth_used: auth_label.is_some(),
            report_generated: false,
            trivy_freshness: None,
        },
    );
    let coverage_line = rustysec_report::knowledge::coverage_context_line(&coverage);
    let prompt = format!(
        "Summarize the deterministic scanner results for the in-scope target {target} (steps: {steps}).{auth_note} {coverage_line} Cite evidence IDs, disclose errors, blocked steps, cache status, coverage gaps, and any session-lost warning, and never invent results or widen scope."
    );
    Ok((prompt, guided))
}
pub(crate) fn scan_command(
    cli: &Cli,
    target: &str,
    tools: &[String],
    options: &ChatOptions,
) -> CliResult<u8> {
    if let Some(engagement) = &options.engagement {
        phase11_cli::check_engagement_binding(cli, engagement, true)?;
    }
    let (prompt, guided) = guided_scan_plan_auth(
        cli,
        target,
        tools,
        cli.quiet,
        options.auth_profile.as_deref(),
    )?;
    let mut options = options.clone();
    options.guided_tools = guided;
    let words: Vec<String> = prompt.split_whitespace().map(|w| w.to_string()).collect();
    chat_command(cli, &words, &options)
}

/// Discovery roots in precedence order (D3-2): --skills-dir flags →
/// [skills] dirs → user dir → project .rustysec/skills (untrusted unless
/// explicitly trusted, D3-3) → bundled paths.skills_dir.
fn skill_roots(
    loaded: &Loaded,
    flag_dirs: &[PathBuf],
    compat_flag_dirs: &[PathBuf],
    trust_project_flag: bool,
) -> Vec<rustysec_skills::SkillRoot> {
    use rustysec_skills::{SkillRoot, Source};
    let cfg = &loaded.config;
    let mut roots = Vec::new();
    for dir in flag_dirs {
        roots.push(SkillRoot {
            path: dir.clone(),
            source: Source::Flag,
            trusted: true,
            explicit: true,
            compat: false,
        });
    }
    // Opt-in compat roots (DC-2): --skills-compat flags, then
    // [skills] compat_dirs. Plain --skills-dir stays strict.
    for dir in compat_flag_dirs {
        roots.push(SkillRoot {
            path: dir.clone(),
            source: Source::Flag,
            trusted: true,
            explicit: true,
            compat: true,
        });
    }
    for dir in &cfg.skills.compat_dirs {
        roots.push(SkillRoot {
            path: config_load::expand_home(dir),
            source: Source::Config,
            trusted: true,
            explicit: true,
            compat: true,
        });
    }
    for dir in &cfg.skills.dirs {
        roots.push(SkillRoot {
            path: config_load::expand_home(dir),
            source: Source::Config,
            trusted: true,
            explicit: true,
            compat: false,
        });
    }
    match &cfg.paths.user_skills_dir {
        Some(dir) => roots.push(SkillRoot {
            path: config_load::expand_home(dir),
            source: Source::User,
            trusted: true,
            explicit: true,
            compat: false,
        }),
        None => roots.push(SkillRoot {
            path: config_load::home_dir().join(".config/rustysec/skills"),
            source: Source::User,
            trusted: true,
            explicit: false,
            compat: false,
        }),
    }
    roots.push(SkillRoot {
        path: PathBuf::from(".rustysec/skills"),
        source: Source::Project,
        trusted: trust_project_flag || cfg.skills.trust_project,
        explicit: false,
        compat: false,
    });
    roots.push(SkillRoot {
        path: config_load::expand_home(&cfg.paths.skills_dir),
        source: Source::Bundled,
        trusted: true,
        explicit: false,
        compat: false,
    });
    roots
}

pub(crate) fn scan_skills(
    loaded: &Loaded,
    flag_dirs: &[PathBuf],
    compat_flag_dirs: &[PathBuf],
    trust_project_flag: bool,
) -> CliResult<rustysec_skills::SkillIndex> {
    let roots = skill_roots(loaded, flag_dirs, compat_flag_dirs, trust_project_flag);
    rustysec_skills::scan_roots(&roots, &available_tool_names(&loaded.config))
        .map_err(|e| CliError::new(2, e))
}

/// Resolve + load instructions/*.md. Explicitly configured dir must exist;
/// the default searches cwd, executable-relative repo locations, and the
/// user config dir. No silent built-in fallback (plan §5.4).
/// Instruction parse cache (D4-9): keyed by directory path + each
/// file's mtime + content hash, process-local. `--no-cache` bypasses.
/// Skill discovery parsing is not cached (documented deviation in
/// decisions 0004); instruction loading is the wired path.
fn load_instructions_cached(
    dir: &std::path::Path,
    bypass: bool,
) -> CliResult<rustysec_skills::InstructionSet> {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Mutex<ParseCache<rustysec_skills::InstructionSet>>> = OnceLock::new();
    if bypass {
        return rustysec_skills::load_instructions(dir).map_err(|e| CliError::new(2, e));
    }
    let mut key_parts: Vec<String> = Vec::new();
    for (stem, _, _) in rustysec_skills::instructions::INSTRUCTION_FILES {
        let path = dir.join(format!("{stem}.md"));
        let Ok(bytes) = std::fs::read(&path) else {
            // Missing/unreadable: let the loader produce the error.
            return rustysec_skills::load_instructions(dir).map_err(|e| CliError::new(2, e));
        };
        let mtime_nanos = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        key_parts.push(parse_cache_key(
            &path.display().to_string(),
            mtime_nanos,
            &sha256_hex(&bytes),
        ));
    }
    let key = parse_cache_key(
        &dir.display().to_string(),
        0,
        &sha256_hex(key_parts.join("\u{1f}").as_bytes()),
    );
    let cache = CACHE.get_or_init(|| Mutex::new(ParseCache::new(8)));
    if let Ok(mut cache) = cache.lock()
        && let Some(hit) = cache.get(&key)
    {
        return Ok(hit.clone());
    }
    let loaded = rustysec_skills::load_instructions(dir).map_err(|e| CliError::new(2, e))?;
    if let Ok(mut cache) = cache.lock() {
        cache.insert(key, loaded.clone());
    }
    Ok(loaded)
}

fn resolve_instructions(cli: &Cli, loaded: &Loaded) -> CliResult<rustysec_skills::InstructionSet> {
    // Live-test fix: resolution must work from any cwd. An explicit
    // relative `paths.instructions_dir` resolves against the config
    // file that supplied it (never the cwd); empty/unset auto-discovers
    // exe-relative ancestors, then the user config dir. If an explicit
    // relative dir does not exist, auto-discovery candidates are still
    // tried before erroring, and the error lists every searched path.
    let configured = loaded.config.paths.instructions_dir.trim();
    let mut candidates: Vec<PathBuf> = Vec::new();
    if !configured.is_empty() {
        let expanded = config_load::expand_home(configured);
        if expanded.is_absolute() {
            candidates.push(expanded);
        } else if let Some(config_file) = loaded.leaf_files.get("paths.instructions_dir") {
            if let Some(parent) = config_file.parent() {
                let base = if parent.is_absolute() {
                    parent.to_path_buf()
                } else {
                    std::env::current_dir()
                        .unwrap_or_else(|_| PathBuf::from("."))
                        .join(parent)
                };
                candidates.push(base.join(&expanded));
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent().map(|p| p.to_path_buf());
        for _ in 0..6 {
            if let Some(d) = &dir {
                candidates.push(d.join("instructions"));
                dir = d.parent().map(|p| p.to_path_buf());
            }
        }
    }
    candidates.push(config_load::home_dir().join(".config/rustysec/instructions"));
    candidates.dedup();
    let mut searched: Vec<String> = Vec::new();
    for candidate in &candidates {
        searched.push(candidate.display().to_string());
        if candidate.join("system.md").is_file() {
            return load_instructions_cached(candidate, cli.no_cache);
        }
    }
    Err(CliError::new(
        2,
        format!(
            "instructions directory not found (searched: {}); set paths.instructions_dir (absolute, or relative to the config file) to the directory containing system.md, security-policy.md, scope-policy.md, token-policy.md, tool-policy.md, reporting-policy.md",
            searched.join(", ")
        ),
    ))
}

fn skills_command(cli: &Cli, action: &SkillsAction) -> CliResult<u8> {
    let loaded = load_config(cli)?;
    require_valid(&loaded)?;
    match action {
        SkillsAction::List {
            all,
            skills_dirs,
            skills_compat,
            trust_project_skills,
        } => {
            let index = scan_skills(&loaded, skills_dirs, skills_compat, *trust_project_skills)?;
            if cli.json {
                let skills: Vec<serde_json::Value> = index
                    .entries
                    .iter()
                    .filter(|e| *all || e.verdict.as_str() != "shadowed")
                    .map(|e| {
                        serde_json::json!({
                            "name": e.name,
                            "version": e.version(),
                            "category": e.category(),
                            "source": e.source.as_str(),
                            "trust": e.trust.as_str(),
                            "verdict": e.verdict.as_str(),
                            "compat": e.compat.is_some(),
                            "missing_tools": e.missing_tools,
                            "path": e.path.display().to_string(),
                            "description": e.metadata.as_ref().map(|m| m.description.clone()),
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "skills": skills,
                        "dirs": index.roots_scanned.iter().map(|(p, s, t, compat)| serde_json::json!({
                            "path": p.display().to_string(), "source": s.as_str(), "trust": t.as_str(), "compat": compat
                        })).collect::<Vec<_>>(),
                    }))
                    .unwrap()
                );
                return Ok(0);
            }
            if index.entries.is_empty() {
                println!("no skills found");
                for (path, source, trust, compat) in &index.roots_scanned {
                    println!(
                        "  searched {} ({}, {}{})",
                        path.display(),
                        source.as_str(),
                        trust.as_str(),
                        if *compat { ", compat" } else { "" }
                    );
                }
                println!(
                    "Add your SKILL.md skills to ~/.config/rustysec/skills/<category>/<name>/ or pass --skills-dir <path>. See skills/README.md for the contract."
                );
                return Ok(0);
            }
            println!(
                "{:<28} {:<8} {:<24} {:<9} {:<10} VERDICT",
                "NAME", "VERSION", "CATEGORY", "SOURCE", "TRUST"
            );
            for entry in &index.entries {
                if !all && entry.verdict.as_str() == "shadowed" {
                    continue;
                }
                let verdict = if entry.missing_tools.is_empty() {
                    entry.verdict.as_str().to_string()
                } else {
                    format!(
                        "{} (missing: {})",
                        entry.verdict.as_str(),
                        entry.missing_tools.join(", ")
                    )
                };
                println!(
                    "{:<28} {:<8} {:<24} {:<9} {:<10} {}",
                    entry.name,
                    entry.version(),
                    entry.category(),
                    entry.source.as_str(),
                    entry.trust.as_str(),
                    verdict
                );
            }
            let (valid, compat, unavailable, invalid, untrusted, shadowed) = index.counts();
            if index.roots_scanned.iter().any(|(_, _, _, c)| *c) {
                println!(
                    "note: compat dirs index only **/SKILL.md; sibling AGENTS.md/SOUL.md/README are not loaded as instructions"
                );
            }
            println!(
                "\n{} skill(s): {valid} valid, {compat} compat, {unavailable} unavailable, {invalid} invalid, {untrusted} untrusted, {shadowed} shadowed",
                index.entries.len()
            );
            Ok(0)
        }
        SkillsAction::Show {
            name,
            body,
            skills_dirs,
            skills_compat,
            trust_project_skills,
        } => {
            let index = scan_skills(&loaded, skills_dirs, skills_compat, *trust_project_skills)?;
            let Some(entry) = index.get(name) else {
                return Err(CliError::new(
                    2,
                    format!("skill `{name}` not found (see `rustysec skills list --all`)"),
                ));
            };
            let issues = rustysec_skills::discovery::full_validate(entry);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "name": entry.name,
                        "path": entry.path.display().to_string(),
                        "source": entry.source.as_str(),
                        "trust": entry.trust.as_str(),
                        "verdict": entry.verdict.as_str(),
                        "missing_tools": entry.missing_tools,
                        "metadata": entry.metadata,
                        "compat": entry.compat,
                        "reference_index": entry.reference_index,
                        "issues": issues,
                    }))
                    .unwrap()
                );
                return Ok(0);
            }
            println!("{} ({})", entry.name, entry.path.display());
            println!(
                "source={} trust={} verdict={}",
                entry.source.as_str(),
                entry.trust.as_str(),
                entry.verdict.as_str()
            );
            if let Some(meta) = &entry.metadata {
                println!("version: {}", meta.version);
                println!("category: {}", meta.category);
                println!("description: {}", meta.description);
                println!("modes: {}", meta.modes.join(", "));
                println!(
                    "required_tools: {}",
                    if meta.required_tools.is_empty() {
                        "(none — knowledge-only)".to_string()
                    } else {
                        meta.required_tools.join(", ")
                    }
                );
                if !meta.optional_tools.is_empty() {
                    println!("optional_tools: {}", meta.optional_tools.join(", "));
                }
                if !meta.dependencies.is_empty() {
                    println!("dependencies: {}", meta.dependencies.join(", "));
                }
                println!("risk_class: {}", meta.risk_class);
                println!(
                    "estimated_context_tokens: {} (body ~{} est.)",
                    meta.estimated_context_tokens, entry.body_est_tokens
                );
                println!(
                    "safety: requires_scope={} approval={}",
                    meta.safety.requires_scope, meta.safety.approval
                );
                println!("output_format: {}", meta.output_format);
                if !meta.references.is_empty() {
                    println!("references: {}", meta.references.join(", "));
                }
            }
            if !entry.missing_tools.is_empty() {
                println!("missing tools: {}", entry.missing_tools.join(", "));
            }
            if let Some(compat) = &entry.compat {
                println!(
                    "compat: derived metadata (body ~{} est. tokens, default slice ~{}; cap 1200)",
                    compat.body_total_tokens, compat.slice_est_tokens
                );
                for field in &compat.derived {
                    println!(
                        "  derived: {}={} (from {})",
                        field.field, field.value, field.source
                    );
                }
                for field in &compat.provenance {
                    println!("  provenance: {}: {}", field.key, field.value);
                }
                if !compat.unmapped_tool_mentions.is_empty() {
                    println!(
                        "  unmapped tool mentions (no adapter, provenance only): {}",
                        compat.unmapped_tool_mentions.join(", ")
                    );
                }
                println!("  sections:");
                for section in &compat.sections {
                    println!(
                        "    {} (~{} tok, --reference {}:{})",
                        section.heading, section.est_tokens, entry.name, section.slug
                    );
                }
            }
            if !entry.reference_index.is_empty() {
                println!(
                    "reference index (metadata only; slices load on demand, cap {} est. tokens):",
                    loaded.config.skills.reference_cap_tokens
                );
                for reference in &entry.reference_index {
                    println!(
                        "  references/{} ({}declared, ~{} est. tokens, {} bytes, hash {}{})",
                        reference.file,
                        if reference.declared { "" } else { "un" },
                        reference.total_est_tokens,
                        reference.size_bytes,
                        reference.hash_prefix,
                        if reference.index_truncated {
                            ", index truncated"
                        } else {
                            ""
                        }
                    );
                    for section in &reference.sections {
                        let mentions = [
                            section.cwe_ids.join(","),
                            section.cve_ids.join(","),
                            section.tool_mentions.join(","),
                        ]
                        .into_iter()
                        .filter(|m| !m.is_empty())
                        .collect::<Vec<_>>()
                        .join(" ");
                        println!(
                            "    {} (~{} tok, --reference {}:{}#{}){}",
                            section.heading,
                            section.est_tokens,
                            entry.name,
                            reference.file,
                            section.slug,
                            if mentions.is_empty() {
                                String::new()
                            } else {
                                format!(" [{mentions}]")
                            }
                        );
                    }
                    if reference.omitted_sections > 0 {
                        println!(
                            "    (+{} section(s) omitted from index by cap)",
                            reference.omitted_sections
                        );
                    }
                }
            }
            for issue in &issues {
                println!("  {}", issue.render());
            }
            if *body {
                match rustysec_skills::discovery::load_skill_body(entry) {
                    Ok(segment) => println!("\n{}", segment.render()),
                    Err(load_issues) => {
                        for issue in &load_issues {
                            eprintln!("rustysec: {}", issue.render());
                        }
                        return Ok(2);
                    }
                }
            }
            Ok(0)
        }
        SkillsAction::Validate {
            strict,
            skills_dirs,
            skills_compat,
            trust_project_skills,
        } => {
            let index = scan_skills(&loaded, skills_dirs, skills_compat, *trust_project_skills)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rustysec_skills::report::report_json(
                        &index,
                        rustysec_skills::report::ReportKind::Validate,
                    ))
                    .unwrap()
                );
            } else {
                print!(
                    "{}",
                    rustysec_skills::report::render_report(
                        &index,
                        rustysec_skills::report::ReportKind::Validate,
                    )
                );
            }
            Ok(rustysec_skills::report::report_exit_code(
                &index,
                rustysec_skills::report::ReportKind::Validate,
                *strict,
            ))
        }
        SkillsAction::Lint {
            skills_dirs,
            skills_compat,
            trust_project_skills,
        } => {
            let index = scan_skills(&loaded, skills_dirs, skills_compat, *trust_project_skills)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rustysec_skills::report::report_json(
                        &index,
                        rustysec_skills::report::ReportKind::Lint,
                    ))
                    .unwrap()
                );
            } else {
                print!(
                    "{}",
                    rustysec_skills::report::render_report(
                        &index,
                        rustysec_skills::report::ReportKind::Lint,
                    )
                );
            }
            Ok(rustysec_skills::report::report_exit_code(
                &index,
                rustysec_skills::report::ReportKind::Lint,
                false,
            ))
        }
        SkillsAction::Explain {
            task,
            skills,
            allow_missing_tools,
            with_model,
            skills_dirs,
            skills_compat,
            trust_project_skills,
        } => {
            let prompt = task.join(" ");
            if prompt.trim().is_empty() {
                return Err(CliError::new(
                    2,
                    "usage: rustysec skills explain \"<task>\" [--mode <mode>] [--skill <name>]",
                ));
            }
            let index = scan_skills(&loaded, skills_dirs, skills_compat, *trust_project_skills)?;
            let mode: Mode = loaded
                .config
                .agent
                .mode
                .parse()
                .map_err(|e: String| CliError::new(2, e))?;
            let autonomy: Autonomy = loaded
                .config
                .agent
                .autonomy
                .parse()
                .map_err(|e: String| CliError::new(2, e))?;
            let classification = rustysec_agent::classify::classify_rules(&prompt, mode);
            let mut decision = rustysec_skills::route(
                &index,
                &rustysec_skills::RoutingInput {
                    prompt: prompt.clone(),
                    mode,
                    autonomy,
                    classification: classification.category.clone(),
                    needs_tools: classification.needs_tools,
                    pinned: skills.clone(),
                    allow_missing_tools: *allow_missing_tools,
                    max_skills: loaded.config.context.max_skills_per_task as usize,
                    has_scope: cli.scope.is_some() || loaded.config.scope.scope_file.is_some(),
                    guided_synthesis: false,
                },
            );
            if *with_model && decision.ambiguous && decision.error.is_none() {
                let cfg = &loaded.config;
                let key = std::env::var(&cfg.provider.api_key_env)
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .ok_or_else(|| {
                        CliError::new(
                            2,
                            format!(
                                "--with-model needs an API key in {} (environment only)",
                                cfg.provider.api_key_env
                            ),
                        )
                    })?;
                let provider = OpenAiCompatibleProvider::new(ProviderSettings {
                    base_url: cfg.provider.base_url.clone(),
                    api_key: key,
                    connect_timeout: Duration::from_secs(cfg.provider.connect_timeout_seconds),
                    first_token_timeout: Duration::from_secs(
                        cfg.provider.first_token_timeout_seconds,
                    ),
                    request_timeout: Duration::from_secs(cfg.provider.request_timeout_seconds),
                    max_retries: cfg.provider.max_retries,
                    include_usage_in_stream: cfg.provider.include_usage_in_stream,
                    tool_calling: cfg.provider.tool_calling,
                })
                .map_err(|f| CliError::new(5, f.error.to_string()))?;
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| CliError::new(1, format!("cannot start async runtime: {e}")))?;
                let request = CompletionRequest {
                    model: cfg.models.model_for(Tier::Cheap).to_string(),
                    messages: vec![Message::user(rustysec_skills::routing::fallback_prompt(
                        &decision, &index, &prompt,
                    ))],
                    tools: Vec::new(),
                    temperature: Some(0.0),
                    max_output_tokens: Some(200),
                };
                if let Ok(outcome) = runtime.block_on(provider.complete(&request)) {
                    if let Some(applied) = rustysec_skills::routing::apply_fallback(
                        &decision,
                        &index,
                        &outcome.content,
                        loaded.config.context.max_skills_per_task as usize,
                    ) {
                        decision = applied;
                    }
                }
            }
            let selected_entries: Vec<&rustysec_skills::SkillEntry> = decision
                .selected
                .iter()
                .filter_map(|name| index.get(name))
                .collect();
            let reference_candidates = rustysec_skills::references::suggest_reference_slices(
                &selected_entries,
                &prompt,
                8,
            );
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "task": prompt,
                        "mode": mode.as_str(),
                        "classification": classification.category,
                        "decision": decision,
                        "reference_candidates": reference_candidates,
                    }))
                    .unwrap()
                );
            } else {
                println!("task: {prompt}");
                println!(
                    "mode={mode} classification={} needs_tools={}",
                    classification.category, classification.needs_tools
                );
                if let Some(error) = &decision.error {
                    println!("routing error: {error}");
                }
                if decision.selected.is_empty() {
                    println!("selected: (none — no skill above threshold)");
                } else {
                    println!("selected: {}", decision.selected.join(", "));
                }
                if decision.ambiguous {
                    println!(
                        "ambiguous: top candidates within margin (cheap-model fallback would run in chat when skills.routing=auto)"
                    );
                }
                if decision.fallback_used {
                    println!("fallback: cheap-model metadata routing used");
                }
                if !reference_candidates.is_empty() {
                    println!("reference slice candidates (metadata only; load explicitly):");
                    for cand in &reference_candidates {
                        println!(
                            "  {} {}#{} (~{} tok, score={}; {}) load: --reference {}",
                            cand.skill,
                            cand.file,
                            cand.section_slug,
                            cand.est_tokens,
                            cand.score,
                            cand.reasons.join("; "),
                            cand.load_hint
                        );
                    }
                }
                for cand in &decision.candidates {
                    let mark = if cand.selected { "*" } else { " " };
                    println!(
                        "{mark} {:<28} score={:<5} {}{}",
                        cand.name,
                        cand.score,
                        cand.reasons.join("; "),
                        cand.excluded
                            .as_ref()
                            .map(|e| format!(" [excluded: {e}]"))
                            .unwrap_or_default()
                    );
                }
            }
            Ok(if decision.error.is_some() { 2 } else { 0 })
        }
        SkillsAction::ExportNative {
            name,
            out,
            skills_dirs,
            skills_compat,
            trust_project_skills,
        } => {
            let index = scan_skills(&loaded, skills_dirs, skills_compat, *trust_project_skills)?;
            let Some(entry) = index.get(name) else {
                return Err(CliError::new(
                    2,
                    format!("skill `{name}` not found (see `rustysec skills list --all`)"),
                ));
            };
            if entry.compat.is_none() {
                return Err(CliError::new(
                    2,
                    format!(
                        "skill `{name}` is not a compat skill (verdict {}); export-native only applies to foreign skills loaded via --skills-compat",
                        entry.verdict.as_str()
                    ),
                ));
            }
            match rustysec_skills::compat::export_native(entry, out) {
                Ok(path) => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({"exported": path.display().to_string(), "name": name})
                        );
                    } else {
                        println!("exported {name} -> {}", path.display());
                        println!(
                            "verify with: rustysec skills validate --skills-dir {}",
                            out.display()
                        );
                    }
                    Ok(0)
                }
                Err(e) => Err(CliError::new(2, e)),
            }
        }
    }
}

// ---------------------------------------------------------------- config ---

fn config_command(cli: &Cli, action: &ConfigAction) -> CliResult<u8> {
    let loaded = load_config(cli)?;
    match action {
        ConfigAction::Path => {
            println!("user config:    {}", loaded.paths.user_config.display());
            println!(
                "project config: {} ({})",
                loaded.paths.project_config.display(),
                if loaded.paths.project_config.exists() {
                    "present"
                } else {
                    "absent"
                }
            );
            println!("data dir:       {}", loaded.paths.data_dir.display());
            println!("database:       {}", loaded.paths.db_path.display());
            for f in &loaded.files_used {
                println!("loaded:         {}", f.display());
            }
            Ok(0)
        }
        ConfigAction::Show => {
            let (errors, warnings) = loaded.config.validate();
            if cli.json {
                let mut map = BTreeMap::new();
                for (path, value) in flatten(&loaded.config) {
                    map.insert(
                        path.clone(),
                        serde_json::json!({
                            "value": value.trim_matches('"'),
                            "source": loaded.sources.get(&path).cloned().unwrap_or_else(|| "default".into()),
                        }),
                    );
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "config": map,
                        "unknown_keys": loaded.unknown_keys,
                        "secret_violations": loaded.secret_violations,
                        "errors": errors,
                        "warnings": warnings,
                    }))
                    .unwrap()
                );
                return Ok(0);
            }
            for (path, value) in flatten(&loaded.config) {
                let source = loaded
                    .sources
                    .get(&path)
                    .map(|s| s.as_str())
                    .unwrap_or("default");
                // Budgets/cache/context are live in Phase 4; only the
                // reporting section remains inert (Phase 8).
                let inert = if path.starts_with("reporting.") {
                    " (inert; reporting arrives in Phase 8)"
                } else {
                    ""
                };
                println!("{path} = {value}  [{source}]{inert}");
            }
            let key_env = &loaded.config.provider.api_key_env;
            let key_state = match std::env::var(key_env) {
                Ok(v) if !v.is_empty() => format!("[set via {key_env}]"),
                _ => format!("[not set; export {key_env} to chat]"),
            };
            println!("provider.api_key = {key_state}");
            for k in &loaded.unknown_keys {
                eprintln!("rustysec: warning: unknown config key: {k}");
            }
            for v in &loaded.secret_violations {
                eprintln!(
                    "rustysec: warning: {v} contains a secret value in a config file (masked above); remove it and use {key_env}"
                );
            }
            for w in &warnings {
                eprintln!("rustysec: warning: {w}");
            }
            for e in &errors {
                eprintln!("rustysec: error: {e}");
            }
            Ok(0)
        }
        ConfigAction::Validate => {
            require_valid(&loaded)?;
            println!("config is valid");
            Ok(0)
        }
        ConfigAction::Init => {
            let target = cli
                .config
                .clone()
                .unwrap_or_else(|| loaded.paths.user_config.clone());
            if target.exists() {
                return Err(CliError::new(
                    2,
                    format!(
                        "refusing to overwrite existing config: {}",
                        target.display()
                    ),
                ));
            }
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    CliError::new(1, format!("cannot create {}: {e}", parent.display()))
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
            std::fs::write(&target, EXAMPLE_CONFIG)
                .map_err(|e| CliError::new(1, format!("cannot write {}: {e}", target.display())))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600));
            }
            println!("wrote example config to {}", target.display());
            println!("Next: set provider.base_url and model names, then export your API key:");
            println!(
                "  export {}=\"<your key>\"",
                loaded.config.provider.api_key_env
            );
            println!("Note: chat content is sent to the provider endpoint you configure.");
            Ok(0)
        }
    }
}

// ----------------------------------------------------------------- usage ---

fn fmt_cost(cost: f64, priced: bool) -> String {
    if !priced {
        return "cost n/a (pricing not configured)".to_string();
    }
    if cost >= 0.0001 {
        format!("est. cost ${cost:.4}")
    } else {
        format!("est. cost ${cost:.6}")
    }
}

fn any_pricing(loaded: &Loaded) -> bool {
    let p = &loaded.config.models.pricing;
    p.cheap_input > 0.0
        || p.cheap_output > 0.0
        || p.standard_input > 0.0
        || p.standard_output > 0.0
        || p.strong_input > 0.0
        || p.strong_output > 0.0
}

fn totals_json(t: &Totals) -> serde_json::Value {
    serde_json::json!({
        "calls": t.calls,
        "records": t.records,
        "input_tokens": t.input_tokens,
        "output_tokens": t.output_tokens,
        "cached_tokens": t.cached_tokens,
        "estimated_cost_usd": t.estimated_cost_usd,
        "estimated_records": t.estimated_records,
    })
}

fn group_rows(rows: &[UsageRow], key: impl Fn(&UsageRow) -> String) -> Vec<(String, Totals)> {
    let mut map: BTreeMap<String, Vec<UsageRow>> = BTreeMap::new();
    for r in rows {
        map.entry(key(r)).or_default().push(r.clone());
    }
    map.into_iter()
        .map(|(k, v)| (k, rustysec_storage::totals_of(&v)))
        .collect()
}

fn usage_command(cli: &Cli, session: &Option<String>, since: &Option<String>) -> CliResult<u8> {
    let loaded = load_config(cli)?;
    require_valid(&loaded)?;
    if let Some(s) = since {
        rustysec_core::validate_date(s).map_err(|e| CliError::new(2, e))?;
    }
    let priced = any_pricing(&loaded);
    let limits = budget_limits_for(cli, &loaded.config);
    // Open the store once: rows + Phase 4 aggregates (by phase/task,
    // cache stats, estimator delta) all read from it, offline.
    let store = if loaded.paths.db_path.exists() {
        Some(Store::open(&loaded.paths.db_path).map_err(|e| CliError::new(1, e.to_string()))?)
    } else {
        None
    };
    let mut rows: Vec<UsageRow> = match &store {
        Some(store) => store
            .usage_rows(session.as_deref())
            .map_err(|e| CliError::new(1, e.to_string()))?,
        None => Vec::new(),
    };
    if let Some(s) = since {
        rows.retain(|r| rustysec_core::local_date_of(&r.created_at) >= *s);
    }
    let totals = rustysec_storage::totals_of(&rows);
    // Aggregates respect --since by grouping the filtered rows; without
    // --since they come from the storage aggregation queries.
    let by_phase: Vec<(String, Totals)> = match (&store, since) {
        (Some(store), None) => store
            .usage_by_phase(session.as_deref())
            .map_err(|e| CliError::new(1, e.to_string()))?
            .into_iter()
            .map(|g| (g.key, g.totals))
            .collect(),
        _ => group_rows(&rows, |r| r.phase.clone()),
    };
    let by_task: Vec<(String, Totals)> = match (&store, session, since) {
        (Some(store), Some(session_id), None) => store
            .usage_by_task(session_id)
            .map_err(|e| CliError::new(1, e.to_string()))?
            .into_iter()
            .map(|g| (g.key, g.totals))
            .collect(),
        (_, Some(_), _) => group_rows(&rows, |r| r.task_id.clone()),
        _ => Vec::new(),
    };
    let cache_stats = match &store {
        Some(store) => store
            .cache_stats(&rustysec_core::now_rfc3339())
            .unwrap_or_default(),
        None => Default::default(),
    };
    let estimator = match (&store, since) {
        (Some(store), None) => store
            .estimator_delta(session.as_deref())
            .unwrap_or_default(),
        _ => {
            // Same computation over the filtered rows.
            let mut input: Vec<f64> = Vec::new();
            let mut output: Vec<f64> = Vec::new();
            for r in &rows {
                if r.estimated {
                    continue;
                }
                if let Some(est) = r.est_input_tokens
                    && r.input_tokens > 0
                {
                    input
                        .push((est as f64 - r.input_tokens as f64) / r.input_tokens as f64 * 100.0);
                }
                if let Some(est) = r.est_output_tokens
                    && r.output_tokens > 0
                {
                    output.push(
                        (est as f64 - r.output_tokens as f64) / r.output_tokens as f64 * 100.0,
                    );
                }
            }
            let median = |v: &mut Vec<f64>| -> Option<f64> {
                if v.is_empty() {
                    return None;
                }
                v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                Some(v[v.len() / 2])
            };
            rustysec_storage::EstimatorDelta {
                input_samples: input.len() as u64,
                median_input_delta_percent: median(&mut input),
                output_samples: output.len() as u64,
                median_output_delta_percent: median(&mut output),
            }
        }
    };
    // Live-test fix: budget caps are per session/task, so compare
    // them only against the latest (or selected) session/task.
    // All-time totals are reported separately, never vs a cap.
    let latest_row = rows.iter().max_by(|a, b| a.created_at.cmp(&b.created_at));
    let latest_session_id = session
        .clone()
        .or_else(|| latest_row.map(|r| r.session_id.clone()));
    let latest_task_id = rows
        .iter()
        .filter(|r| Some(&r.session_id) == latest_session_id.as_ref())
        .max_by(|a, b| a.created_at.cmp(&b.created_at))
        .map(|r| r.task_id.clone());
    let sum_used = |pred: &dyn Fn(&UsageRow) -> bool| -> u64 {
        rows.iter()
            .filter(|r| pred(r))
            .map(|r| r.input_tokens + r.output_tokens)
            .sum()
    };
    let latest_session_used = sum_used(&|r| Some(&r.session_id) == latest_session_id.as_ref());
    let latest_task_used = sum_used(&|r| {
        Some(&r.session_id) == latest_session_id.as_ref()
            && Some(&r.task_id) == latest_task_id.as_ref()
    });
    let phase_used = |phase: &str| -> u64 {
        sum_used(&|r| {
            r.phase == phase
                && Some(&r.session_id) == latest_session_id.as_ref()
                && Some(&r.task_id) == latest_task_id.as_ref()
        })
    };
    let budgets_json = serde_json::json!({
        "enabled": limits.enabled,
        "override": budget_override_detail(cli, &loaded.config),
        "session": {
            "used": latest_session_used,
            "limit": limits.session,
            "remaining": limits.session.saturating_sub(latest_session_used),
            "scope": if session.is_some() { "selected session" } else { "latest session" },
            "session_id": latest_session_id,
        },
        "latest_session": {
            "session_id": latest_session_id,
            "used": latest_session_used,
            "limit": limits.session,
            "remaining": limits.session.saturating_sub(latest_session_used),
        },
        "latest_task": {
            "session_id": latest_session_id,
            "task_id": latest_task_id,
            "used": latest_task_used,
            "limit": limits.task,
            "remaining": limits.task.saturating_sub(latest_task_used),
        },
        "all_time": {
            "used": totals.input_tokens + totals.output_tokens,
            "scope": "all recorded usage (not compared to per-session/task caps)",
        },
        "task_limit": limits.task,
        "phases": BudgetPhase::all().iter().map(|phase| {
            let used = phase_used(phase.as_str());
            let limit = limits.phase_limit(*phase);
            serde_json::json!({
                "phase": phase.as_str(),
                "used": used,
                "limit": limit,
                "remaining": limit.saturating_sub(used),
                "scope": "latest task",
            })
        }).collect::<Vec<_>>(),
        "soft_warning_fraction": limits.soft_fraction,
        "output_reserve_tokens": limits.output_reserve,
    });
    // Misses are tracked per run only and are not persisted, so a
    // standalone `usage` invocation reports persisted hits and labels
    // the hit rate as unavailable rather than inventing it.
    let cache_json = serde_json::json!({
        "entries": cache_stats.entries,
        "total_bytes": cache_stats.total_bytes,
        "hits": cache_stats.hits,
        "expired_entries": cache_stats.expired_entries,
        "misses": serde_json::Value::Null,
        "hit_rate": serde_json::Value::Null,
        "note": "hits are persisted cache_entries hit counts; misses are tracked per run only, so no hit rate is reported here",
    });
    let estimator_json = serde_json::json!({
        "version": ESTIMATOR_VERSION,
        "input_samples": estimator.input_samples,
        "median_input_delta_percent": estimator.median_input_delta_percent,
        "output_samples": estimator.output_samples,
        "median_output_delta_percent": estimator.median_output_delta_percent,
    });

    if cli.json {
        let by_model = group_rows(&rows, |r| format!("{} ({})", r.model, r.tier));
        let by_day = group_rows(&rows, |r| rustysec_core::local_date_of(&r.created_at));
        let records: Vec<serde_json::Value> = rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "schema_version": "usage-record/v1",
                    "id": r.id,
                    "session_id": r.session_id,
                    "task_id": r.task_id,
                    "agent_id": "main",
                    "provider": r.provider,
                    "model": r.model,
                    "tier": r.tier,
                    "phase": r.phase,
                    "input_tokens": r.input_tokens,
                    "output_tokens": r.output_tokens,
                    "cached_tokens": r.cached_tokens,
                    "estimated_cost_usd": r.estimated_cost_usd,
                    "estimated": r.estimated,
                    "api_calls": r.api_calls,
                    "latency_ms": r.latency_ms,
                    "routing_reason": r.routing_reason,
                    "est_input_tokens": r.est_input_tokens,
                    "est_output_tokens": r.est_output_tokens,
                    "created_at": r.created_at,
                })
            })
            .collect();
        let group_json = |groups: &[(String, Totals)], key_name: &str| -> Vec<serde_json::Value> {
            groups
                .iter()
                .map(|(k, t)| {
                    let mut v = totals_json(t);
                    v[key_name] = serde_json::json!(k);
                    v
                })
                .collect()
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "totals": totals_json(&totals),
                "by_model": group_json(&by_model, "model_tier"),
                "by_day": group_json(&by_day, "day"),
                "by_phase": group_json(&by_phase, "phase"),
                "by_task": group_json(&by_task, "task_id"),
                "cache": cache_json,
                "budgets": budgets_json,
                "estimator": estimator_json,
                "records": records,
            }))
            .unwrap()
        );
        return Ok(0);
    }
    if rows.is_empty() {
        println!("no usage recorded yet");
    } else {
        println!(
            "calls={} records={} in={} out={} cached={} {}",
            totals.calls,
            totals.records,
            totals.input_tokens,
            totals.output_tokens,
            totals.cached_tokens,
            fmt_cost(totals.estimated_cost_usd, priced)
        );
        let by_model = group_rows(&rows, |r| format!("{} ({})", r.model, r.tier));
        let by_day = group_rows(&rows, |r| rustysec_core::local_date_of(&r.created_at));
        println!("\nby model:");
        for (k, t) in &by_model {
            println!(
                "  {k}: calls={} in={} out={} cached={} {}",
                t.calls,
                t.input_tokens,
                t.output_tokens,
                t.cached_tokens,
                fmt_cost(t.estimated_cost_usd, priced)
            );
        }
        println!("\nby day (local):");
        for (k, t) in &by_day {
            println!(
                "  {k}: calls={} in={} out={} cached={} {}",
                t.calls,
                t.input_tokens,
                t.output_tokens,
                t.cached_tokens,
                fmt_cost(t.estimated_cost_usd, priced)
            );
        }
        println!("\nby phase:");
        for (k, t) in &by_phase {
            println!(
                "  {k}: calls={} in={} out={} cached={} {}",
                t.calls,
                t.input_tokens,
                t.output_tokens,
                t.cached_tokens,
                fmt_cost(t.estimated_cost_usd, priced)
            );
        }
        if session.is_some() {
            println!("\nby task:");
            for (k, t) in &by_task {
                println!(
                    "  {k}: calls={} in={} out={} cached={} {}",
                    t.calls,
                    t.input_tokens,
                    t.output_tokens,
                    t.cached_tokens,
                    fmt_cost(t.estimated_cost_usd, priced)
                );
            }
        }
        if totals.estimated_records > 0 {
            println!(
                "\nincludes {} estimated record(s) (provider did not report usage)",
                totals.estimated_records
            );
        }
    }
    println!(
        "cache: hits={} entries={} bytes={} expired={} (persisted hits only; misses tracked per run, hit rate not reported here)",
        cache_stats.hits, cache_stats.entries, cache_stats.total_bytes, cache_stats.expired_entries
    );
    println!(
        "all-time recorded usage: {} tokens (not compared to per-session/task caps)",
        totals.input_tokens + totals.output_tokens
    );
    println!(
        "budgets{}: {} session {}/{} tokens (remaining {}), latest task {}/{} tokens (remaining {}){}",
        if limits.enabled {
            ""
        } else {
            " (hard stops disabled: --no-budget)"
        },
        if session.is_some() {
            "selected"
        } else {
            "latest"
        },
        latest_session_used,
        limits.session,
        limits.session.saturating_sub(latest_session_used),
        latest_task_used,
        limits.task,
        limits.task.saturating_sub(latest_task_used),
        if cli.budget_tokens.is_some() {
            " (override)"
        } else {
            ""
        }
    );
    for phase in BudgetPhase::all() {
        let used = phase_used(phase.as_str());
        let limit = limits.phase_limit(phase);
        println!(
            "  phase {} (latest task): {}/{} tokens (remaining {})",
            phase.as_str(),
            used,
            limit,
            limit.saturating_sub(used)
        );
    }
    match estimator.median_input_delta_percent {
        Some(delta) => println!(
            "estimator: median input delta {:+.1}% vs provider-reported ({}, n={})",
            delta, ESTIMATOR_VERSION, estimator.input_samples
        ),
        None => println!(
            "estimator: no samples with both estimate and provider-reported usage yet ({})",
            ESTIMATOR_VERSION
        ),
    }
    Ok(0)
}
// ------------------------------------------------------------------ chat ---

/// Phase 9 TUI hooks: when present, task output goes to the UI
/// bridge instead of stdout/stderr, approvals come from the modal
/// bridge, and cancellation is cooperative (D9-16). The agent loop,
/// gate, budgets, and accounting are identical to the CLI path.
pub(crate) struct UiHooks {
    pub(crate) on_event: Arc<dyn Fn(&AgentEvent) + Send + Sync>,
    pub(crate) approval: Option<Box<dyn ApprovalHandler + Send>>,
    pub(crate) cancel: CancelToken,
}

pub(crate) struct ChatContext {
    pub(crate) loaded: Loaded,
    pub(crate) tier: Tier,
    pub(crate) model: String,
    pub(crate) routing_reason: String,
    pub(crate) provider: OpenAiCompatibleProvider,
    pub(crate) store: Arc<Mutex<Store>>,
    pub(crate) session_id: String,
    pub(crate) task_id: String,
    pub(crate) mode: Mode,
    pub(crate) autonomy: Autonomy,
    pub(crate) tools_enabled: bool,
    pub(crate) gate: Option<PolicyGate>,
    pub(crate) roots_display: Vec<String>,
    pub(crate) scope_summary: String,
    pub(crate) agent_history: Vec<(String, String)>,
    pub(crate) tasks_started: u64,
    pub(crate) instructions: rustysec_skills::InstructionSet,
    pub(crate) skill_index: Option<rustysec_skills::SkillIndex>,
    pub(crate) options: ChatOptions,
    pub(crate) has_scope: bool,
    /// Effective Phase 4 budget limits for this run (D4-4).
    pub(crate) budget_limits: BudgetLimits,
    pub(crate) user_tier_override: Option<Tier>,
    /// Per-run cache hit/miss counters shared with the adapter.
    pub(crate) cache_stats: Arc<CacheRunStats>,
    /// Budget tracker for plain chat (agent tasks build their own,
    /// seeded from persisted session totals).
    pub(crate) plain_tracker: BudgetTracker,
    /// Phase 6 project link (scope/audit-root/manual hash project).
    pub(crate) project_id: Option<String>,
    /// Phase 11 Wave A bound engagement (id, name), if any.
    pub(crate) engagement: Option<(String, String)>,
    /// Phase 6 transcript mode: summary|full|off (disclosed).
    pub(crate) transcript_mode: String,
    /// Phase 6 resume rehydration segment (resumed sessions only).
    pub(crate) resume_context: Option<String>,
    /// Phase 6 memory segment for the current task (per prompt).
    pub(crate) memory_context: Option<String>,
    /// Phase 6 findings-sink touched state for checkpointing.
    pub(crate) touched: Arc<Mutex<phase6_cli::Touched>>,
    /// Current task id cell shared with the findings sink.
    pub(crate) task_id_cell: Arc<Mutex<String>>,
    pub(crate) task_started_at: String,
    /// Whether the session title is already set (auto-title once).
    pub(crate) title_set: bool,
    /// Last plain-chat assistant text (checkpoint on interrupt).
    pub(crate) last_plain_text: String,
    /// Phase 9 TUI hooks (None on the CLI path).
    pub(crate) ui: Option<UiHooks>,
    /// Per-task guided pins set by the TUI backend (scan/audit forms).
    pub(crate) next_guided: Option<Vec<GuidedToolCall>>,
    /// Persistent plain-chat history for TUI submits.
    #[cfg(feature = "tui")]
    pub(crate) plain_history: Vec<Message>,
    /// Last task outcome summary/termination/exit (TUI Finished event).
    pub(crate) last_summary: String,
    pub(crate) last_termination: String,
    pub(crate) last_exit: u8,
    pub(crate) last_tool_calls: u64,
    pub(crate) last_blocked_calls: u64,
    pub(crate) last_cache_hits: u64,
}

impl ChatContext {
    pub(crate) fn suppress_output(&self) -> bool {
        self.ui.is_some()
    }
}

/// Storage-backed audit sink: approvals, executions, audit events (SEC-8).
pub(crate) struct StoreAuditSink {
    pub(crate) store: Arc<Mutex<Store>>,
}
impl AuditSink for StoreAuditSink {
    fn audit(&mut self, record: &AuditRecord) -> Result<(), String> {
        self.store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?
            .insert_audit_event(&AuditEventRow {
                id: record.id.clone(),
                session_id: record.session_id.clone(),
                task_id: record.task_id.clone(),
                event_type: record.event_type.clone(),
                detail_redacted_json: record.detail_redacted_json.clone(),
                created_at: record.created_at.clone(),
            })
            .map_err(|e| e.to_string())
    }
    fn approval(&mut self, record: &ApprovalRecord) -> Result<(), String> {
        self.store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?
            .insert_approval(&ApprovalRow {
                id: record.id.clone(),
                session_id: record.session_id.clone(),
                task_id: record.task_id.clone(),
                tool: record.tool.clone(),
                target: record.target.clone(),
                risk_class: record.risk_class.clone(),
                decision: record.decision.clone(),
                scope_hash: record.scope_hash.clone(),
                decided_at: record.decided_at.clone(),
            })
            .map_err(|e| e.to_string())
    }
    fn execution(&mut self, record: &ExecutionRecord) -> Result<(), String> {
        self.store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?
            .insert_tool_execution(&ToolExecutionRow {
                id: record.id.clone(),
                session_id: record.session_id.clone(),
                task_id: record.task_id.clone(),
                agent_id: "main".to_string(),
                tool: record.tool.clone(),
                risk_class: record.risk_class.clone(),
                args_redacted_json: record.args_redacted_json.clone(),
                target: record.target.clone(),
                scope_verdict: record.scope_verdict.clone(),
                scope_hash: record.scope_hash.clone(),
                approval_id: record.approval_id.clone(),
                status: record.status.clone(),
                error_code: record.error_code.clone(),
                duration_ms: record.duration_ms,
                exit_status: record.exit_status,
                evidence_id: record.evidence_id.clone(),
                cached: record.cached,
                created_at: record.created_at.clone(),
            })
            .map_err(|e| e.to_string())
    }
}

/// Storage-backed evidence sink: raw output to 0700/0600 files, never context.
pub(crate) struct StoreEvidenceSink {
    pub(crate) store: Arc<Mutex<Store>>,
    pub(crate) session_id: String,
}
impl EvidenceSink for StoreEvidenceSink {
    fn store(
        &mut self,
        execution_id: &str,
        raw: &[u8],
        truncated: bool,
        contains_secret_patterns: bool,
    ) -> Result<String, String> {
        let evidence_id = rustysec_core::new_id("ev");
        let sha = sha256_hex(raw);
        self.store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?
            .write_evidence(
                &self.session_id,
                Some(execution_id),
                &evidence_id,
                raw,
                &sha,
                truncated,
                contains_secret_patterns,
            )
            .map_err(|e| e.to_string())?;
        Ok(evidence_id)
    }
}

/// Usage recorder for agent model calls (planning/analysis phases).
struct CliUsageRecorder {
    store: Arc<Mutex<Store>>,
    session_id: String,
    task_id: String,
    provider_kind: String,
    pricing: rustysec_core::config::Pricing,
}
impl UsageRecorder for CliUsageRecorder {
    fn record(&mut self, event: &UsageEvent) -> Result<RecordedUsage, String> {
        let (record, outcome) = build_record(RecordParams {
            session_id: &self.session_id,
            task_id: &self.task_id,
            provider: &self.provider_kind,
            model: &event.model,
            tier: event.tier,
            phase: &event.phase,
            input_tokens: event.input_tokens,
            output_tokens: event.output_tokens,
            cached_tokens: event.cached_tokens,
            estimated: event.estimated,
            latency_ms: event.latency_ms,
            routing_reason: Some(event.routing_reason.clone()),
            est_input_tokens: event.est_input_tokens,
            est_output_tokens: event.est_output_tokens,
            pricing: &self.pricing,
        });
        self.store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?
            .insert_usage(&UsageRow {
                id: record.id.clone(),
                session_id: record.session_id.clone(),
                task_id: record.task_id.clone(),
                provider: record.provider.clone(),
                model: record.model.clone(),
                tier: record.tier.clone(),
                phase: record.phase.clone(),
                input_tokens: record.input_tokens,
                output_tokens: record.output_tokens,
                cached_tokens: record.cached_tokens,
                estimated_cost_usd: record.estimated_cost_usd,
                estimated: record.estimated,
                api_calls: record.api_calls,
                latency_ms: record.latency_ms,
                routing_reason: record.routing_reason.clone(),
                est_input_tokens: record.est_input_tokens,
                est_output_tokens: record.est_output_tokens,
                created_at: record.created_at.clone(),
            })
            .map_err(|e| e.to_string())?;
        Ok(RecordedUsage {
            json: serde_json::to_value(&record).unwrap_or(serde_json::Value::Null),
            cost_usd: record.estimated_cost_usd,
            priced: outcome.priced,
        })
    }
}

fn parse_decision(input: &str) -> ApprovalDecision {
    match input.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => ApprovalDecision::Once,
        "s" | "session" => ApprovalDecision::Session,
        "a" | "abort" => ApprovalDecision::Abort,
        _ => ApprovalDecision::Deny,
    }
}

fn decision_name(d: ApprovalDecision) -> &'static str {
    match d {
        ApprovalDecision::Once => "approved-once",
        ApprovalDecision::Session => "approved-session",
        ApprovalDecision::Deny => "denied",
        ApprovalDecision::Abort => "aborted",
    }
}

fn render_approval_prompt(request: &ApprovalRequest) -> String {
    format!(
        "\nApproval required: {} (risk: {}, scope: {})\n  target: {}\n  args: {}\n  session tokens so far: {}\nApprove? [y] once  [s] session (this class+target)  [n] deny (default)  [a] abort task\n> ",
        request.tool,
        request.risk_class.as_str(),
        request.scope_verdict.as_str(),
        request.target.as_deref().unwrap_or("-"),
        rustysec_core::redact::redact(&request.args_redacted.to_string()),
        request.session_tokens,
    )
}

/// Interactive approval via /dev/tty when available (so piped prompts still
/// prompt on the terminal), else stdin when it is a TTY. Otherwise deny:
/// non-interactive runs fail closed (SEC-5).
pub(crate) struct CliApproval {
    pub(crate) json: bool,
}
impl ApprovalHandler for CliApproval {
    fn request(&mut self, request: &ApprovalRequest) -> ApprovalDecision {
        if self.json {
            println!(
                "{}",
                serde_json::json!({
                    "event": "approval_requested",
                    "tool": request.tool,
                    "target": request.target,
                    "risk_class": request.risk_class.as_str(),
                    "scope_verdict": request.scope_verdict.as_str(),
                    "args": request.args_redacted,
                })
            );
            let _ = std::io::stdout().flush();
        }
        let prompt = render_approval_prompt(request);
        let decision = read_approval(&prompt);
        if self.json {
            println!(
                "{}",
                serde_json::json!({
                    "event": "approval_decided",
                    "tool": request.tool,
                    "decision": decision_name(decision),
                })
            );
            let _ = std::io::stdout().flush();
        }
        decision
    }
}

fn read_approval(prompt: &str) -> ApprovalDecision {
    use std::io::BufRead;
    // Only treat /dev/tty as interactive when this process is attached to a
    // terminal; piped/CI runs must fail closed, never block on a stray tty.
    let attached = std::io::stdin().is_terminal() || std::io::stderr().is_terminal();
    if attached
        && let Ok(mut tty) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
    {
        let _ = tty.write_all(prompt.as_bytes());
        let _ = tty.flush();
        let mut line = String::new();
        let mut reader = std::io::BufReader::new(tty);
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return ApprovalDecision::Deny;
        }
        return parse_decision(&line);
    }
    if std::io::stdin().is_terminal() {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
            return ApprovalDecision::Deny;
        }
        return parse_decision(&line);
    }
    eprintln!(
        "rustysec: approval required but no interactive terminal is available; denying (fail-closed). Use --approve-class <risk-class> to pre-approve a class for this run."
    );
    ApprovalDecision::Deny
}

/// Prepare a chat/agent context: config, scope, resume pre-checks
/// (zero provider calls on failure), provider construction, session
/// and gate setup. Shared by the chat, scan, and audit commands and
/// the Phase 9 TUI backend (which calls this only on submit, never
/// while browsing). The `ui` hooks suppress terminal output and
/// route events, approvals, and cancellation to the TUI bridge.
pub(crate) fn prepare_chat(
    cli: &Cli,
    options: &ChatOptions,
    one_shot: Option<&str>,
    ui: Option<UiHooks>,
) -> CliResult<ChatContext> {
    let loaded = load_config(cli)?;
    require_valid(&loaded)?;
    init_logging(cli, &loaded);
    let suppress = ui.is_some();

    // Resolve tier/model/mode/autonomy.
    let cfg = &loaded.config;
    let tier: Tier = cfg
        .models
        .default_tier
        .parse()
        .map_err(|e: String| CliError::new(2, e))?;
    let (model, routing_reason) = if let Some(m) = &cli.model {
        (m.clone(), "flag:--model".to_string())
    } else if cli.tier.is_some() {
        (
            cfg.models.model_for(tier).to_string(),
            "flag:--tier".to_string(),
        )
    } else if loaded.sources.get("models.standard").map(|s| s.as_str()) == Some("env")
        && tier == Tier::Standard
    {
        (
            cfg.models.model_for(tier).to_string(),
            "env:RUSTYSEC_MODEL".to_string(),
        )
    } else {
        (
            cfg.models.model_for(tier).to_string(),
            "default-tier".to_string(),
        )
    };
    let mut mode: Mode = match options.mode_override {
        Some(m) => m,
        None => cfg
            .agent
            .mode
            .parse()
            .map_err(|e: String| CliError::new(2, e))?,
    };
    let mut autonomy: Autonomy = cfg
        .agent
        .autonomy
        .parse()
        .map_err(|e: String| CliError::new(2, e))?;

    // Scope roots (live-test fix): chat uses cwd + config roots +
    // --root. Audit is confined to the audit path + explicit --root
    // only — cwd/config roots are NOT silently added, so auditing a
    // fixture from inside another repo cannot scan that repo.
    let mut root_paths: Vec<PathBuf> = Vec::new();
    if options.audit_path.is_none() {
        root_paths.push(std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        for root in &cfg.scope.roots {
            root_paths.push(config_load::expand_home(root));
        }
    }
    for root in &options.roots {
        root_paths.push(root.clone());
    }
    if let Some(audit_path) = &options.audit_path {
        if !audit_path.exists() {
            return Err(CliError::new(
                2,
                format!("audit path does not exist: {}", audit_path.display()),
            ));
        }
        if audit_path.is_dir() {
            root_paths.push(audit_path.clone());
        } else if let Some(parent) = audit_path.parent() {
            root_paths.push(parent.to_path_buf());
        }
    }
    let roots = canonicalize_roots(&root_paths).map_err(|e| CliError::new(2, e))?;
    let roots_display: Vec<String> = roots.iter().map(|r| r.display().to_string()).collect();

    // Network scope file: --scope > [scope] scope_file > security.default_scope_path.
    let scope_path: Option<PathBuf> = cli
        .scope
        .clone()
        .or_else(|| {
            cfg.scope
                .scope_file
                .as_ref()
                .map(|p| config_load::expand_home(p))
        })
        .or_else(|| {
            cfg.security
                .default_scope_path
                .as_ref()
                .map(|p| config_load::expand_home(p))
        });
    let network_scope: Option<NetworkScope> = match &scope_path {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| {
                CliError::new(2, format!("cannot read scope file {}: {e}", path.display()))
            })?;
            Some(NetworkScope::parse(&text).map_err(|e| {
                CliError::new(2, format!("invalid scope file {}: {e}", path.display()))
            })?)
        }
        None => None,
    };
    // Phase 10 Wave A auth profile (DX-12): resolve + binding
    // pre-check before any provider call. The model sees only the
    // label/kind/expiry appended to the scope summary below.
    let auth_material: Option<std::sync::Arc<rustysec_tools::auth::AuthMaterial>> = match &options
        .auth_profile
    {
        Some(label) => {
            let Some(scope) = &network_scope else {
                return Err(CliError::new(
                    3,
                    "--auth requires a network scope file (--scope): profiles are bound to a scope hash",
                ));
            };
            let vault = rustysec_tools::auth::AuthVault::new(&loaded.paths.data_dir);
            let material = vault.load(label).map_err(|e| CliError::new(2, e))?;
            material
                .validate_binding(&scope.hash, &[], rustysec_tools::cache::now_epoch_seconds())
                .map_err(|e| CliError::new(3, e))?;
            Some(std::sync::Arc::new(material))
        }
        None => None,
    };
    // Wave E second profile (IDOR two-account, DH-16): same
    // binding pre-check; label only reaches model context.
    let auth_b_material: Option<std::sync::Arc<rustysec_tools::auth::AuthMaterial>> = match &options
        .auth_b_profile
    {
        Some(label) => {
            let Some(scope) = &network_scope else {
                return Err(CliError::new(
                    3,
                    "--auth-b requires a network scope file (--scope): profiles are bound to a scope hash",
                ));
            };
            let vault = rustysec_tools::auth::AuthVault::new(&loaded.paths.data_dir);
            let material = vault.load(label).map_err(|e| CliError::new(2, e))?;
            material
                .validate_binding(&scope.hash, &[], rustysec_tools::cache::now_epoch_seconds())
                .map_err(|e| CliError::new(3, e))?;
            Some(std::sync::Arc::new(material))
        }
        None => None,
    };
    let mut scope_summary = match (&scope_path, &network_scope) {
        (Some(_path), Some(scope)) => format!(
            // No scope file path in model context (live DVWA finding:
            // the model echoed it); name + hash identify the scope.
            "scope {} (hash {}…, in the configured scope; allowed risk classes: {})",
            scope.name.as_deref().unwrap_or("unnamed"),
            &scope.hash[..12.min(scope.hash.len())],
            if scope.allowed_risk_classes.is_empty() {
                "all".to_string()
            } else {
                scope
                    .allowed_risk_classes
                    .iter()
                    .map(|r| r.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            }
        ),
        _ => "no network scope file (network-active tools require one)".to_string(),
    };
    if let Some(material) = &auth_material {
        scope_summary.push_str(&format!(
            "; {}; header values are never shown to the model",
            material.model_label(rustysec_tools::cache::now_epoch_seconds())
        ));
    }

    // Phase 11 Wave A engagement binding: resolve + scope-hash
    // check BEFORE the API-key check and any provider/tool call.
    // A mismatched scope exits 3 with zero provider calls; graph
    // writes can never land in an engagement bound to another scope.
    let mut engagement: Option<(String, String)> = None;
    if let Some(engagement_ref) = &options.engagement {
        let store = Store::open(&loaded.paths.db_path).map_err(phase6_cli::storage_err)?;
        let eng = store
            .get_engagement(engagement_ref)
            .map_err(phase6_cli::storage_err)?;
        if eng.status != "active" {
            return Err(CliError::new(
                3,
                format!(
                    "engagement '{}' is {}; graph writes require an active engagement. Zero provider calls made.",
                    eng.name, eng.status
                ),
            ));
        }
        match &network_scope {
            Some(scope) if scope.hash != eng.scope_hash => {
                return Err(CliError::new(
                    3,
                    format!(
                        "engagement '{}' is bound to scope hash {}… but the supplied scope hash is {}…; re-supply the engagement scope file. Zero provider calls made.",
                        eng.name,
                        &eng.scope_hash[..12.min(eng.scope_hash.len())],
                        &scope.hash[..12.min(scope.hash.len())]
                    ),
                ));
            }
            None if options.require_scope => {
                return Err(CliError::new(
                    3,
                    format!(
                        "engagement '{}' requires its scope file (--scope); none supplied. Zero provider calls made.",
                        eng.name
                    ),
                ));
            }
            _ => {}
        }
        engagement = Some((eng.id, eng.name));
    }

    // Phase 6 resume pre-checks (plan §4.4, D6-3/D6-4): resolve the
    // session, re-validate scope hash, and check cumulative budget
    // BEFORE the API-key check and any LLM call, so failures are
    // offline-testable and cost zero provider calls. Approvals never
    // carry: the gate below is built fresh from this run's flags only.
    let mut resumed: Option<rustysec_storage::SessionRow> = None;
    let mut resume_local_only = false;
    let mut early_store: Option<Arc<Mutex<Store>>> = None;
    let mut session_used_prior = 0u64;
    if let Some(session_ref) = &options.session {
        let store = Arc::new(Mutex::new(
            Store::open(&loaded.paths.db_path).map_err(phase6_cli::storage_err)?,
        ));
        let session = store
            .lock()
            .unwrap()
            .get_session(session_ref)
            .map_err(phase6_cli::storage_err)?;
        if let Some(stored_hash) = &session.scope_hash {
            match &network_scope {
                Some(scope) if scope.hash != *stored_hash => {
                    return Err(CliError::new(
                        3,
                        format!(
                            "resume blocked: supplied scope hash {}… does not match session {} stored scope hash {}… (D6-3); re-supply the original scope file or start a new session. Zero provider calls made.",
                            &scope.hash[..12.min(scope.hash.len())],
                            session.id,
                            &stored_hash[..12.min(stored_hash.len())]
                        ),
                    ));
                }
                Some(_) => {}
                None => {
                    if options.require_scope {
                        return Err(CliError::new(
                            3,
                            format!(
                                "resume blocked: session {} was scoped; scan resume requires re-supplying the matching scope file (--scope). Zero provider calls made.",
                                session.id
                            ),
                        ));
                    }
                    resume_local_only = true;
                }
            }
        }
        session_used_prior = store
            .lock()
            .unwrap()
            .session_totals(&session.id)
            .map(|t| t.input_tokens + t.output_tokens)
            .unwrap_or(0);
        let limits = budget_limits_for(cli, cfg);
        if limits.enabled
            && cli.budget_tokens.is_none()
            && !cli.no_budget
            && session_used_prior >= limits.session
        {
            return Err(CliError::new(
                4,
                format!(
                    "session {} budget exhausted: {session_used_prior}/{} session tokens used across {} task(s), {} finding(s), title {:?}. Resume refused with zero provider calls; raise explicitly with --budget-tokens <n> or --no-budget (operator-only, audit-logged).",
                    session.id,
                    limits.session,
                    session.task_count,
                    session.findings_count,
                    session.title.as_deref().unwrap_or("(untitled)")
                ),
            ));
        }
        // Restore mode/autonomy from the session unless the operator
        // explicitly overrode them on this command line.
        if cli.mode.is_none()
            && let Ok(restored) = session.mode.parse::<Mode>()
        {
            mode = restored;
        }
        if cli.autonomy.is_none()
            && let Ok(restored) = session.autonomy.parse::<Autonomy>()
        {
            autonomy = restored;
        }
        resumed = Some(session);
        early_store = Some(store);
    }

    // Pre-approved classes: intrusive/filesystem-write can never be.
    let mut preapproved: Vec<RiskClass> = Vec::new();
    for raw in &options.approve_class {
        let class: RiskClass = raw.parse().map_err(|e: String| CliError::new(2, e))?;
        if class.never_preapprovable() {
            return Err(CliError::new(
                2,
                format!(
                    "risk class {} can never be pre-approved; it always requires an interactive approval",
                    class.as_str()
                ),
            ));
        }
        if !preapproved.contains(&class) {
            preapproved.push(class);
        }
    }

    // Guided pinned tools execute deterministically in Rust and do
    // not need provider tool-calling; synthesis advertises no tools.
    let tools_enabled =
        !options.no_tools && (cfg.provider.tool_calling || !options.guided_tools.is_empty());
    if !cfg.provider.tool_calling && !options.no_tools && !cli.quiet && !suppress {
        eprintln!("rustysec: provider.tool_calling = false; running plain chat without tools");
    }

    // Instructions + skills (Phase 3): resolved and pin-validated before
    // any model call; missing instructions are a clear config error.
    let instructions = resolve_instructions(cli, &loaded)?;
    let skills_enabled = cfg.skills.enabled && !options.no_skills;
    if !options.pinned_skills.is_empty() && !skills_enabled {
        return Err(CliError::new(
            2,
            "--skill cannot be combined with --no-skills or skills.enabled = false",
        ));
    }
    let skill_index = if skills_enabled {
        Some(scan_skills(
            &loaded,
            &options.skills_dirs,
            &options.skills_compat_dirs,
            options.trust_project_skills,
        )?)
    } else {
        None
    };
    if let Some(index) = &skill_index {
        if !options.pinned_skills.is_empty() {
            // Pin precheck: bad pins are usage errors (exit 2), not task failures.
            let check = rustysec_skills::route(
                index,
                &rustysec_skills::RoutingInput {
                    prompt: String::new(),
                    mode,
                    autonomy,
                    classification: "general".into(),
                    needs_tools: true,
                    pinned: options.pinned_skills.clone(),
                    allow_missing_tools: options.allow_missing_tools,
                    max_skills: cfg.context.max_skills_per_task as usize,
                    has_scope: network_scope.is_some(),
                    guided_synthesis: false,
                },
            );
            if let Some(error) = check.error {
                return Err(CliError::new(2, error));
            }
        }
    }

    // Pinned scanner tools must exist (exit 6, never silently skip).
    if !options.guided_tools.is_empty() {
        let settings = external_settings_from_config(cfg);
        let descriptors = rustysec_tools::external::descriptors(&settings);
        for tool in options.guided_tools.iter().map(|g| &g.tool) {
            match descriptors.iter().find(|d| d.tool == tool) {
                None => {
                    return Err(CliError::new(2, format!("unknown scanner tool '{tool}'")));
                }
                Some(d) if !d.availability.is_available() => {
                    return Err(CliError::new(
                        6,
                        format!(
                            "pinned tool {tool} is {} — {}",
                            d.availability.label(),
                            d.install_hint
                        ),
                    ));
                }
                _ => {}
            }
        }
    }

    // API key: environment only, checked before any network call.
    let key_env = cfg.provider.api_key_env.clone();
    let api_key = match std::env::var(&key_env) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            return Err(CliError::new(
                2,
                format!(
                    "no API key: set the {key_env} environment variable to your key (keys are read from the environment only, never from config files)"
                ),
            ));
        }
    };
    if cfg.provider.base_url.contains("api.example.com") || model.ends_with("-model-name") {
        return Err(CliError::new(
            2,
            "provider endpoint/model are still placeholders; set provider.base_url and models.* in your config (see `rustysec config init`), or pass --model",
        ));
    }

    let provider = OpenAiCompatibleProvider::new(ProviderSettings {
        base_url: cfg.provider.base_url.clone(),
        api_key,
        connect_timeout: Duration::from_secs(cfg.provider.connect_timeout_seconds),
        first_token_timeout: Duration::from_secs(cfg.provider.first_token_timeout_seconds),
        request_timeout: Duration::from_secs(cfg.provider.request_timeout_seconds),
        max_retries: cfg.provider.max_retries,
        include_usage_in_stream: cfg.provider.include_usage_in_stream,
        tool_calling: cfg.provider.tool_calling,
    })
    .map_err(|f| CliError::new(5, f.error.to_string()))?;

    let store = match early_store {
        Some(store) => store,
        None => Arc::new(Mutex::new(
            Store::open(&loaded.paths.db_path).map_err(|e| CliError::new(1, e.to_string()))?,
        )),
    };
    // Phase 6 project linking (D6-18): scope hash (network), else
    // canonical audit-root hash, else cwd hash (manual). Only hashes
    // are stored, never scope contents or paths in the project row.
    let (project_key, project_kind) = if let Some(scope) = &network_scope {
        (scope.hash.clone(), "scope")
    } else if let Some(audit_path) = &options.audit_path {
        let canonical = std::fs::canonicalize(audit_path).unwrap_or_else(|_| audit_path.clone());
        let root = if canonical.is_dir() {
            canonical
        } else {
            canonical
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or(canonical)
        };
        (
            sha256_hex(root.display().to_string().as_bytes()),
            "audit-root",
        )
    } else {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let canonical = std::fs::canonicalize(&cwd).unwrap_or(cwd);
        (
            sha256_hex(canonical.display().to_string().as_bytes()),
            "manual",
        )
    };
    let computed_project_id = store
        .lock()
        .unwrap()
        .ensure_project(&project_key, project_kind, None)
        .ok()
        .map(|p| p.id);
    let transcript_mode = options
        .transcript_mode
        .clone()
        .or_else(|| resumed.as_ref().map(|s| s.transcript_mode.clone()))
        .unwrap_or_else(|| cfg.storage.transcript_mode.clone());
    let session_id = resumed
        .as_ref()
        .map(|s| s.id.clone())
        .unwrap_or_else(|| rustysec_core::new_id("sess"));
    let task_id = rustysec_core::new_id("task");
    let project_id: Option<String>;
    let mut title_set = false;
    let mut project_mismatch = false;
    {
        let store = store.lock().unwrap();
        if let Some(session) = &resumed {
            // Reactivate (archived resumes too); approvals are fresh.
            let _ = store.set_session_archived(&session_id, false);
            let _ = store.finish_session(&session_id, "active");
            title_set = session.title.is_some();
            match (&session.project_id, &computed_project_id) {
                (Some(existing), Some(computed)) if existing != computed => {
                    // Deviation from plan §4.1 confirm prompt: warn +
                    // audit, keep the session's project (memory stays
                    // with the original engagement); only a scope-hash
                    // mismatch blocks (exit 3 above). See decision 0008.
                    project_mismatch = true;
                    project_id = Some(existing.clone());
                }
                (Some(existing), _) => project_id = Some(existing.clone()),
                (None, computed) => {
                    project_id = computed.clone();
                    if let Some(pid) = &project_id {
                        let _ = store.set_session_project(&session_id, Some(pid));
                    }
                }
            }
            if let Some(scope) = &network_scope
                && session.scope_hash.is_none()
            {
                // Explicit re-scope of a previously unscoped session.
                let _ = store.set_session_scope_hash(&session_id, Some(&scope.hash));
            }
            if options.transcript_mode.is_some() {
                let _ = store.set_session_transcript_mode(&session_id, &transcript_mode);
            }
            if let Some(title) = &options.title {
                let _ = store.rename_session(&session_id, Some(title));
                title_set = true;
            }
        } else {
            store
                .create_session(&session_id, mode.as_str(), autonomy.as_str())
                .map_err(|e| CliError::new(1, e.to_string()))?;
            project_id = computed_project_id.clone();
            if let Some(pid) = &project_id {
                let _ = store.set_session_project(&session_id, Some(pid));
            }
            let _ = store.set_session_transcript_mode(&session_id, &transcript_mode);
            if let Some(title) = &options.title {
                let _ = store.rename_session(&session_id, Some(title));
                title_set = true;
            } else if let Some(prompt) = one_shot {
                let _ = store.rename_session(&session_id, Some(&phase6_cli::auto_title(prompt)));
                title_set = true;
            }
            if let Some(scope) = &network_scope {
                let _ = store.set_session_scope_hash(&session_id, Some(&scope.hash));
            }
        }
        store
            .create_task(&task_id, &session_id)
            .map_err(|e| CliError::new(1, e.to_string()))?;
        if let Some((engagement_id, _)) = &engagement {
            let _ = store.link_session_engagement(&session_id, engagement_id);
        }
        if resumed.is_some() {
            let _ = store.insert_audit_event(&AuditEventRow {
                id: rustysec_core::new_id("aud"),
                session_id: Some(session_id.clone()),
                task_id: Some(task_id.clone()),
                event_type: "session_resumed".to_string(),
                detail_redacted_json: serde_json::json!({
                    "session_id": session_id,
                    "scope_hash_supplied": network_scope.as_ref().map(|s| s.hash.clone()),
                    "local_only": resume_local_only,
                    "approvals_carried": false,
                    "project_mismatch": project_mismatch,
                    "session_tokens_prior": session_used_prior,
                    "transcript_mode": transcript_mode,
                })
                .to_string(),
                created_at: rustysec_core::now_rfc3339(),
            });
        }
        let _ = store.insert_audit_event(&AuditEventRow {
            id: rustysec_core::new_id("aud"),
            session_id: Some(session_id.clone()),
            task_id: Some(task_id.clone()),
            event_type: "scope-loaded".to_string(),
            detail_redacted_json: serde_json::json!({
                "roots": roots_display,
                "scope_file": scope_path.as_ref().map(|p| p.display().to_string()),
                "scope_hash": network_scope.as_ref().map(|s| s.hash.clone()),
                "mode": mode.as_str(),
                "autonomy": autonomy.as_str(),
                "tools_enabled": tools_enabled,
                "preapproved_classes": preapproved.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
            })
            .to_string(),
            created_at: rustysec_core::now_rfc3339(),
        });
        let _ = store.insert_audit_event(&AuditEventRow {
            id: rustysec_core::new_id("aud"),
            session_id: Some(session_id.clone()),
            task_id: Some(task_id.clone()),
            event_type: "instruction_manifest".to_string(),
            detail_redacted_json: serde_json::json!({
                "dir": instructions.dir.display().to_string(),
                "segments": instructions.segments.iter().map(|s| s.manifest_json()).collect::<Vec<_>>(),
            })
            .to_string(),
            created_at: rustysec_core::now_rfc3339(),
        });
        if let Some(index) = &skill_index {
            let (valid, compat, unavailable, invalid, untrusted, shadowed) = index.counts();
            let _ = store.insert_audit_event(&AuditEventRow {
                id: rustysec_core::new_id("aud"),
                session_id: Some(session_id.clone()),
                task_id: Some(task_id.clone()),
                event_type: "skill_indexed".to_string(),
                detail_redacted_json: serde_json::json!({
                    "dirs": index.roots_scanned.iter().map(|(p, s, t, compat)| serde_json::json!({
                        "path": p.display().to_string(), "source": s.as_str(), "trust": t.as_str(), "compat": compat
                    })).collect::<Vec<_>>(),
                    "counts": {"valid": valid, "compat": compat, "unavailable": unavailable, "invalid": invalid, "untrusted": untrusted, "shadowed": shadowed},
                    "pinned": options.pinned_skills,
                })
                .to_string(),
                created_at: rustysec_core::now_rfc3339(),
            });
        }
    }

    let mut budget_limits = budget_limits_for(cli, cfg);
    if resumed.is_some()
        && let Some(raise) = cli.budget_tokens
    {
        // Explicit raise on an exhausted session (D6-4): session cap
        // becomes prior usage + the operator's raise for this run.
        budget_limits.session = budget_limits
            .session
            .max(session_used_prior.saturating_add(raise));
    }
    if let Some(detail) = budget_override_detail(cli, cfg) {
        insert_audit(&store, &session_id, &task_id, "budget_override", detail);
    }
    let user_tier_override = if cli.tier.is_some() || cfg.models.default_tier != "standard" {
        Some(tier)
    } else {
        None
    };

    let gate = if tools_enabled {
        let mut external_settings = external_settings_from_config(cfg);
        external_settings.auth = auth_material.clone();
        external_settings.auth_b = auth_b_material.clone();
        let mut gate = PolicyGate::new(
            phase5_registry(&external_settings),
            GateConfig {
                mode,
                autonomy,
                permissions: cfg.tools.permissions.clone(),
                roots: roots.clone(),
                scope: network_scope,
                require_scope_for_network_active: cfg.security.require_scope_for_network_active
                    || resume_local_only,
                default_timeout: Duration::from_secs(cfg.tools.default_timeout_seconds),
                max_timeout: Duration::from_secs(cfg.tools.max_timeout_seconds),
                capture_cap_bytes: (cfg.tools.max_output_capture_mb as usize) * 1024 * 1024,
                rate_limit_per_target_per_minute: cfg.tools.rate_limit_per_target_per_minute,
                rate_limit_global_per_minute: cfg.tools.rate_limit_global_per_minute,
                session_id: session_id.clone(),
                preapproved_classes: preapproved,
            },
            Box::new(StoreAuditSink {
                store: store.clone(),
            }),
            Box::new(StoreEvidenceSink {
                store: store.clone(),
                session_id: session_id.clone(),
            }),
        );
        gate.set_task(&task_id);
        if let Some((engagement_id, _)) = &engagement {
            gate.set_graph_sink(Box::new(phase11_cli::StoreGraphSink {
                store: store.clone(),
                engagement_id: engagement_id.clone(),
            }));
        }
        Some(gate)
    } else {
        None
    };

    let host = cfg
        .provider
        .base_url
        .split("://")
        .nth(1)
        .unwrap_or(&cfg.provider.base_url)
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    if !suppress && !cli.quiet && !cli.json {
        eprintln!(
            "rustysec: provider={host} model={model} tier={tier} mode={mode} autonomy={autonomy} session={session_id} tools={}",
            if tools_enabled { "on" } else { "off" }
        );
        eprintln!(
            "rustysec: filesystem roots: {} · {scope_summary}",
            roots_display.join(", ")
        );
        match &skill_index {
            Some(index) => {
                let (valid, compat, unavailable, invalid, untrusted, shadowed) = index.counts();
                eprintln!(
                    "rustysec: skills indexed: {valid} valid, {compat} compat, {unavailable} unavailable, {invalid} invalid, {untrusted} untrusted, {shadowed} shadowed (instructions: {})",
                    instructions.dir.display()
                );
            }
            None => eprintln!("rustysec: skills disabled (--no-skills or skills.enabled = false)"),
        }
        eprintln!(
            "rustysec: budget task={} session={} tokens{} · cache {}",
            budget_limits.task,
            budget_limits.session,
            if budget_limits.enabled {
                ""
            } else {
                " (hard stops disabled: --no-budget)"
            },
            if cli.no_cache {
                "bypassed (--no-cache)"
            } else if cfg.cache.enabled && cfg.cache.tool_output_enabled {
                "on"
            } else {
                "off (config)"
            }
        );
        eprintln!(
            "rustysec: prompts and compact tool envelopes go to the configured provider; raw tool output stays in the local evidence store."
        );
        eprintln!(
            "rustysec: transcript: {transcript_mode} (summary=redacted capped prompt/answer + working memory; full=redacted full; off=no prompt/answer text) · project={}",
            project_id.as_deref().unwrap_or("(none)")
        );
        if resumed.is_some() {
            eprintln!(
                "rustysec: resumed session {session_id} · prior session tokens={session_used_prior} · approvals not carried (fresh gate){}{}",
                if resume_local_only {
                    " · LOCAL-ONLY resume: no scope re-supplied, network-active tools blocked"
                } else if scope_path.is_some() {
                    " · scope hash matches"
                } else {
                    ""
                },
                if project_mismatch {
                    " · WARNING: computed project differs from session project; keeping session project (memory stays with original engagement)"
                } else {
                    ""
                }
            );
        }
    }
    let resume_context = resumed.as_ref().and_then(|session| {
        let store = store.lock().unwrap();
        phase6_cli::build_resume_context(&store, session, resume_local_only)
    });

    let ctx = ChatContext {
        loaded,
        tier,
        model,
        routing_reason,
        provider,
        store,
        session_id,
        task_id: task_id.clone(),
        mode,
        autonomy,
        tools_enabled,
        gate,
        roots_display,
        scope_summary,
        agent_history: Vec::new(),
        tasks_started: 0,
        instructions,
        skill_index,
        options: options.clone(),
        has_scope: scope_path.is_some(),
        budget_limits,
        user_tier_override,
        cache_stats: Arc::new(CacheRunStats::default()),
        plain_tracker: BudgetTracker::new(budget_limits).with_seed(session_used_prior, 0),
        project_id,
        engagement: engagement.clone(),
        transcript_mode,
        resume_context,
        memory_context: None,
        touched: Arc::new(Mutex::new(phase6_cli::Touched::default())),
        task_id_cell: Arc::new(Mutex::new(task_id.clone())),
        task_started_at: rustysec_core::now_rfc3339(),
        title_set,
        last_plain_text: String::new(),
        ui,
        next_guided: None,
        #[cfg(feature = "tui")]
        plain_history: Vec::new(),
        last_summary: String::new(),
        last_termination: String::new(),
        last_exit: 0,
        last_tool_calls: 0,
        last_blocked_calls: 0,
        last_cache_hits: 0,
    };
    Ok(ctx)
}

pub(crate) fn chat_command(
    cli: &Cli,
    prompt_words: &[String],
    options: &ChatOptions,
) -> CliResult<u8> {
    let loaded = load_config(cli)?;
    require_valid(&loaded)?;
    init_logging(cli, &loaded);

    // Determine input mode.
    let prompt_arg = if prompt_words.is_empty() {
        None
    } else {
        Some(prompt_words.join(" "))
    };
    let stdin_is_tty = std::io::stdin().is_terminal();
    let mut piped: Option<String> = None;
    if prompt_arg.is_none() && !stdin_is_tty {
        let mut buf = String::new();
        let _ = std::io::stdin().read_to_string(&mut buf);
        if !buf.trim().is_empty() {
            piped = Some(buf.trim().to_string());
        }
    }
    let one_shot = prompt_arg.or(piped);
    if cli.json && one_shot.is_none() {
        return Err(CliError::new(
            2,
            "--json requires a one-shot prompt (argument or piped stdin), not the REPL",
        ));
    }

    let mut ctx = prepare_chat(cli, options, one_shot.as_deref(), None)?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::new(1, format!("cannot start async runtime: {e}")))?;

    let result = match one_shot {
        Some(prompt) => {
            if ctx.tools_enabled {
                run_agent_task(cli, &mut ctx, &runtime, &prompt)
            } else {
                let mut history = Vec::new();
                match plain_turn(cli, &mut ctx, &runtime, &mut history, &prompt) {
                    Ok(outcome) => {
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "response": outcome.response,
                                    "usage": outcome.usage_json,
                                    "session_id": ctx.session_id,
                                    "context": outcome.context_json,
                                }))
                                .unwrap()
                            );
                        }
                        Ok(if outcome.budget_exceeded { 4 } else { 0 })
                    }
                    Err(e) => Err(e),
                }
            }
        }
        None => repl(cli, &mut ctx, &runtime),
    };

    // Phase 6 finish semantics (plan §4.1): process exit moves the
    // session to idle (resumable), never closed; archived is
    // operator-set. The last task row is finished only if still
    // active (agent/plain turns finish their own tasks).
    let (task_status, reason) = match &result {
        Ok(130) => ("interrupted", Some("interrupted")),
        Ok(0) => ("completed", None),
        Ok(_) => ("failed", Some("terminated")),
        Err(e) if e.code == 130 => ("interrupted", Some("interrupted")),
        Err(_) => ("failed", Some("error")),
    };
    if let Ok(store) = ctx.store.lock() {
        let still_active = store
            .session_tasks(&ctx.session_id)
            .map(|tasks| {
                tasks
                    .iter()
                    .find(|t| t.id == ctx.task_id)
                    .is_some_and(|t| t.status == "active")
            })
            .unwrap_or(false);
        if still_active {
            let _ = store.finish_task(&ctx.task_id, task_status, reason);
        }
        let _ = store.finish_session(&ctx.session_id, "idle");
    }
    finish_chat_session(&ctx, &result);
    result
}

/// Phase 6 finish semantics: process exit moves the session to
/// idle (resumable), never closed.
pub(crate) fn finish_chat_session(ctx: &ChatContext, result: &CliResult<u8>) {
    let (task_status, reason) = match &result {
        Ok(130) => ("interrupted", Some("interrupted")),
        Ok(0) => ("completed", None),
        Ok(_) => ("failed", Some("terminated")),
        Err(e) if e.code == 130 => ("interrupted", Some("interrupted")),
        Err(_) => ("failed", Some("error")),
    };
    if let Ok(store) = ctx.store.lock() {
        let still_active = store
            .session_tasks(&ctx.session_id)
            .map(|tasks| {
                tasks
                    .iter()
                    .find(|t| t.id == ctx.task_id)
                    .is_some_and(|t| t.status == "active")
            })
            .unwrap_or(false);
        if still_active {
            let _ = store.finish_task(&ctx.task_id, task_status, reason);
        }
        let _ = store.finish_session(&ctx.session_id, "idle");
    }
}

/// Phase 6 per-turn task setup: each REPL/plain/agent turn is its
/// own task row; the first reuses the setup task. Resets touched
/// state, stamps start time, auto-titles from the first prompt.
fn ensure_task(ctx: &mut ChatContext, prompt: &str) -> CliResult<()> {
    if ctx.tasks_started > 0 {
        ctx.task_id = rustysec_core::new_id("task");
        ctx.store
            .lock()
            .unwrap()
            .create_task(&ctx.task_id, &ctx.session_id)
            .map_err(|e| CliError::new(1, e.to_string()))?;
    }
    ctx.tasks_started += 1;
    *ctx.task_id_cell.lock().unwrap() = ctx.task_id.clone();
    ctx.touched.lock().unwrap().reset();
    ctx.task_started_at = rustysec_core::now_rfc3339();
    if !ctx.title_set {
        let _ = ctx
            .store
            .lock()
            .unwrap()
            .rename_session(&ctx.session_id, Some(&phase6_cli::auto_title(prompt)));
        ctx.title_set = true;
    }
    Ok(())
}

/// Retrieve + disclose long-term memory for this prompt (Phase 6).
fn refresh_memory(cli: &Cli, ctx: &mut ChatContext, prompt: &str) {
    let (segment, count, tokens) = phase6_cli::retrieve_memory_context(ctx, prompt);
    if count > 0 && !cli.quiet && !cli.json && !ctx.suppress_output() {
        eprintln!("[memory: {count} item(s) injected, ~{tokens} est. tokens, advisory only]");
    }
    ctx.memory_context = segment;
}

/// Plain-chat turn with Phase 6 checkpointing on every termination
/// (completed, budget hard stop, provider error, interrupt).
fn plain_turn(
    cli: &Cli,
    ctx: &mut ChatContext,
    runtime: &tokio::runtime::Runtime,
    history: &mut Vec<Message>,
    prompt: &str,
) -> CliResult<SendOutcome> {
    ensure_task(ctx, prompt)?;
    refresh_memory(cli, ctx, prompt);
    let result = runtime.block_on(send_message(cli, ctx, history, prompt));
    let (final_text, termination, exit_code) = match &result {
        Ok(outcome) => (
            outcome.response.clone(),
            if outcome.budget_exceeded {
                "budget-exhausted"
            } else {
                "completed"
            },
            if outcome.budget_exceeded { 4 } else { 0 },
        ),
        Err(e) if e.code == 130 => (ctx.last_plain_text.clone(), "interrupted", 130),
        Err(e) if e.code == 4 => (e.message.clone(), "budget-exhausted", 4),
        Err(e) => (e.message.clone(), "provider-error", e.code),
    };
    ctx.last_summary = format!("task {termination}");
    ctx.last_termination = termination.to_string();
    ctx.last_exit = exit_code;
    ctx.last_tool_calls = 0;
    ctx.last_blocked_calls = 0;
    ctx.last_cache_hits = ctx.cache_stats.hits();
    phase6_cli::checkpoint_task(
        ctx,
        &phase6_cli::Checkpoint {
            prompt,
            final_text: &final_text,
            termination,
            exit_code,
            input_tokens: 0,
            output_tokens: 0,
            tool_calls: 0,
            blocked_calls: 0,
            cache_hits: 0,
        },
    );
    let (status, reason) = match exit_code {
        0 => ("completed", None),
        130 => ("interrupted", Some("interrupted")),
        _ => ("failed", Some(termination)),
    };
    let _ = ctx
        .store
        .lock()
        .unwrap()
        .finish_task(&ctx.task_id, status, reason);
    result
}

/// Run one bounded agent task; returns the process exit code for the task.
fn run_agent_task(
    cli: &Cli,
    ctx: &mut ChatContext,
    runtime: &tokio::runtime::Runtime,
    prompt: &str,
) -> CliResult<u8> {
    ensure_task(ctx, prompt)?;
    refresh_memory(cli, ctx, prompt);
    let task_id = ctx.task_id.clone();
    if let Some(gate) = ctx.gate.as_mut() {
        gate.set_task(&task_id);
    }
    // Stat-based index freshness (D3-12): rescan when files changed.
    if let Some(index) = &ctx.skill_index {
        if index.is_stale() {
            if !cli.quiet && !cli.json && !ctx.suppress_output() {
                eprintln!("[skills index stale; rescanning]");
            }
            ctx.skill_index = Some(scan_skills(
                &ctx.loaded,
                &ctx.options.skills_dirs,
                &ctx.options.skills_compat_dirs,
                ctx.options.trust_project_skills,
            )?);
        }
    }
    let cfg = &ctx.loaded.config;
    let cheap_model = cfg.models.model_for(Tier::Cheap).to_string();
    let agent_config = AgentConfig {
        mode: ctx.mode,
        autonomy: ctx.autonomy,
        model: ctx.model.clone(),
        tier: ctx.tier,
        cheap_model: cheap_model.clone(),
        cheap_tier: Tier::Cheap,
        routing_reason: ctx.routing_reason.clone(),
        max_steps: cfg.agent.max_steps_per_task,
        max_tool_calls: cfg.agent.max_tool_calls_per_task,
        max_retries_per_failure: cfg.agent.max_retries_per_failure,
        task_timeout: Duration::from_secs(cfg.agent.task_timeout_seconds),
        recent_turns: cfg.context.recent_turns as usize,
        roots_display: ctx.roots_display.clone(),
        scope_summary: ctx.scope_summary.clone(),
        tools_enabled: ctx.tools_enabled,
        classification_fallback: !cheap_model.ends_with("-model-name"),
        instructions: ctx.instructions.clone(),
        budget_limits: ctx.budget_limits,
        user_tier_override: ctx.user_tier_override,
        max_context_tokens: cfg.context.max_context_tokens,
        compression_trigger_fraction: cfg.context.compression_trigger_fraction,
        optimization: OptimizationProfile::Optimized,
        guided_tools: match ctx.next_guided.take() {
            Some(guided) => guided,
            None if ctx.tasks_started <= 1 => ctx.options.guided_tools.clone(),
            None => Vec::new(),
        },
        skills: ctx.skill_index.as_ref().map(|index| SkillEngineConfig {
            index: index.clone(),
            pinned: ctx.options.pinned_skills.clone(),
            allow_missing_tools: ctx.options.allow_missing_tools,
            max_skills: cfg.context.max_skills_per_task as usize,
            routing_auto: cfg.skills.routing == "auto" && !cheap_model.ends_with("-model-name"),
            reference_cap_tokens: cfg.skills.reference_cap_tokens,
            forced_references: ctx.options.forced_references.clone(),
        }),
        resume_context: if ctx.tasks_started <= 1 {
            ctx.resume_context.clone()
        } else {
            None
        },
        memory_context: ctx.memory_context.clone(),
        finding_sink: Some(phase6_cli::make_finding_sink(
            ctx.store.clone(),
            ctx.project_id.clone(),
            ctx.session_id.clone(),
            ctx.task_id_cell.clone(),
            ctx.touched.clone(),
            ctx.engagement.as_ref().map(|(id, _)| {
                (
                    id.clone(),
                    match &ctx.options.auth_profile {
                        Some(label) => format!("authenticated:{label}"),
                        None => "unauthenticated".to_string(),
                    },
                )
            }),
        )),
    };
    let session_tokens = ctx
        .store
        .lock()
        .unwrap()
        .session_totals(&ctx.session_id)
        .map(|t| t.input_tokens + t.output_tokens)
        .unwrap_or(0);
    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "event": "task_started",
                "session_id": ctx.session_id,
                "task_id": task_id,
                "mode": ctx.mode.as_str(),
                "autonomy": ctx.autonomy.as_str(),
                "model": ctx.model,
                "tier": ctx.tier.as_str(),
                "roots": ctx.roots_display,
                "scope": ctx.scope_summary,
            })
        );
        let _ = std::io::stdout().flush();
    }
    let json = cli.json;
    let quiet = cli.quiet || ctx.suppress_output();
    let ui_sink = ctx.ui.as_ref().map(|ui| ui.on_event.clone());
    let streamed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let streamed_cb = streamed.clone();
    let audit_store = ctx.store.clone();
    let audit_session = ctx.session_id.clone();
    let audit_task = task_id.clone();
    let events: EventHandler = Arc::new(Mutex::new(move |event: &AgentEvent| {
        // TUI bridge first (audit + CLI rendering below unchanged).
        if let Some(sink) = &ui_sink {
            sink(event);
        }
        match event {
            AgentEvent::ContextAssembled { segments, routing } => {
                if let Ok(store) = audit_store.lock() {
                    let _ = store.insert_audit_event(&AuditEventRow {
                    id: rustysec_core::new_id("aud"),
                    session_id: Some(audit_session.clone()),
                    task_id: Some(audit_task.clone()),
                    event_type: "instruction_manifest".to_string(),
                    detail_redacted_json: serde_json::json!({
                        "segments": segments.iter().map(|s| s.manifest_json()).collect::<Vec<_>>(),
                    })
                    .to_string(),
                    created_at: rustysec_core::now_rfc3339(),
                });
                    if let Some(decision) = routing {
                        let _ = store.insert_audit_event(&AuditEventRow {
                            id: rustysec_core::new_id("aud"),
                            session_id: Some(audit_session.clone()),
                            task_id: Some(audit_task.clone()),
                            event_type: "skill_routed".to_string(),
                            detail_redacted_json: serde_json::to_string(decision)
                                .unwrap_or_default(),
                            created_at: rustysec_core::now_rfc3339(),
                        });
                        for name in &decision.selected {
                            let _ = store.insert_audit_event(&AuditEventRow {
                                id: rustysec_core::new_id("aud"),
                                session_id: Some(audit_session.clone()),
                                task_id: Some(audit_task.clone()),
                                event_type: "skill_loaded".to_string(),
                                detail_redacted_json: serde_json::json!({"skill": name})
                                    .to_string(),
                                created_at: rustysec_core::now_rfc3339(),
                            });
                        }
                    }
                }
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "context_assembled",
                            "segments": segments.iter().map(|s| s.manifest_json()).collect::<Vec<_>>(),
                            "routing": routing,
                        })
                    );
                    let _ = std::io::stdout().flush();
                } else if !quiet {
                    match routing {
                        Some(decision) if !decision.selected.is_empty() => {
                            eprintln!("[skills routed: {}]", decision.selected.join(", "));
                        }
                        Some(_) => eprintln!("[skills routed: none]"),
                        None => {}
                    }
                    let total: u64 = segments.iter().map(|s| s.est_tokens).sum();
                    eprintln!(
                        "[context: {} segments, ~{total} est. tokens]",
                        segments.len()
                    );
                }
            }
            AgentEvent::Classification(c) => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "classification",
                            "category": c.category,
                            "needs_tools": c.needs_tools,
                            "reason": c.reason,
                        })
                    );
                    let _ = std::io::stdout().flush();
                } else if !quiet {
                    eprintln!(
                        "[classification {} · tools={} · {}]",
                        c.category, c.needs_tools, c.reason
                    );
                }
            }
            AgentEvent::AssistantDelta(text) => {
                streamed_cb.store(true, std::sync::atomic::Ordering::Relaxed);
                if !json {
                    print!("{text}");
                    let _ = std::io::stdout().flush();
                }
            }
            AgentEvent::ToolProposed { tool, target } => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "tool_proposed",
                            "tool": tool,
                            "target": target,
                        })
                    );
                    let _ = std::io::stdout().flush();
                } else if !quiet {
                    eprintln!("[tool proposed: {tool}]");
                }
            }
            AgentEvent::ToolResult {
                envelope,
                approval_decision,
            } => {
                if json {
                    let blocked = envelope.status == rustysec_tools::Status::Blocked;
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": if blocked { "tool_blocked" } else { "tool_result" },
                            "envelope": envelope,
                            "approval_decision": approval_decision,
                        })
                    );
                    let _ = std::io::stdout().flush();
                } else if !quiet {
                    eprintln!(
                        "[tool {} {}: {}{}]",
                        envelope.tool,
                        envelope.status.as_str(),
                        envelope.summary,
                        envelope
                            .evidence_id
                            .as_ref()
                            .map(|e| format!(" · evidence {e}"))
                            .unwrap_or_default()
                    );
                }
            }
            AgentEvent::Usage { event, recorded } => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "usage",
                            "phase": event.phase,
                            "model": event.model,
                            "tier": event.tier.as_str(),
                            "input_tokens": event.input_tokens,
                            "output_tokens": event.output_tokens,
                            "cached_tokens": event.cached_tokens,
                            "estimated": event.estimated,
                            "estimated_cost_usd": recorded.cost_usd,
                            "record": recorded.json,
                        })
                    );
                    let _ = std::io::stdout().flush();
                } else if !quiet {
                    eprintln!(
                        "[tokens phase={} in={} out={} cached={}{} · {} · model={} tier={}]",
                        event.phase,
                        event.input_tokens,
                        event.output_tokens,
                        event.cached_tokens,
                        if event.estimated { " estimated" } else { "" },
                        fmt_cost(recorded.cost_usd, recorded.priced),
                        event.model,
                        event.tier,
                    );
                }
            }
            AgentEvent::Budget(budget_event) => {
                let (event_type, detail) = match budget_event {
                    BudgetEvent::SoftWarning {
                        which,
                        limit,
                        used,
                        fraction,
                    } => (
                        "budget_warning",
                        serde_json::json!({
                            "which": which.as_str(), "limit": limit, "used": used,
                            "fraction": fraction,
                        }),
                    ),
                    BudgetEvent::HardExceeded { which, limit, used } => (
                        "budget_exhausted",
                        serde_json::json!({
                            "which": which.as_str(), "limit": limit, "used": used,
                        }),
                    ),
                };
                insert_audit(
                    &audit_store,
                    &audit_session,
                    &audit_task,
                    event_type,
                    detail.clone(),
                );
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"event": event_type, "detail": detail})
                    );
                    let _ = std::io::stdout().flush();
                } else if !quiet {
                    match budget_event {
                        BudgetEvent::SoftWarning {
                            which,
                            limit,
                            used,
                            fraction,
                        } => eprintln!(
                            "[budget warning: {} {used}/{limit} tokens ({:.0}%)]",
                            which.as_str(),
                            fraction * 100.0
                        ),
                        BudgetEvent::HardExceeded { which, limit, used } => eprintln!(
                            "[budget exhausted: {} {used}/{limit} tokens]",
                            which.as_str()
                        ),
                    }
                }
            }
        }
    }));
    let mut recorder = CliUsageRecorder {
        store: ctx.store.clone(),
        session_id: ctx.session_id.clone(),
        task_id: task_id.clone(),
        provider_kind: cfg.provider.kind.clone(),
        pricing: cfg.models.pricing,
    };
    // Approval handler: TUI modal bridge when wired, else the CLI
    // prompt (identical gate/audit semantics either way, SEC-5).
    let mut ui_approval = ctx.ui.as_mut().and_then(|ui| ui.approval.take());
    let mut cli_approval = CliApproval { json: cli.json };
    let approval: &mut (dyn ApprovalHandler + Send) = match ui_approval.as_deref_mut() {
        Some(handler) => handler,
        None => &mut cli_approval,
    };
    let history: Vec<Message> = ctx
        .agent_history
        .iter()
        .flat_map(|(user, assistant)| {
            [
                Message::user(user.clone()),
                Message::assistant(assistant.clone()),
            ]
        })
        .collect();
    let gate = ctx
        .gate
        .as_mut()
        .expect("agent task requires a policy gate");
    let mut agent = Agent::new(agent_config, gate)
        .with_cache(
            Box::new(StoreToolCache {
                store: ctx.store.clone(),
                max_bytes: ctx
                    .loaded
                    .config
                    .cache
                    .max_size_mb
                    .saturating_mul(1024 * 1024),
                stats: ctx.cache_stats.clone(),
            }),
            cache_settings_for(cli, &ctx.loaded.config, ctx.mode),
        )
        .with_evidence_provider(Arc::new(StoreEvidenceProvider {
            store: ctx.store.clone(),
        }));
    if let Some(ui) = &ctx.ui {
        agent = agent.with_cancel(ui.cancel.clone());
    }
    let outcome = runtime.block_on(agent.run_task(
        &ctx.provider,
        prompt,
        &history,
        approval,
        &mut recorder,
        &events,
        session_tokens,
    ));
    if let (Some(ui), Some(handler)) = (ctx.ui.as_mut(), ui_approval.take()) {
        ui.approval = Some(handler);
    }
    let exit = outcome.termination.exit_code();
    ctx.last_summary = outcome.summary.clone();
    ctx.last_termination = outcome.termination.as_str().to_string();
    ctx.last_exit = exit;
    ctx.last_tool_calls = outcome.tool_calls;
    ctx.last_blocked_calls = outcome.blocked_calls;
    ctx.last_cache_hits = outcome.cache_hits;
    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "event": "assistant_text",
                "text": outcome.final_text,
            })
        );
        println!(
            "{}",
            serde_json::json!({
                "event": "task_terminated",
                "termination": outcome.termination.as_str(),
                "exit_code": exit,
                "summary": outcome.summary,
                "steps": outcome.steps,
                "tool_calls": outcome.tool_calls,
                "blocked_calls": outcome.blocked_calls,
                "input_tokens": outcome.input_tokens,
                "output_tokens": outcome.output_tokens,
                "budget": outcome.budget,
                "cache_hits": outcome.cache_hits,
                "tool_envelopes": outcome.tool_envelopes,
                "session_id": ctx.session_id,
                "task_id": task_id,
            })
        );
        let _ = std::io::stdout().flush();
    } else if !ctx.suppress_output() {
        if streamed.load(std::sync::atomic::Ordering::Relaxed) {
            println!();
        } else if !outcome.final_text.is_empty() {
            println!("{}", outcome.final_text);
        }
        if !cli.quiet {
            eprintln!("[{}]", outcome.summary);
            eprintln!(
                "[budget remaining: task {} · session {} tokens · cache hits={} misses={} (this run)]",
                outcome.budget.task_remaining,
                outcome.budget.session_remaining,
                ctx.cache_stats.hits(),
                ctx.cache_stats.misses()
            );
        }
    }
    ctx.agent_history
        .push((prompt.to_string(), outcome.final_text.clone()));
    // Phase 6 checkpoint on every termination with an outcome
    // (completed, budget, provider, interrupt): summary + WM
    // snapshot saved even on nonzero exit (plan §4.3).
    phase6_cli::checkpoint_task(
        ctx,
        &phase6_cli::Checkpoint {
            prompt,
            final_text: &outcome.final_text,
            termination: outcome.termination.as_str(),
            exit_code: exit,
            input_tokens: outcome.input_tokens,
            output_tokens: outcome.output_tokens,
            tool_calls: outcome.tool_calls,
            blocked_calls: outcome.blocked_calls,
            cache_hits: outcome.cache_hits,
        },
    );
    let (status, reason) = if exit == 0 {
        ("completed", None)
    } else if exit == 130 {
        ("interrupted", Some("interrupted"))
    } else {
        ("failed", Some(outcome.termination.as_str()))
    };
    let _ = ctx
        .store
        .lock()
        .unwrap()
        .finish_task(&task_id, status, reason);
    Ok(exit)
}

struct SendOutcome {
    response: String,
    usage_json: serde_json::Value,
    context_json: serde_json::Value,
    budget_exceeded: bool,
}

/// Plain-chat context: instruction segments + deterministic skill
/// routing (no tools advertised, no cheap-model fallback here),
/// assembled budgeted in Phase 4 like the agent loop.
fn plain_context(
    ctx: &ChatContext,
    prompt: &str,
) -> (
    rustysec_agent::context::ContextAssembler,
    String,
    Vec<rustysec_skills::Segment>,
    Option<rustysec_skills::RoutingDecision>,
) {
    let classification = rustysec_agent::classify::classify_rules(prompt, ctx.mode);
    let mut routing = None;
    let mut skill_segments = Vec::new();
    let mut reference_segments = Vec::new();
    if let Some(index) = &ctx.skill_index {
        let mut decision = rustysec_skills::route(
            index,
            &rustysec_skills::RoutingInput {
                prompt: prompt.to_string(),
                mode: ctx.mode,
                autonomy: ctx.autonomy,
                classification: classification.category.clone(),
                needs_tools: false,
                pinned: ctx.options.pinned_skills.clone(),
                allow_missing_tools: ctx.options.allow_missing_tools,
                max_skills: ctx.loaded.config.context.max_skills_per_task as usize,
                has_scope: ctx.has_scope,
                guided_synthesis: false,
            },
        );
        let mut loaded_entries = Vec::new();
        let mut still_selected = Vec::new();
        for name in &decision.selected {
            if let Some(entry) = index.get(name) {
                if let Ok(segment) = rustysec_skills::discovery::load_skill_body_for(entry, prompt)
                {
                    skill_segments.push(segment);
                    loaded_entries.push(entry);
                    still_selected.push(name.clone());
                }
            }
        }
        decision.selected = still_selected;
        reference_segments = rustysec_skills::references::reference_slices(
            &loaded_entries,
            prompt,
            ctx.loaded.config.skills.reference_cap_tokens,
            &ctx.options.forced_references,
        );
        routing = Some(decision);
    }
    let assembler = rustysec_agent::context::ContextAssembler::new(
        ctx.mode,
        ctx.autonomy,
        ctx.roots_display.clone(),
        ctx.scope_summary.clone(),
        ctx.has_scope,
        Vec::new(),
        ctx.loaded.config.context.recent_turns as usize,
        ctx.instructions.clone(),
        skill_segments,
        reference_segments,
    )
    .with_max_context_tokens(Some(
        ctx.loaded
            .config
            .context
            .max_context_tokens
            .unwrap_or(ctx.budget_limits.task),
    ))
    .with_compression_trigger_fraction(ctx.loaded.config.context.compression_trigger_fraction)
    .with_pinned_skill_names(ctx.options.pinned_skills.clone())
    .with_resume_context(if ctx.tasks_started <= 1 {
        ctx.resume_context.clone()
    } else {
        None
    })
    .with_memory_context(ctx.memory_context.clone());
    let segments = assembler.segments(
        &classification.category,
        "(plain chat; no tools)",
        rustysec_skills::instructions::reporting_intent(prompt),
    );
    (assembler, classification.category, segments, routing)
}

/// Render + audit plain-chat budget events (agent tasks use events).
fn surface_budget_events(cli: &Cli, ctx: &ChatContext, events: &[BudgetEvent]) {
    for event in events {
        let (event_type, detail) = match event {
            BudgetEvent::SoftWarning {
                which,
                limit,
                used,
                fraction,
            } => (
                "budget_warning",
                serde_json::json!({"which": which.as_str(), "limit": limit, "used": used, "fraction": fraction}),
            ),
            BudgetEvent::HardExceeded { which, limit, used } => (
                "budget_exhausted",
                serde_json::json!({"which": which.as_str(), "limit": limit, "used": used}),
            ),
        };
        insert_audit(
            &ctx.store,
            &ctx.session_id,
            &ctx.task_id,
            event_type,
            detail,
        );
        if !cli.quiet && !ctx.suppress_output() {
            match event {
                BudgetEvent::SoftWarning {
                    which,
                    limit,
                    used,
                    fraction,
                } => eprintln!(
                    "[budget warning: {} {used}/{limit} tokens ({:.0}%)]",
                    which.as_str(),
                    fraction * 100.0
                ),
                BudgetEvent::HardExceeded { which, limit, used } => {
                    eprintln!(
                        "[budget exhausted: {} {used}/{limit} tokens]",
                        which.as_str()
                    )
                }
            }
        }
    }
}

fn record_usage(
    ctx: &ChatContext,
    input: u64,
    output: u64,
    cached: u64,
    estimated: bool,
    latency_ms: Option<u64>,
    est_input_tokens: Option<u64>,
) -> CliResult<(serde_json::Value, bool, bool)> {
    let routed = route_role(Role::AgentLoop, ctx.user_tier_override, None);
    let routing_reason = if matches!(
        ctx.routing_reason.as_str(),
        "default-tier" | "loop:standard"
    ) {
        routed.reason
    } else {
        format!("{};{}", routed.reason, ctx.routing_reason)
    };
    let (record, outcome) = build_record(RecordParams {
        session_id: &ctx.session_id,
        task_id: &ctx.task_id,
        provider: &ctx.loaded.config.provider.kind,
        model: &ctx.model,
        tier: ctx.tier,
        phase: "analysis",
        input_tokens: input,
        output_tokens: output,
        cached_tokens: cached,
        estimated,
        latency_ms,
        routing_reason: Some(routing_reason),
        est_input_tokens,
        est_output_tokens: None,
        pricing: &ctx.loaded.config.models.pricing,
    });
    if outcome.clamped {
        tracing::warn!(
            cached,
            input,
            "provider cached_tokens exceeded input_tokens; clamped for cost estimation"
        );
    }
    ctx.store
        .lock()
        .unwrap()
        .insert_usage(&UsageRow {
            id: record.id.clone(),
            session_id: record.session_id.clone(),
            task_id: record.task_id.clone(),
            provider: record.provider.clone(),
            model: record.model.clone(),
            tier: record.tier.clone(),
            phase: record.phase.clone(),
            input_tokens: record.input_tokens,
            output_tokens: record.output_tokens,
            cached_tokens: record.cached_tokens,
            estimated_cost_usd: record.estimated_cost_usd,
            estimated: record.estimated,
            api_calls: record.api_calls,
            latency_ms: record.latency_ms,
            routing_reason: record.routing_reason.clone(),
            est_input_tokens: record.est_input_tokens,
            est_output_tokens: record.est_output_tokens,
            created_at: record.created_at.clone(),
        })
        .map_err(|e| CliError::new(1, e.to_string()))?;
    let json = serde_json::to_value(&record).unwrap_or(serde_json::Value::Null);
    Ok((json, outcome.priced, outcome.clamped))
}

struct UsageLine {
    input: u64,
    output: u64,
    cached: u64,
    estimated: bool,
    priced: bool,
    cost: f64,
    retries: u32,
    fallback: bool,
}

fn usage_line(cli: &Cli, ctx: &ChatContext, line: UsageLine) {
    let UsageLine {
        input,
        output,
        cached,
        estimated,
        priced,
        cost,
        retries,
        fallback,
    } = line;
    if cli.quiet || cli.json || ctx.suppress_output() {
        return;
    }
    let totals = ctx
        .store
        .lock()
        .unwrap()
        .session_totals(&ctx.session_id)
        .unwrap_or_default();
    let est = if estimated { "~" } else { "" };
    let est_word = if estimated { " estimated" } else { "" };
    let retry_part = if retries > 0 {
        format!(" · retries={retries}")
    } else {
        String::new()
    };
    let fallback_part = if fallback {
        " · streaming fallback used"
    } else {
        ""
    };
    let budget = ctx.plain_tracker.summary();
    eprintln!(
        "[tokens in={est}{input} out={est}{output} cached={cached}{est_word} · {} · model={} tier={}{retry_part}{fallback_part} · session total in={} out={} {} · budget remaining task {} session {} tokens · cache hits={}]",
        fmt_cost(cost, priced),
        ctx.model,
        ctx.tier,
        totals.input_tokens,
        totals.output_tokens,
        fmt_cost(totals.estimated_cost_usd, priced),
        budget.task_remaining,
        budget.session_remaining,
        ctx.cache_stats.hits(),
    );
}

async fn send_message(
    cli: &Cli,
    ctx: &mut ChatContext,
    history: &mut Vec<Message>,
    prompt: &str,
) -> CliResult<SendOutcome> {
    let (assembler, classification, segments, routing) = plain_context(ctx, prompt);
    let context_json = serde_json::json!({
        "segments": segments.iter().map(|s| s.manifest_json()).collect::<Vec<_>>(),
        "routing": routing,
    });
    if let Ok(store) = ctx.store.lock() {
        let _ = store.insert_audit_event(&AuditEventRow {
            id: rustysec_core::new_id("aud"),
            session_id: Some(ctx.session_id.clone()),
            task_id: Some(ctx.task_id.clone()),
            event_type: "instruction_manifest".to_string(),
            detail_redacted_json: context_json.to_string(),
            created_at: rustysec_core::now_rfc3339(),
        });
        if let Some(decision) = &routing {
            let _ = store.insert_audit_event(&AuditEventRow {
                id: rustysec_core::new_id("aud"),
                session_id: Some(ctx.session_id.clone()),
                task_id: Some(ctx.task_id.clone()),
                event_type: "skill_routed".to_string(),
                detail_redacted_json: serde_json::to_string(decision).unwrap_or_default(),
                created_at: rustysec_core::now_rfc3339(),
            });
        }
    }
    if !cli.json && !cli.quiet && !ctx.suppress_output() {
        if let Some(decision) = &routing {
            if !decision.selected.is_empty() {
                eprintln!("[skills routed: {}]", decision.selected.join(", "));
            }
        }
    }
    // Budgeted assembly + pre-flight hard stop (plan §6-7): plain chat
    // is budget-enforced exactly like the agent loop.
    let assembled = assembler
        .assemble_budgeted(
            &classification,
            "(plain chat; no tools)",
            history,
            prompt,
            &[],
        )
        .map_err(|overflow| {
            insert_audit(
                &ctx.store,
                &ctx.session_id,
                &ctx.task_id,
                "budget_exhausted",
                serde_json::json!({"reason": "context-overflow", "detail": overflow.to_string()}),
            );
            CliError::new(4, format!("budget/context hard stop: {overflow}"))
        })?;
    let est_input = estimate_messages_tokens(assembled.messages.iter().map(|m| m.content.as_str()));
    let reserve = ctx.plain_tracker.limits().output_reserve;
    match ctx
        .plain_tracker
        .preflight_with_reserve(BudgetPhase::Analysis, est_input, reserve)
    {
        Ok(events) => surface_budget_events(cli, ctx, &events),
        Err(exceeded) => {
            surface_budget_events(
                cli,
                ctx,
                &[BudgetEvent::HardExceeded {
                    which: exceeded.which,
                    limit: exceeded.limit,
                    used: exceeded.used.saturating_add(exceeded.needed),
                }],
            );
            return Err(CliError::new(
                4,
                format!(
                    "budget hard stop before model call: {exceeded}. Raise --budget-tokens or use --no-budget (operator-only) to continue."
                ),
            ));
        }
    }
    let request = CompletionRequest::new(ctx.model.clone(), assembled.messages);
    let partial = Arc::new(Mutex::new(String::new()));
    let partial_cb = partial.clone();
    let print_deltas = !cli.json && !ctx.suppress_output();
    let ui_sink = ctx.ui.as_ref().map(|ui| ui.on_event.clone());
    let mut on_delta = move |delta: &str| {
        partial_cb.lock().unwrap().push_str(delta);
        if let Some(sink) = &ui_sink {
            sink(&AgentEvent::AssistantDelta(delta.to_string()));
        }
        if print_deltas {
            print!("{delta}");
            let _ = std::io::stdout().flush();
        }
    };
    let start = Instant::now();
    let stream_fut = ctx.provider.stream(&request, &mut on_delta);
    tokio::pin!(stream_fut);
    let cancel_token = ctx.ui.as_ref().map(|ui| ui.cancel.clone());
    let result = tokio::select! {
        biased;
        _ = tokio::signal::ctrl_c() => None,
        _ = async {
            match &cancel_token {
                Some(token) => token.wait_cancelled().await,
                None => std::future::pending::<()>().await,
            }
        } => None,
        outcome = &mut stream_fut => Some(outcome),
    };
    match result {
        None => {
            // Cancelled: partial preserved, usage estimated, exit 130 upstream.
            let partial_text = partial.lock().unwrap().clone();
            if print_deltas && !partial_text.is_empty() {
                println!();
            }
            if !ctx.suppress_output() {
                eprintln!("rustysec: interrupted; partial response preserved");
            }
            let output_est = estimate_tokens(&partial_text);
            let (usage_json, priced, _) = record_usage(
                ctx,
                est_input,
                output_est,
                0,
                true,
                Some(start.elapsed().as_millis() as u64),
                Some(est_input),
            )?;
            let recorded = ctx
                .plain_tracker
                .record(BudgetPhase::Analysis, est_input, output_est);
            surface_budget_events(cli, ctx, &recorded.events);
            let cost = usage_json["estimated_cost_usd"].as_f64().unwrap_or(0.0);
            usage_line(
                cli,
                ctx,
                UsageLine {
                    input: est_input,
                    output: output_est,
                    cached: 0,
                    estimated: true,
                    priced,
                    cost,
                    retries: 0,
                    fallback: false,
                },
            );
            ctx.last_plain_text = partial_text.clone();
            history.push(Message::user(prompt));
            history.push(Message::assistant(format!("{partial_text} [interrupted]")));
            Err(CliError::new(130, "interrupted by user"))
        }
        Some(Ok(outcome)) => {
            if print_deltas {
                println!();
            }
            if !outcome.tool_calls.is_empty() && !ctx.suppress_output() {
                eprintln!(
                    "rustysec: warning: provider returned {} tool call(s) although none were offered; nothing was executed (--no-tools / tool_calling off)",
                    outcome.tool_calls.len()
                );
            }
            let (input, output, cached, estimated) = match outcome.usage {
                Some(u) => (
                    u.input_tokens,
                    u.output_tokens,
                    u.cached_tokens.unwrap_or(0),
                    false,
                ),
                None => (est_input, estimate_tokens(&outcome.content), 0, true),
            };
            let (usage_json, priced, _) = record_usage(
                ctx,
                input,
                output,
                cached,
                estimated,
                Some(outcome.latency_ms),
                Some(est_input),
            )?;
            let recorded = ctx
                .plain_tracker
                .record(BudgetPhase::Analysis, input, output);
            surface_budget_events(cli, ctx, &recorded.events);
            let cost = usage_json["estimated_cost_usd"].as_f64().unwrap_or(0.0);
            usage_line(
                cli,
                ctx,
                UsageLine {
                    input,
                    output,
                    cached,
                    estimated,
                    priced,
                    cost,
                    retries: outcome.retries,
                    fallback: outcome.streaming_fallback,
                },
            );
            ctx.last_plain_text = outcome.content.clone();
            history.push(Message::user(prompt));
            history.push(Message::assistant(outcome.content.clone()));
            Ok(SendOutcome {
                response: outcome.content,
                usage_json,
                context_json,
                budget_exceeded: recorded.hard_exceeded,
            })
        }
        Some(Err(failure)) => {
            if let Some(u) = failure.usage {
                let _ = record_usage(
                    ctx,
                    u.input_tokens,
                    u.output_tokens,
                    u.cached_tokens.unwrap_or(0),
                    false,
                    Some(start.elapsed().as_millis() as u64),
                    Some(est_input),
                );
                let recorded = ctx.plain_tracker.record(
                    BudgetPhase::Analysis,
                    u.input_tokens,
                    u.output_tokens,
                );
                surface_budget_events(cli, ctx, &recorded.events);
            }
            // Failed turn does not enter history.
            Err(CliError::new(5, failure.error.to_string()))
        }
    }
}
fn repl(cli: &Cli, ctx: &mut ChatContext, runtime: &tokio::runtime::Runtime) -> CliResult<u8> {
    if !cli.quiet {
        eprintln!(
            "Type a message, /help for local commands, /exit to quit. Session state is persisted locally per transcript mode (see status line); resume with `session resume <id>`."
        );
    }
    let stdin = std::io::stdin();
    let mut history: Vec<Message> = Vec::new();
    loop {
        if !cli.quiet {
            eprint!("> ");
            let _ = std::io::stderr().flush();
        }
        let mut line = String::new();
        match stdin.read_line(&mut line) {
            Ok(0) => return Ok(0), // EOF / Ctrl-D
            Ok(_) => {}
            Err(e) => return Err(CliError::new(1, format!("cannot read stdin: {e}"))),
        }
        let input = line.trim();
        if input.is_empty() {
            continue;
        }
        match input {
            "/exit" | "/quit" => return Ok(0),
            "/help" => {
                eprintln!(
                    "/help  show this help\n/exit  quit\n/model [name]  show or switch model for subsequent messages\n/usage  session token/cost totals so far\n/budget  budget caps, consumption, remaining, cache hits/misses\n/tools  list advertised tools\n/skills  list indexed skills and verdicts\n/skills reload  rescan skill directories\n/skill <name>  pin a skill for subsequent messages\n/no-skills  disable skill routing for this session\n/remember <text>  store an operator long-term memory item for this project (explicit write; secrets rejected)\n/approvals  list session approvals\n/revoke <n>  revoke session approval n\n/scope  show filesystem roots and network scope"
                );
                continue;
            }
            "/usage" => {
                let totals = ctx
                    .store
                    .lock()
                    .unwrap()
                    .session_totals(&ctx.session_id)
                    .unwrap_or_default();
                let used = totals.input_tokens + totals.output_tokens;
                eprintln!(
                    "session {}: calls={} in={} out={} cached={} {} · budget session {}/{} (remaining {}) · cache hits={} misses={} (this run)",
                    ctx.session_id,
                    totals.calls,
                    totals.input_tokens,
                    totals.output_tokens,
                    totals.cached_tokens,
                    fmt_cost(totals.estimated_cost_usd, any_pricing(&ctx.loaded)),
                    used,
                    ctx.budget_limits.session,
                    ctx.budget_limits.session.saturating_sub(used),
                    ctx.cache_stats.hits(),
                    ctx.cache_stats.misses()
                );
                continue;
            }
            "/budget" => {
                let (totals, by_phase, cache) = {
                    let store = ctx.store.lock().unwrap();
                    (
                        store.session_totals(&ctx.session_id).unwrap_or_default(),
                        store
                            .usage_by_phase(Some(&ctx.session_id))
                            .unwrap_or_default(),
                        store
                            .cache_stats(&rustysec_core::now_rfc3339())
                            .unwrap_or_default(),
                    )
                };
                let used = totals.input_tokens + totals.output_tokens;
                eprintln!(
                    "budget{}: session {}/{} tokens (remaining {}) · task limit {} tokens · soft warning at {:.0}% · output reserve {}",
                    if ctx.budget_limits.enabled {
                        ""
                    } else {
                        " (hard stops disabled: --no-budget)"
                    },
                    used,
                    ctx.budget_limits.session,
                    ctx.budget_limits.session.saturating_sub(used),
                    ctx.budget_limits.task,
                    ctx.budget_limits.soft_fraction * 100.0,
                    ctx.budget_limits.output_reserve
                );
                for phase in BudgetPhase::all() {
                    let phase_used = by_phase
                        .iter()
                        .find(|g| g.key == phase.as_str())
                        .map(|g| g.totals.input_tokens + g.totals.output_tokens)
                        .unwrap_or(0);
                    let limit = ctx.budget_limits.phase_limit(phase);
                    eprintln!(
                        "  phase {} (latest task): {}/{} tokens (remaining {})",
                        phase.as_str(),
                        phase_used,
                        limit,
                        limit.saturating_sub(phase_used)
                    );
                }
                let hits = ctx.cache_stats.hits();
                let misses = ctx.cache_stats.misses();
                eprintln!(
                    "cache: hits={hits} misses={misses} (this run{}) · persisted entries={} bytes={} total hits={}",
                    if hits + misses > 0 {
                        format!(
                            ", hit rate {:.0}%",
                            hits as f64 / (hits + misses) as f64 * 100.0
                        )
                    } else {
                        String::new()
                    },
                    cache.entries,
                    cache.total_bytes,
                    cache.hits
                );
                continue;
            }
            "/tools" => {
                match &ctx.gate {
                    Some(gate) => {
                        let specs = gate.registry().advertised(
                            ctx.mode,
                            ctx.autonomy,
                            gate.scope().is_some(),
                        );
                        if specs.is_empty() {
                            eprintln!("no tools advertised for mode={}", ctx.mode);
                        }
                        for spec in specs {
                            eprintln!(
                                "{} [{}] {}",
                                spec.name,
                                spec.risk_class.as_str(),
                                spec.description
                            );
                        }
                    }
                    None => {
                        eprintln!("tools disabled (--no-tools or provider.tool_calling = false)")
                    }
                }
                continue;
            }
            "/skills" => {
                match &ctx.skill_index {
                    Some(index) => {
                        for entry in &index.entries {
                            if entry.verdict.as_str() == "shadowed" {
                                continue;
                            }
                            eprintln!(
                                "{} [{}] {} ({}, {})",
                                entry.name,
                                entry.category(),
                                entry.verdict.as_str(),
                                entry.source.as_str(),
                                entry.trust.as_str()
                            );
                        }
                        let (valid, compat, unavailable, invalid, untrusted, shadowed) =
                            index.counts();
                        eprintln!(
                            "{valid} valid, {compat} compat, {unavailable} unavailable, {invalid} invalid, {untrusted} untrusted, {shadowed} shadowed; pinned: {}",
                            if ctx.options.pinned_skills.is_empty() {
                                "(none)".to_string()
                            } else {
                                ctx.options.pinned_skills.join(", ")
                            }
                        );
                    }
                    None => eprintln!("skills disabled for this session"),
                }
                continue;
            }
            "/skills reload" => {
                match scan_skills(
                    &ctx.loaded,
                    &ctx.options.skills_dirs,
                    &ctx.options.skills_compat_dirs,
                    ctx.options.trust_project_skills,
                ) {
                    Ok(index) => {
                        let (valid, compat, unavailable, invalid, untrusted, shadowed) =
                            index.counts();
                        eprintln!(
                            "skills reloaded: {valid} valid, {compat} compat, {unavailable} unavailable, {invalid} invalid, {untrusted} untrusted, {shadowed} shadowed"
                        );
                        ctx.skill_index = Some(index);
                    }
                    Err(e) => eprintln!("rustysec: {}", e.message),
                }
                continue;
            }
            _ if input.starts_with("/skill ") => {
                let name = input["/skill ".len()..].trim().to_string();
                match &ctx.skill_index {
                    Some(index) => match index.get(&name) {
                        Some(entry) if entry.is_routable(ctx.options.allow_missing_tools) => {
                            if !ctx.options.pinned_skills.contains(&name) {
                                ctx.options.pinned_skills.push(name.clone());
                            }
                            eprintln!("pinned skill {name} for subsequent messages");
                        }
                        Some(entry) => eprintln!(
                            "skill {name} is {} and cannot be pinned{}",
                            entry.verdict.as_str(),
                            if entry.missing_tools.is_empty() {
                                String::new()
                            } else {
                                format!(" (missing: {})", entry.missing_tools.join(", "))
                            }
                        ),
                        None => eprintln!("skill {name} not found (see /skills)"),
                    },
                    None => eprintln!("skills disabled for this session"),
                }
                continue;
            }
            "/no-skills" => {
                ctx.skill_index = None;
                ctx.options.pinned_skills.clear();
                eprintln!("skill routing disabled for this session");
                continue;
            }
            "/approvals" => {
                match &ctx.gate {
                    Some(gate) if !gate.session_approvals().is_empty() => {
                        for (i, a) in gate.session_approvals().iter().enumerate() {
                            eprintln!(
                                "{i}: {} target={} granted {}",
                                a.risk_class.as_str(),
                                a.target,
                                a.granted_at
                            );
                        }
                    }
                    _ => eprintln!("no session approvals"),
                }
                continue;
            }
            _ if input.starts_with("/revoke ") => {
                let arg = input["/revoke ".len()..].trim();
                match (arg.parse::<usize>(), ctx.gate.as_mut()) {
                    (Ok(n), Some(gate)) => match gate.revoke_session_approval(n) {
                        Some(a) => eprintln!(
                            "revoked session approval {n}: {} target={}",
                            a.risk_class.as_str(),
                            a.target
                        ),
                        None => eprintln!("no session approval {n}"),
                    },
                    _ => eprintln!("usage: /revoke <n> (see /approvals)"),
                }
                continue;
            }
            "/scope" => {
                eprintln!(
                    "filesystem roots: {}\n{}",
                    ctx.roots_display.join(", "),
                    ctx.scope_summary
                );
                continue;
            }
            _ if input == "/model" => {
                eprintln!("model={} tier={}", ctx.model, ctx.tier);
                continue;
            }
            _ if input.starts_with("/remember ") => {
                // Operator-confirmed explicit memory write (D6-8).
                // Tool/model output never writes memory; this REPL
                // command and `memory add` are the write paths.
                let text = input["/remember ".len()..].trim().to_string();
                if text.is_empty() {
                    eprintln!("usage: /remember <text>");
                } else {
                    let title: String = rustysec_core::redact::redact(&text)
                        .chars()
                        .take(80)
                        .collect();
                    match ctx
                        .store
                        .lock()
                        .unwrap()
                        .add_memory(&rustysec_storage::MemoryInput {
                            project_id: ctx.project_id.clone(),
                            kind: "engagement-fact".into(),
                            title,
                            body: text,
                            tags: Vec::new(),
                            trust: "operator".into(),
                            source_session_id: Some(ctx.session_id.clone()),
                            ..Default::default()
                        }) {
                        Ok(item) => eprintln!(
                            "memory {} stored (trust=operator, project={})",
                            item.id,
                            item.project_id.as_deref().unwrap_or("global")
                        ),
                        Err(e) => eprintln!("rustysec: memory not stored: {e}"),
                    }
                }
                continue;
            }
            _ if input.starts_with("/model ") => {
                ctx.model = input["/model ".len()..].trim().to_string();
                ctx.routing_reason = "repl:/model".to_string();
                eprintln!("model switched to {}", ctx.model);
                continue;
            }
            _ => {}
        }
        if ctx.tools_enabled {
            match run_agent_task(cli, ctx, runtime, input) {
                Ok(_) => continue,
                Err(e) => {
                    eprintln!("rustysec: {}", rustysec_core::redact::redact(&e.message));
                    continue;
                }
            }
        }
        match plain_turn(cli, ctx, runtime, &mut history, input) {
            Ok(_) => {}
            Err(e) if e.code == 130 => {
                continue;
            }
            Err(e) => {
                eprintln!("rustysec: {}", rustysec_core::redact::redact(&e.message));
                continue;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_decision_parsing_defaults_to_deny() {
        assert_eq!(parse_decision("y"), ApprovalDecision::Once);
        assert_eq!(parse_decision(" s "), ApprovalDecision::Session);
        assert_eq!(parse_decision("n"), ApprovalDecision::Deny);
        assert_eq!(parse_decision(""), ApprovalDecision::Deny);
        assert_eq!(parse_decision("whatever"), ApprovalDecision::Deny);
        assert_eq!(parse_decision("a"), ApprovalDecision::Abort);
    }

    #[test]
    fn approval_prompt_renders_redacted_args() {
        let request = ApprovalRequest {
            tool: "shell_template".into(),
            target: Some("/tmp/repo".into()),
            args_redacted: serde_json::json!({"template": "git_status"}),
            risk_class: RiskClass::ShellTemplate,
            scope_verdict: rustysec_tools::ScopeVerdict::InScope,
            cached: false,
            session_tokens: 42,
        };
        let text = render_approval_prompt(&request);
        assert!(text.contains("shell_template"));
        assert!(text.contains("[y] once"));
        assert!(text.contains("[s] session"));
        assert!(text.contains("[n] deny (default)"));
        assert!(text.contains("[a] abort"));
    }
    #[test]
    fn tui_subcommand_usage_errors_and_help() {
        use clap::CommandFactory;
        // Help lists tui in both feature configurations (D9-3).
        let help = Cli::command().render_help().to_string();
        assert!(help.contains("tui"), "{help}");
        // --json / --quiet with tui: usage error exit 2 (D9-2).
        for args in [
            vec!["rustysec", "--json", "tui"],
            vec!["rustysec", "--quiet", "tui"],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            let err = run(&cli).unwrap_err();
            assert_eq!(err.code, 2);
            assert!(err.message.contains("--json/--quiet"), "{}", err.message);
        }
        // Plain tui without a TTY (test harness) or without the
        // feature: exit 2 with a CLI pointer, never a half-render.
        let cli = Cli::try_parse_from(["rustysec", "tui"]).unwrap();
        let err = run(&cli).unwrap_err();
        assert_eq!(err.code, 2);
        assert!(
            err.message.contains("TTY") || err.message.contains("no TUI support"),
            "{}",
            err.message
        );
    }
}
