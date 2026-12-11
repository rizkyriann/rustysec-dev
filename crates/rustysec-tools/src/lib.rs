//! Typed tool registry, policy gate, scope validation, filesystem tools and
//! allowlisted shell templates (PRD §14, Phase 2 plan §6–§8).
//!
//! Invariants: no raw LLM shell anywhere; every proposal passes the policy
//! gate (schema → scope → approval → rate limit → audit) before execution;
//! tool output is untrusted data and reaches the model only as a compact,
//! redacted `tool-result/v1` envelope. This crate never imports provider
//! code — proposals arrive as plain data.

pub mod active_validation;
pub mod auth;
pub mod cache;
pub mod deep_recon;
pub mod envelope;
pub mod evidence;
pub mod external;
pub mod fs_tools;
pub mod observations;
pub mod policy;
pub mod proxy;
pub mod ratelimit;
pub mod registry;
pub mod scope;
pub mod shell;
pub mod validation;
pub mod wave_a;
pub mod wave_b;
pub mod wave_c;

use rustysec_core::{Mode, RiskClass};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

pub use cache::{CacheSettings, CacheStoreEntry, CachedEnvelope, ToolCache};
pub use envelope::{CompactToolResult, Counts, ErrorCode, Status};
pub use evidence::{EvidenceBlob, EvidenceProvider};
pub use observations::{
    AssetRef, CoverageSignal, GraphSink, GraphWrite, GraphWriteReport, Observations,
};
pub use policy::{
    ApprovalDecision, ApprovalHandler, ApprovalRequest, AuditRecord, AuditSink, EvidenceSink,
    GateConfig, GateOutcome, MemoryAuditSink, PolicyGate, SessionApproval,
};
pub use registry::Registry;
pub use scope::{NetworkScope, ScopeVerdict};

/// Static tool contract advertised to the model (FR-TOOL-1).
#[derive(Debug, Clone)]
pub struct ToolSpec {
    pub name: &'static str,
    /// ≤ 200 chars; this text costs tokens on every model call.
    pub description: &'static str,
    pub parameters: Value,
    pub risk_class: RiskClass,
    pub allowed_modes: &'static [Mode],
    pub timeout_default: Duration,
    pub timeout_max: Duration,
    pub rate_limit_class: RateLimitClass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitClass {
    Local,
    PerTarget,
}

/// What the gate must scope-check for a prepared call.
#[derive(Debug, Clone)]
pub enum ScopeCheck {
    /// Paths (as requested) that must resolve inside a filesystem root.
    /// The gate resolves them and passes canonical paths to execution.
    Filesystem(Vec<String>),
    /// Network target that must match the scope file allowlist.
    Network(String),
    /// Intent target set (Phase 5): every entry must match the scope
    /// allowlist; Rust generates the concrete target list from
    /// scope ∩ intent at execution, never model free-text verbatim.
    NetworkMulti(Vec<String>),
    /// Domain enumeration query (subfinder): the apex or a wildcard
    /// covering its subdomains must be in scope; results are
    /// post-filtered individually.
    NetworkDomain(String),
    None,
}

/// Execution-time context handed to a prepared call after the gate passes.
#[derive(Clone)]
pub struct ToolContext {
    pub roots: Vec<PathBuf>,
    pub timeout: Duration,
    pub capture_cap_bytes: usize,
    pub cancel: Arc<AtomicBool>,
    /// Owning session, for session-confined tools (`evidence_slice`).
    pub session_id: String,
    /// Evidence store access for `evidence_slice`; `None` until the
    /// CLI wires the storage-backed provider (Phase 4 chunk 3), in
    /// which case the tool fails typed instead of guessing.
    pub evidence: Option<Arc<dyn EvidenceProvider>>,
    /// Loaded network scope (Phase 5): adapters post-filter results
    /// and generate target lists from it. `None` = no scope file;
    /// network adapters are blocked by the gate before execution.
    pub scope: Option<scope::NetworkScope>,
}

/// Raw outcome of executing a tool, before envelope/evidence finalization.
#[derive(Debug, Clone)]
pub struct ToolOutcome {
    pub status: Status,
    pub error_code: Option<ErrorCode>,
    pub summary: String,
    pub data: Value,
    pub counts: Counts,
    pub warnings: Vec<String>,
    /// Raw output bytes for the evidence store (already capture-capped).
    pub raw: Vec<u8>,
    pub raw_truncated: bool,
    pub contains_secret_patterns: bool,
    pub exit_status: Option<i64>,
    /// Pre-existing evidence this outcome references (evidence_slice);
    /// the gate uses it when no new raw evidence is stored.
    pub evidence_id: Option<String>,
    /// Phase 11 Wave A pre-cap parser observations for the graph
    /// sink; never serialized into the envelope (not model-visible).
    pub observations: Observations,
}

impl ToolOutcome {
    pub fn ok(summary: impl Into<String>, data: Value, counts: Counts, raw: Vec<u8>) -> Self {
        Self {
            status: Status::Ok,
            error_code: None,
            summary: summary.into(),
            data,
            counts,
            warnings: Vec::new(),
            raw,
            raw_truncated: false,
            contains_secret_patterns: false,
            exit_status: None,
            evidence_id: None,
            observations: Observations::default(),
        }
    }
    pub fn error(code: ErrorCode, summary: impl Into<String>) -> Self {
        Self {
            status: Status::Error,
            error_code: Some(code),
            summary: summary.into(),
            data: serde_json::json!({}),
            counts: Counts::default(),
            warnings: Vec::new(),
            raw: Vec::new(),
            raw_truncated: false,
            contains_secret_patterns: false,
            exit_status: None,
            evidence_id: None,
            observations: Observations::default(),
        }
    }
}

/// A validated proposal ready for scope/approval checks and execution.
/// The execution closure is crate-internal plumbing: the only way to run it
/// is through [`PolicyGate::process`].
/// Execution closure for a prepared call (runs only after the gate).
pub type ExecuteFn = Box<dyn FnOnce(&ToolContext, &[PathBuf]) -> ToolOutcome + Send>;

pub struct PreparedCall {
    pub tool: String,
    pub risk_class: RiskClass,
    pub target: Option<String>,
    /// Canonical JSON of validated arguments (dedup key material).
    pub canonical_args: String,
    /// Typed arguments with defaults filled (cache/dedup key material;
    /// live-test fix: omitted-vs-explicit defaults must hit cache).
    pub normalized_args: Value,
    /// Arguments with secrets redacted, for audit storage.
    pub args_redacted: Value,
    pub scope_check: ScopeCheck,
    pub execute: ExecuteFn,
    /// Extra cache-key material (Phase 5): tool version, template /
    /// rules hashes. Any change is a different key (miss).
    pub cache_extra: Vec<String>,
    /// Security revalidation: bypass cache read/write (plan §5.6).
    /// Set by guided forms / typed arg, disclosed in audit.
    pub revalidate: bool,
    /// Phase 10 Wave A auth binding (DX-12): when the operator
    /// selected an auth profile (`--auth`), adapters that inject
    /// headers carry it here; the gate validates scope-hash/host/
    /// expiry after the scope verdict and before approval.
    pub auth: Option<AuthBinding>,
    /// Phase 10 Wave A: profile needs root (nmap syn/udp/os, DX-2).
    /// The gate refuses before approval when unprivileged — never a
    /// silent fallback to a different scan type.
    pub requires_privilege: bool,
}

/// Operator-selected auth material + the target set it will be used
/// against, for gate-side binding validation (DX-12).
#[derive(Clone)]
pub struct AuthBinding {
    /// One profile normally; two for the Wave E IDOR two-account
    /// probe (DH-16). The gate validates every profile's binding
    /// (scope hash + host allowlist + expiry) before approval.
    pub materials: Vec<std::sync::Arc<auth::AuthMaterial>>,
    pub targets: Vec<String>,
}

impl PreparedCall {
    /// Fill Phase 5 defaults for constructors that predate them.
    pub fn with_defaults(mut self) -> Self {
        if self.cache_extra.is_empty() {
            self.cache_extra = Vec::new();
        }
        self
    }
}

/// Typed validation failure (schema stage of the gate).
#[derive(Debug, Clone)]
pub struct ToolError {
    pub code: ErrorCode,
    pub message: String,
}

impl ToolError {
    pub fn validation(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::Validation,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for ToolError {}

/// One registered tool. `prepare` performs typed argument validation only;
/// it must not touch the filesystem/network/processes.
pub trait Tool: Send + Sync {
    fn spec(&self) -> ToolSpec;
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError>;
    /// Environment availability (Phase 5): external adapters whose
    /// binary is missing/too old/disabled are not advertised and
    /// fail typed if proposed anyway. Built-ins are always available.
    fn availability(&self) -> external::Availability {
        external::Availability::BuiltIn
    }
    /// External descriptor for `tools list|doctor`, when applicable.
    fn external_descriptor(&self) -> Option<external::ExternalDescriptor> {
        None
    }
}

/// SHA-256 hex digest (fs_hash, evidence, scope hashing).
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// True when text appears to contain secret patterns (redaction would change
/// it, or a known secret assignment shape is present).
pub fn contains_secret_patterns(text: &str) -> bool {
    rustysec_core::redact::redact(text) != text
}

/// Redact + cap a summary to the envelope's 500-char contract.
pub fn compact_summary(text: &str) -> String {
    let redacted = rustysec_core::redact::redact(text);
    let one_line: String = redacted
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    rustysec_core::redact::truncate(one_line.trim(), 500)
        .trim_end_matches("…[truncated]")
        .to_string()
}
