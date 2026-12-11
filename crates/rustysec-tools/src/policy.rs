//! Policy gate (plan §7): schema → scope → approval → rate limit → audit,
//! in that fixed order, for every proposal including blocked ones. There is
//! no execution path around this gate: prepared-call closures are only
//! invoked here.

use crate::envelope::{CompactToolResult, ErrorCode};
use crate::ratelimit::RateLimiter;
use crate::registry::Registry;
use crate::scope::{NetworkScope, ScopeVerdict, resolve_confined};
use crate::{PreparedCall, ScopeCheck, ToolContext};
use rustysec_core::{Autonomy, Mode, RiskClass};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

// ------------------------------------------------------------------- records

#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub id: String,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub event_type: String,
    pub detail_redacted_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct ApprovalRecord {
    pub id: String,
    pub session_id: String,
    pub task_id: Option<String>,
    pub tool: String,
    pub target: Option<String>,
    pub risk_class: String,
    pub decision: String,
    pub scope_hash: Option<String>,
    pub decided_at: String,
}

#[derive(Debug, Clone)]
pub struct ExecutionRecord {
    pub id: String,
    pub session_id: String,
    pub task_id: String,
    pub tool: String,
    pub risk_class: String,
    pub args_redacted_json: String,
    pub target: Option<String>,
    pub scope_verdict: String,
    pub scope_hash: Option<String>,
    pub approval_id: Option<String>,
    pub status: String,
    pub error_code: Option<String>,
    pub duration_ms: u64,
    pub exit_status: Option<i64>,
    pub evidence_id: Option<String>,
    pub cached: bool,
    pub created_at: String,
}

/// Persistence for audit/approval/execution records. Implemented by the CLI
/// over SQLite; in-memory in tests. Audit failure fails closed.
pub trait AuditSink: Send {
    fn audit(&mut self, record: &AuditRecord) -> Result<(), String>;
    fn approval(&mut self, record: &ApprovalRecord) -> Result<(), String>;
    fn execution(&mut self, record: &ExecutionRecord) -> Result<(), String>;
}

/// Raw-output evidence persistence; returns the evidence ID.
pub trait EvidenceSink: Send {
    fn store(
        &mut self,
        execution_id: &str,
        raw: &[u8],
        truncated: bool,
        contains_secret_patterns: bool,
    ) -> Result<String, String>;
}

#[derive(Default)]
pub struct MemoryAuditSink {
    pub audits: Vec<AuditRecord>,
    pub approvals: Vec<ApprovalRecord>,
    pub executions: Vec<ExecutionRecord>,
    pub evidence: Vec<(String, Vec<u8>)>,
    pub fail_audit: bool,
}
impl AuditSink for MemoryAuditSink {
    fn audit(&mut self, record: &AuditRecord) -> Result<(), String> {
        if self.fail_audit {
            return Err("audit sink unavailable".into());
        }
        self.audits.push(record.clone());
        Ok(())
    }
    fn approval(&mut self, record: &ApprovalRecord) -> Result<(), String> {
        self.approvals.push(record.clone());
        Ok(())
    }
    fn execution(&mut self, record: &ExecutionRecord) -> Result<(), String> {
        self.executions.push(record.clone());
        Ok(())
    }
}
impl EvidenceSink for MemoryAuditSink {
    fn store(
        &mut self,
        _execution_id: &str,
        raw: &[u8],
        _truncated: bool,
        _secret: bool,
    ) -> Result<String, String> {
        let id = rustysec_core::new_id("ev");
        self.evidence.push((id.clone(), raw.to_vec()));
        Ok(id)
    }
}

// ------------------------------------------------------------------ approval

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    Once,
    Session,
    Deny,
    Abort,
}

#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    pub tool: String,
    pub target: Option<String>,
    pub args_redacted: Value,
    pub risk_class: RiskClass,
    pub scope_verdict: ScopeVerdict,
    pub cached: bool,
    pub session_tokens: u64,
}

pub trait ApprovalHandler: Send {
    fn request(&mut self, request: &ApprovalRequest) -> ApprovalDecision;
}

/// Headless handler that always denies (non-interactive fail-closed).
pub struct DenyAll;
impl ApprovalHandler for DenyAll {
    fn request(&mut self, _request: &ApprovalRequest) -> ApprovalDecision {
        ApprovalDecision::Deny
    }
}

#[derive(Debug, Clone)]
pub struct SessionApproval {
    pub risk_class: RiskClass,
    pub target: String,
    pub granted_at: String,
}

// ---------------------------------------------------------------------- gate

pub struct GateConfig {
    pub mode: Mode,
    pub autonomy: Autonomy,
    pub permissions: BTreeMap<String, String>,
    pub roots: Vec<PathBuf>,
    pub scope: Option<NetworkScope>,
    pub require_scope_for_network_active: bool,
    pub default_timeout: Duration,
    pub max_timeout: Duration,
    pub capture_cap_bytes: usize,
    pub rate_limit_per_target_per_minute: u64,
    pub rate_limit_global_per_minute: u64,
    pub session_id: String,
    /// `--approve-class` pre-approvals for this run.
    pub preapproved_classes: Vec<RiskClass>,
}

#[derive(Debug, Clone)]
pub struct GateOutcome {
    pub envelope: CompactToolResult,
    pub execution_id: String,
    /// approved-once | approved-session | denied | aborted | auto | None
    pub approval_decision: Option<String>,
    pub abort: bool,
}

pub struct PolicyGate {
    registry: Registry,
    config: GateConfig,
    limiter: RateLimiter,
    audit: Box<dyn AuditSink>,
    evidence: Box<dyn EvidenceSink>,
    session_approvals: Vec<SessionApproval>,
    task_id: String,
    pub cancel: Arc<AtomicBool>,
    /// Phase 4 tool-output cache (plan §9). `None` = no caching;
    /// installed by the CLI over SQLite (chunk 3).
    cache: Option<(
        Box<dyn crate::cache::ToolCache>,
        crate::cache::CacheSettings,
    )>,
    /// Phase 4 evidence fetch for `evidence_slice` (plan §8).
    evidence_provider: Option<Arc<dyn crate::evidence::EvidenceProvider>>,
    /// Phase 11 Wave A graph-write seam: bound engagement sink.
    /// `None` = no engagement; observations dropped, no writes.
    graph_sink: Option<Box<dyn crate::observations::GraphSink>>,
    /// Intent this execution serves (Wave B workers set it);
    /// recorded on the exploration row.
    intent_id: Option<String>,
}

/// Effective-root check for privileged profiles (nmap syn/udp/os,
/// DX-2). Linux-first: `/proc/self/status` Uid line (real, effective,
/// saved, fs); effective == 0 means raw sockets are available.
pub fn is_privileged() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(effective) = parts.next() {
                    return effective == "0";
                }
            }
        }
    }
    false
}

fn redact_value(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(rustysec_core::redact::redact(s)),
        Value::Array(items) => Value::Array(items.iter().map(redact_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let lower = k.to_ascii_lowercase();
                    if (lower.contains("api_key")
                        || lower.contains("secret")
                        || lower.contains("password")
                        || lower == "token"
                        || lower == "cookie"
                        || lower == "set-cookie"
                        || lower == "authorization"
                        || lower == "x-api-key"
                        || lower == "x-auth-token")
                        && !v.is_null()
                    {
                        (k.clone(), Value::String("[REDACTED]".into()))
                    } else {
                        (k.clone(), redact_value(v))
                    }
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

impl PolicyGate {
    pub fn new(
        registry: Registry,
        config: GateConfig,
        audit: Box<dyn AuditSink>,
        evidence: Box<dyn EvidenceSink>,
    ) -> Self {
        let per_target = config
            .scope
            .as_ref()
            .and_then(|s| s.rate_limit_per_target_per_minute)
            .unwrap_or(config.rate_limit_per_target_per_minute);
        let limiter = RateLimiter::new(per_target, config.rate_limit_global_per_minute);
        Self {
            registry,
            config,
            limiter,
            audit,
            evidence,
            session_approvals: Vec::new(),
            task_id: String::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            cache: None,
            evidence_provider: None,
            graph_sink: None,
            intent_id: None,
        }
    }

    /// Install the tool-output cache backend + settings. Lookup
    /// happens after scope+approval inside `process` (plan §9.2);
    /// there is no other cache read path.
    pub fn set_cache(
        &mut self,
        cache: Box<dyn crate::cache::ToolCache>,
        settings: crate::cache::CacheSettings,
    ) {
        self.cache = Some((cache, settings));
    }

    /// Install evidence fetching for `evidence_slice`. Without it
    /// the tool fails typed; with it, session confinement is still
    /// enforced in the tool against the gate's session id.
    pub fn set_evidence_provider(&mut self, provider: Arc<dyn crate::evidence::EvidenceProvider>) {
        self.evidence_provider = Some(provider);
    }

    /// Bind an engagement graph sink (Phase 11 Wave A). Graph
    /// writes happen deterministically after evidence storage and
    /// before the envelope is returned to any caller/LLM; blocked
    /// and cache-hit executions never write (a cache hit is not new
    /// exploration and must not refresh last_seen/coverage).
    pub fn set_graph_sink(&mut self, sink: Box<dyn crate::observations::GraphSink>) {
        self.graph_sink = Some(sink);
    }

    pub fn set_intent(&mut self, intent_id: Option<String>) {
        self.intent_id = intent_id;
    }

    /// Scope component of cache keys: the network scope hash when a
    /// scope file is loaded, otherwise a hash of the filesystem
    /// roots, so entries never leak across engagements/roots.
    fn cache_scope_hash(&self) -> String {
        match self.scope_hash() {
            Some(hash) => hash,
            None => {
                let roots: Vec<String> = self
                    .config
                    .roots
                    .iter()
                    .map(|r| r.to_string_lossy().to_string())
                    .collect();
                crate::sha256_hex(roots.join("\u{1f}").as_bytes())
            }
        }
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }
    pub fn roots(&self) -> &[PathBuf] {
        &self.config.roots
    }
    pub fn scope(&self) -> Option<&NetworkScope> {
        self.config.scope.as_ref()
    }
    pub fn scope_hash(&self) -> Option<String> {
        self.config.scope.as_ref().map(|s| s.hash.clone())
    }
    pub fn set_task(&mut self, task_id: &str) {
        self.task_id = task_id.to_string();
    }
    /// Normalized (defaults-filled) args JSON for dedup keys, or
    /// `None` for unknown/invalid calls. Pure validation; executes
    /// nothing and grants nothing.
    pub fn normalized_args(&self, tool_name: &str, args: &Value) -> Option<String> {
        self.registry
            .get(tool_name)?
            .prepare(args)
            .ok()
            .map(|p| p.normalized_args.to_string())
    }
    pub fn session_approvals(&self) -> &[SessionApproval] {
        &self.session_approvals
    }
    pub fn revoke_session_approval(&mut self, index: usize) -> Option<SessionApproval> {
        if index < self.session_approvals.len() {
            let removed = self.session_approvals.remove(index);
            let _ = self.write_audit(
                "session-approval-revoked",
                serde_json::json!({"risk_class": removed.risk_class.as_str(), "target": removed.target}),
            );
            Some(removed)
        } else {
            None
        }
    }

    fn write_audit(&mut self, event_type: &str, detail: Value) -> Result<(), String> {
        let record = AuditRecord {
            id: rustysec_core::new_id("audit"),
            session_id: Some(self.config.session_id.clone()),
            task_id: if self.task_id.is_empty() {
                None
            } else {
                Some(self.task_id.clone())
            },
            event_type: event_type.to_string(),
            detail_redacted_json: redact_value(&detail).to_string(),
            created_at: rustysec_core::now_rfc3339(),
        };
        self.audit.audit(&record)
    }

    fn session_approved(&self, risk: RiskClass, target: &str) -> bool {
        if risk.never_preapprovable() {
            return false;
        }
        self.config.preapproved_classes.contains(&risk)
            || self
                .session_approvals
                .iter()
                .any(|a| a.risk_class == risk && a.target == target)
    }

    /// Approval requirement per plan §7.2. Returns Some(decision-label) for
    /// auto/session approval, None when a prompt is required, and
    /// Err(summary) when config denies the class outright.
    fn approval_requirement(
        &self,
        risk: RiskClass,
        target: &str,
    ) -> Result<Option<&'static str>, String> {
        let permission = self
            .config
            .permissions
            .get(risk.as_str())
            .map(|s| s.as_str())
            .unwrap_or("approval");
        if permission == "deny" {
            return Err(format!(
                "risk class {} is denied by tools.permissions config",
                risk.as_str()
            ));
        }
        if self.session_approved(risk, target) {
            return Ok(Some("approved-session"));
        }
        let auto = match self.config.autonomy {
            Autonomy::Manual => false,
            Autonomy::Assisted => risk == RiskClass::ReadOnly && permission == "auto",
            Autonomy::Autonomous => {
                matches!(risk, RiskClass::ReadOnly | RiskClass::NetworkPassive)
                    && permission != "approval"
            }
        };
        // Config may tighten (permission=approval) but never loosen below
        // the floor: shell/network-active/intrusive/write always prompt in
        // Assisted, intrusive/write always prompt everywhere.
        if auto { Ok(Some("auto")) } else { Ok(None) }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_blocked(
        &mut self,
        execution_id: &str,
        tool: &str,
        risk: RiskClass,
        args_redacted: &Value,
        target: Option<String>,
        verdict: ScopeVerdict,
        code: ErrorCode,
        summary: String,
        approval: Option<(String, String)>, // (approval_id, decision)
        abort: bool,
    ) -> GateOutcome {
        let envelope = CompactToolResult::blocked(tool, target.clone(), code, summary.clone());
        let _ = self.audit.execution(&ExecutionRecord {
            id: execution_id.to_string(),
            session_id: self.config.session_id.clone(),
            task_id: self.task_id.clone(),
            tool: tool.to_string(),
            risk_class: risk.as_str().to_string(),
            args_redacted_json: args_redacted.to_string(),
            target,
            scope_verdict: verdict.as_str().to_string(),
            scope_hash: self.scope_hash(),
            approval_id: approval.as_ref().map(|(id, _)| id.clone()),
            status: "blocked".into(),
            error_code: Some(code.as_str().to_string()),
            duration_ms: 0,
            exit_status: None,
            evidence_id: None,
            cached: false,
            created_at: rustysec_core::now_rfc3339(),
        });
        let _ = self.write_audit(
            "blocked",
            serde_json::json!({"tool": tool, "error_code": code.as_str(), "summary": summary}),
        );
        GateOutcome {
            envelope,
            execution_id: execution_id.to_string(),
            approval_decision: approval.map(|(_, d)| d),
            abort,
        }
    }

    /// Record a dedup cache hit (agent-level): audited, not re-executed,
    /// not re-approved (plan §5.3).
    pub fn record_cached(&mut self, envelope: &CompactToolResult, args_redacted: &Value) {
        let _ = self.write_audit(
            "executed",
            serde_json::json!({"tool": envelope.tool, "cached": true, "evidence_id": envelope.evidence_id}),
        );
        let _ = self.audit.execution(&ExecutionRecord {
            id: rustysec_core::new_id("exec"),
            session_id: self.config.session_id.clone(),
            task_id: self.task_id.clone(),
            tool: envelope.tool.clone(),
            risk_class: self
                .registry
                .spec(&envelope.tool)
                .map(|s| s.risk_class.as_str().to_string())
                .unwrap_or_else(|| "read-only".into()),
            args_redacted_json: args_redacted.to_string(),
            target: envelope.target.clone(),
            scope_verdict: ScopeVerdict::InScope.as_str().to_string(),
            scope_hash: self.scope_hash(),
            approval_id: None,
            status: envelope.status.as_str().to_string(),
            error_code: envelope.error_code.map(|c| c.as_str().to_string()),
            duration_ms: 0,
            exit_status: envelope.exit_status,
            evidence_id: envelope.evidence_id.clone(),
            cached: true,
            created_at: rustysec_core::now_rfc3339(),
        });
    }

    /// Network scope verdict for one/many targets (Phase 5, D5-5):
    /// a scope file is required for every network risk class in
    /// every mode where the tool exists; exclusions win; any
    /// out-of-scope target blocks the whole call before approval.
    fn network_verdict(
        &self,
        risk: RiskClass,
        targets: &[String],
        domain_query: bool,
    ) -> Result<ScopeVerdict, (ScopeVerdict, String)> {
        let Some(scope) = &self.config.scope else {
            return Err((
                ScopeVerdict::OutOfScope,
                "Blocked: network tools require a scope file (--scope); none is loaded".into(),
            ));
        };
        if !scope.risk_class_allowed(risk) {
            return Err((
                ScopeVerdict::Excluded,
                format!(
                    "Blocked: risk class {} is not in the scope file's allowed_risk_classes",
                    risk.as_str()
                ),
            ));
        }
        for target in targets {
            let verdict = if domain_query {
                scope.domain_query_verdict(target)
            } else {
                scope.verdict(target)
            };
            if !verdict.allowed() {
                let why = match verdict {
                    ScopeVerdict::Excluded => "target is excluded by the scope file",
                    _ => "target is not in the configured scope allowlist",
                };
                return Err((verdict, format!("Blocked: {why}: {target}")));
            }
        }
        Ok(ScopeVerdict::InScope)
    }

    /// The single choke point. `args_json` is the model's raw arguments
    /// string; everything after parsing is typed and gated.
    pub fn process(
        &mut self,
        tool_name: &str,
        args_json: &str,
        handler: &mut dyn ApprovalHandler,
        session_tokens: u64,
    ) -> GateOutcome {
        let execution_id = rustysec_core::new_id("exec");
        let spec = self.registry.spec(tool_name);
        let risk = spec
            .as_ref()
            .map(|s| s.risk_class)
            .unwrap_or(RiskClass::Intrusive);

        // Audit the proposal first; audit failure fails closed (SEC-8).
        let raw_args_value: Value =
            serde_json::from_str(args_json).unwrap_or(Value::String(args_json.to_string()));
        let args_redacted = redact_value(&raw_args_value);
        if let Err(e) = self.write_audit(
            "proposal",
            serde_json::json!({"tool": tool_name, "args": args_redacted}),
        ) {
            return self.finish_blocked(
                &execution_id,
                tool_name,
                risk,
                &args_redacted,
                None,
                ScopeVerdict::NoScopeRequired,
                ErrorCode::ToolFailed,
                format!("Blocked: audit log unavailable, refusing unaudited execution ({e})"),
                None,
                false,
            );
        }

        // 1. Schema / typed validation.
        let Some(tool) = self.registry.get(tool_name) else {
            return self.finish_blocked(
                &execution_id,
                tool_name,
                risk,
                &args_redacted,
                None,
                ScopeVerdict::NoScopeRequired,
                ErrorCode::Validation,
                format!("Blocked: unknown tool '{tool_name}'"),
                None,
                false,
            );
        };
        let spec = tool.spec();
        if !spec.allowed_modes.contains(&self.config.mode) {
            return self.finish_blocked(
                &execution_id,
                tool_name,
                risk,
                &args_redacted,
                None,
                ScopeVerdict::NoScopeRequired,
                ErrorCode::Validation,
                format!(
                    "Blocked: tool '{tool_name}' is not available in {} mode",
                    self.config.mode
                ),
                None,
                false,
            );
        }
        if !tool.availability().is_available() {
            return self.finish_blocked(
                &execution_id,
                tool_name,
                risk,
                &args_redacted,
                None,
                ScopeVerdict::NoScopeRequired,
                ErrorCode::ToolMissing,
                format!(
                    "Blocked: tool '{tool_name}' is {} in this environment; it is not advertised until installed",
                    tool.availability().label()
                ),
                None,
                false,
            );
        }
        let args: Value = match serde_json::from_str(args_json) {
            Ok(v) => v,
            Err(e) => {
                return self.finish_blocked(
                    &execution_id,
                    tool_name,
                    risk,
                    &args_redacted,
                    None,
                    ScopeVerdict::NoScopeRequired,
                    ErrorCode::Validation,
                    format!("Blocked: arguments are not valid JSON ({e}); send a JSON object"),
                    None,
                    false,
                );
            }
        };
        if !args.is_object() {
            return self.finish_blocked(
                &execution_id,
                tool_name,
                risk,
                &args_redacted,
                None,
                ScopeVerdict::NoScopeRequired,
                ErrorCode::Validation,
                "Blocked: arguments must be a JSON object".into(),
                None,
                false,
            );
        }
        let prepared: PreparedCall = match tool.prepare(&args) {
            Ok(p) => p,
            Err(e) => {
                return self.finish_blocked(
                    &execution_id,
                    tool_name,
                    risk,
                    &args_redacted,
                    None,
                    ScopeVerdict::NoScopeRequired,
                    e.code,
                    format!("Blocked: {}", e.message),
                    None,
                    false,
                );
            }
        };
        let args_redacted = redact_value(&prepared.args_redacted);
        let risk = prepared.risk_class;
        // Coverage auth-state dimension (Appendix D): operator auth
        // profile label only, never material.
        let auth_state = match &prepared.auth {
            Some(binding) => format!(
                "authenticated:{}",
                binding.materials.first().map(|m| m.label()).unwrap_or("?")
            ),
            None => "unauthenticated".to_string(),
        };
        let target_label = prepared
            .target
            .clone()
            .unwrap_or_else(|| "(local)".to_string());

        // 2. Scope verdict.
        let (verdict, resolved_paths) = match &prepared.scope_check {
            ScopeCheck::Filesystem(paths) => {
                let mut resolved = Vec::new();
                let mut failure: Option<String> = None;
                for path in paths {
                    match resolve_confined(&self.config.roots, path) {
                        Ok(p) => resolved.push(p),
                        Err(e) => {
                            failure = Some(e);
                            break;
                        }
                    }
                }
                match failure {
                    Some(e) => {
                        return self.finish_blocked(
                            &execution_id,
                            tool_name,
                            risk,
                            &args_redacted,
                            prepared.target.clone(),
                            ScopeVerdict::OutOfScope,
                            ErrorCode::Scope,
                            format!("Blocked: {e}"),
                            None,
                            false,
                        );
                    }
                    None => (ScopeVerdict::InScope, resolved),
                }
            }
            ScopeCheck::Network(target) => {
                match self.network_verdict(risk, std::slice::from_ref(target), false) {
                    Ok(verdict) => (verdict, Vec::new()),
                    Err((verdict, summary)) => {
                        return self.finish_blocked(
                            &execution_id,
                            tool_name,
                            risk,
                            &args_redacted,
                            prepared.target.clone(),
                            verdict,
                            ErrorCode::Scope,
                            summary,
                            None,
                            false,
                        );
                    }
                }
            }
            ScopeCheck::NetworkMulti(targets) => match self.network_verdict(risk, targets, false) {
                Ok(verdict) => (verdict, Vec::new()),
                Err((verdict, summary)) => {
                    return self.finish_blocked(
                        &execution_id,
                        tool_name,
                        risk,
                        &args_redacted,
                        prepared.target.clone(),
                        verdict,
                        ErrorCode::Scope,
                        summary,
                        None,
                        false,
                    );
                }
            },
            ScopeCheck::NetworkDomain(domain) => {
                match self.network_verdict(risk, std::slice::from_ref(domain), true) {
                    Ok(verdict) => (verdict, Vec::new()),
                    Err((verdict, summary)) => {
                        return self.finish_blocked(
                            &execution_id,
                            tool_name,
                            risk,
                            &args_redacted,
                            prepared.target.clone(),
                            verdict,
                            ErrorCode::Scope,
                            summary,
                            None,
                            false,
                        );
                    }
                }
            }
            ScopeCheck::None => (ScopeVerdict::NoScopeRequired, Vec::new()),
        };

        // 2b. Phase 10 Wave A pre-approval checks (DX-2/DX-12): auth
        // binding (scope hash + host allowlist + expiry) and root
        // requirement fail closed before the approval prompt, so an
        // operator never approves a call that cannot legitimately run.
        if prepared.requires_privilege && !is_privileged() {
            let _ = self.write_audit(
                "privilege-blocked",
                serde_json::json!({"tool": tool_name, "target": target_label}),
            );
            return self.finish_blocked(
                &execution_id,
                tool_name,
                risk,
                &args_redacted,
                prepared.target.clone(),
                verdict,
                ErrorCode::ToolFailed,
                format!(
                    "Blocked: {tool_name} profile requires root privileges (raw sockets); re-run as root or use the unprivileged connect profile — no silent fallback"
                ),
                None,
                false,
            );
        }
        if let Some(binding) = &prepared.auth {
            let scope_hash = self.scope_hash().unwrap_or_default();
            // Wave E: IDOR binds two profiles; every profile is
            // validated before approval (DH-16).
            for material in &binding.materials {
                match material.validate_binding(
                    &scope_hash,
                    &binding.targets,
                    crate::cache::now_epoch_seconds(),
                ) {
                    Ok(()) => {
                        let _ = self.write_audit(
                            "auth-used",
                            serde_json::json!({
                                "tool": tool_name,
                                "auth_profile": material.label(),
                                "auth_kind": material.kind().as_str(),
                                "auth_hash_prefix": material.hash_prefix(),
                                "target": target_label,
                            }),
                        );
                    }
                    Err(e) => {
                        let _ = self.write_audit(
                            "auth-blocked",
                            serde_json::json!({
                                "tool": tool_name,
                                "auth_profile": material.label(),
                                "auth_hash_prefix": material.hash_prefix(),
                                "target": target_label,
                            }),
                        );
                        return self.finish_blocked(
                            &execution_id,
                            tool_name,
                            risk,
                            &args_redacted,
                            prepared.target.clone(),
                            verdict,
                            ErrorCode::Scope,
                            format!("Blocked: {e}"),
                            None,
                            false,
                        );
                    }
                }
            }
        }

        // 3. Approval.
        let (approval_id, approval_decision) = match self.approval_requirement(risk, &target_label)
        {
            Err(summary) => {
                return self.finish_blocked(
                    &execution_id,
                    tool_name,
                    risk,
                    &args_redacted,
                    prepared.target.clone(),
                    verdict,
                    ErrorCode::ApprovalDenied,
                    format!("Blocked: {summary}"),
                    None,
                    false,
                );
            }
            Ok(Some(label)) => {
                let id = rustysec_core::new_id("appr");
                let record = ApprovalRecord {
                    id: id.clone(),
                    session_id: self.config.session_id.clone(),
                    task_id: Some(self.task_id.clone()),
                    tool: tool_name.to_string(),
                    target: prepared.target.clone(),
                    risk_class: risk.as_str().to_string(),
                    decision: label.to_string(),
                    scope_hash: self.scope_hash(),
                    decided_at: rustysec_core::now_rfc3339(),
                };
                if self.audit.approval(&record).is_err() {
                    return self.finish_blocked(
                        &execution_id,
                        tool_name,
                        risk,
                        &args_redacted,
                        prepared.target.clone(),
                        verdict,
                        ErrorCode::ToolFailed,
                        "Blocked: approval could not be recorded; refusing unaudited execution"
                            .into(),
                        None,
                        false,
                    );
                }
                (id, label.to_string())
            }
            Ok(None) => {
                let request = ApprovalRequest {
                    tool: tool_name.to_string(),
                    target: prepared.target.clone(),
                    args_redacted: args_redacted.clone(),
                    risk_class: risk,
                    scope_verdict: verdict,
                    cached: false,
                    session_tokens,
                };
                let decision = handler.request(&request);
                let (label, proceed, abort) = match decision {
                    ApprovalDecision::Once => ("approved-once", true, false),
                    ApprovalDecision::Session => {
                        if !risk.never_preapprovable() {
                            self.session_approvals.push(SessionApproval {
                                risk_class: risk,
                                target: target_label.clone(),
                                granted_at: rustysec_core::now_rfc3339(),
                            });
                            let _ = self.write_audit(
                                    "session-approval-granted",
                                    serde_json::json!({"risk_class": risk.as_str(), "target": target_label}),
                                );
                            ("approved-session", true, false)
                        } else {
                            ("approved-once", true, false)
                        }
                    }
                    ApprovalDecision::Deny => ("denied", false, false),
                    ApprovalDecision::Abort => ("aborted", false, true),
                };
                let id = rustysec_core::new_id("appr");
                let record = ApprovalRecord {
                    id: id.clone(),
                    session_id: self.config.session_id.clone(),
                    task_id: Some(self.task_id.clone()),
                    tool: tool_name.to_string(),
                    target: prepared.target.clone(),
                    risk_class: risk.as_str().to_string(),
                    decision: label.to_string(),
                    scope_hash: self.scope_hash(),
                    decided_at: rustysec_core::now_rfc3339(),
                };
                let _ = self.audit.approval(&record);
                let _ = self.write_audit(
                        if proceed { "approved" } else { "denied" },
                        serde_json::json!({"tool": tool_name, "decision": label, "target": target_label}),
                    );
                if !proceed {
                    return self.finish_blocked(
                        &execution_id,
                        tool_name,
                        risk,
                        &args_redacted,
                        prepared.target.clone(),
                        verdict,
                        ErrorCode::ApprovalDenied,
                        if abort {
                            "Blocked: user aborted the task at the approval prompt".into()
                        } else {
                            "Blocked: user denied approval; propose a safer alternative or stop"
                                .into()
                        },
                        Some((id, label.to_string())),
                        abort,
                    );
                }
                (id, label.to_string())
            }
        };

        // 3b. Cache lookup (Phase 4, plan §9.2): strictly after scope
        // validation and the approval decision above, so a hit can
        // never bypass either and denied/out-of-scope calls (which
        // returned earlier) are never served or populated. Note the
        // approval prompt therefore cannot show cache status yet;
        // disclosure is on the served envelope + audit (chunk 3 may
        // add a post-approval notice in the CLI).
        let cache_plan = match &self.cache {
            Some((_, settings)) if settings.active() && !prepared.revalidate => {
                crate::cache::plan_for_call_extra(
                    settings,
                    tool_name,
                    &prepared.normalized_args,
                    prepared.target.as_deref(),
                    &self.cache_scope_hash(),
                    &resolved_paths,
                    &self.config.roots,
                    &prepared.cache_extra,
                )
            }
            _ => None,
        };
        if let (Some(plan), Some((cache, _))) = (&cache_plan, &mut self.cache)
            && let Some(hit) = cache.get(&plan.key)
        {
            match validate_cached_envelope(&hit, tool_name, prepared.target.as_deref()) {
                Some(mut envelope) => {
                    let age = crate::cache::cache_age_seconds(
                        &hit.created_at,
                        crate::cache::now_epoch_seconds(),
                    )
                    .unwrap_or(0);
                    envelope.cached = true;
                    envelope.cache_age_seconds = Some(age);
                    envelope.duration_ms = 0;
                    if envelope.evidence_id.is_none() {
                        envelope.evidence_id = hit.evidence_id.clone();
                    }
                    let now = crate::cache::format_rfc3339(crate::cache::now_epoch_seconds());
                    cache.touch(&plan.key, &now);
                    if self
                        .write_audit(
                            "executed",
                            serde_json::json!({"tool": tool_name, "target": target_label,
                                "cached": true, "cache_age_seconds": age,
                                "evidence_id": envelope.evidence_id}),
                        )
                        .is_err()
                    {
                        return self.finish_blocked(
                            &execution_id,
                            tool_name,
                            risk,
                            &args_redacted,
                            prepared.target.clone(),
                            verdict,
                            ErrorCode::ToolFailed,
                            "Blocked: audit log unavailable, refusing unaudited execution".into(),
                            Some((approval_id, approval_decision)),
                            false,
                        );
                    }
                    let _ = self.audit.execution(&ExecutionRecord {
                        id: execution_id.clone(),
                        session_id: self.config.session_id.clone(),
                        task_id: self.task_id.clone(),
                        tool: tool_name.to_string(),
                        risk_class: risk.as_str().to_string(),
                        args_redacted_json: args_redacted.to_string(),
                        target: prepared.target.clone(),
                        scope_verdict: verdict.as_str().to_string(),
                        scope_hash: self.scope_hash(),
                        approval_id: Some(approval_id),
                        status: envelope.status.as_str().to_string(),
                        error_code: None,
                        duration_ms: 0,
                        exit_status: envelope.exit_status,
                        evidence_id: envelope.evidence_id.clone(),
                        cached: true,
                        created_at: rustysec_core::now_rfc3339(),
                    });
                    return GateOutcome {
                        envelope,
                        execution_id,
                        approval_decision: Some(approval_decision),
                        abort: false,
                    };
                }
                None => {
                    // Poisoned/corrupt entry (plan §9.4): evict, then
                    // fall through to real execution.
                    cache.delete(&plan.key);
                    let _ = self.write_audit(
                        "cache-poisoned-evicted",
                        serde_json::json!({"tool": tool_name, "target": target_label}),
                    );
                }
            }
        }

        // 4. Rate limit.
        let rate_target = match spec.rate_limit_class {
            crate::RateLimitClass::PerTarget => target_label.clone(),
            crate::RateLimitClass::Local => "(local)".to_string(),
        };
        if !self.limiter.check(&rate_target) {
            return self.finish_blocked(
                &execution_id,
                tool_name,
                risk,
                &args_redacted,
                prepared.target.clone(),
                verdict,
                ErrorCode::RateLimited,
                "Blocked: rate limit reached for this target; wait before retrying".into(),
                Some((approval_id, approval_decision)),
                false,
            );
        }

        // 5. Audit before execution; failure fails closed.
        if self
            .write_audit(
                "executed",
                serde_json::json!({"tool": tool_name, "target": target_label, "risk_class": risk.as_str()}),
            )
            .is_err()
        {
            return self.finish_blocked(
                &execution_id,
                tool_name,
                risk,
                &args_redacted,
                prepared.target.clone(),
                verdict,
                ErrorCode::ToolFailed,
                "Blocked: audit log unavailable, refusing unaudited execution".into(),
                Some((approval_id, approval_decision)),
                false,
            );
        }

        // Execute (synchronous; shell templates enforce timeout/cancel).
        let timeout = spec
            .timeout_default
            .min(spec.timeout_max)
            .min(self.config.max_timeout);
        let ctx = ToolContext {
            roots: self.config.roots.clone(),
            timeout,
            capture_cap_bytes: self.config.capture_cap_bytes,
            cancel: self.cancel.clone(),
            session_id: self.config.session_id.clone(),
            evidence: self.evidence_provider.clone(),
            scope: self.config.scope.clone(),
        };
        let started = Instant::now();
        let outcome = (prepared.execute)(&ctx, &resolved_paths);
        let duration_ms = started.elapsed().as_millis() as u64;

        // Evidence before envelope finalization.
        let mut warnings: Vec<String> = outcome
            .warnings
            .iter()
            .map(|w| crate::compact_summary(w))
            .collect();
        if outcome.raw_truncated {
            warnings.push("raw output truncated at capture cap; evidence is partial".into());
        }
        if outcome.contains_secret_patterns {
            warnings.push(
                "output contained secret patterns; envelope redacted, evidence flagged".into(),
            );
        }
        let evidence_id = if outcome.raw.is_empty() {
            outcome.evidence_id.clone()
        } else {
            match self.evidence.store(
                &execution_id,
                &outcome.raw,
                outcome.raw_truncated,
                outcome.contains_secret_patterns,
            ) {
                Ok(id) => Some(id),
                Err(e) => {
                    warnings.push(crate::compact_summary(&format!(
                        "evidence could not be stored: {e}"
                    )));
                    None
                }
            }
        };

        // Phase 11 Wave A graph-write seam: deterministic, pre-LLM.
        // Failure is disclosed on the envelope + audit, never silent;
        // the execution already happened under the full gate, so a
        // graph failure does not fabricate a blocked result.
        if let Some(sink) = &mut self.graph_sink {
            let mut observations = outcome.observations.clone();
            if observations.len() > crate::observations::MAX_OBSERVATIONS {
                observations
                    .assets
                    .truncate(crate::observations::MAX_OBSERVATIONS);
                observations.edges.clear();
                observations.coverage.clear();
                warnings.push(format!(
                    "graph observations truncated at {} (pre-cap parser output exceeded bound)",
                    crate::observations::MAX_OBSERVATIONS
                ));
            }
            let write = crate::observations::GraphWrite {
                tool: tool_name.to_string(),
                target: prepared.target.clone(),
                status: outcome.status.as_str().to_string(),
                evidence_id: evidence_id.clone(),
                execution_id: execution_id.clone(),
                auth_state: auth_state.clone(),
                intent_id: self.intent_id.clone(),
                observations,
            };
            match sink.ingest(&write) {
                Ok(report) => {
                    let _ = self.write_audit(
                        "graph-ingested",
                        serde_json::json!({
                            "tool": tool_name,
                            "assets_upserted": report.assets_upserted,
                            "assets_new": report.assets_new,
                            "edges_upserted": report.edges_upserted,
                            "coverage_cells_updated": report.coverage_cells_updated,
                            "exploration_id": report.exploration_id,
                        }),
                    );
                }
                Err(e) => {
                    warnings.push(crate::compact_summary(&format!(
                        "graph write failed (engagement state may be stale): {e}"
                    )));
                    let _ = self.write_audit(
                        "graph-write-failed",
                        serde_json::json!({"tool": tool_name, "error": e}),
                    );
                }
            }
        }

        let envelope = CompactToolResult {
            schema_version: "tool-result/v1".into(),
            tool: tool_name.to_string(),
            status: outcome.status,
            target: prepared.target.clone(),
            summary: crate::compact_summary(&outcome.summary),
            data: redact_value(&outcome.data),
            counts: outcome.counts,
            evidence_id: evidence_id.clone(),
            cached: false,
            cache_age_seconds: None,
            duration_ms,
            exit_status: outcome.exit_status,
            warnings,
            error_code: outcome.error_code,
        };
        debug_assert!(envelope.validate_shape().is_ok());
        // Populate the cache only with policy-approved, scope-validated,
        // redacted ok envelopes (plan §9.4). Errors/blocked never store.
        if let (Some(plan), Some((cache, _))) = (&cache_plan, &mut self.cache)
            && envelope.status == crate::envelope::Status::Ok
            && let Ok(payload_json) = serde_json::to_string(&envelope)
        {
            let now_epoch = crate::cache::now_epoch_seconds();
            cache.put(crate::cache::CacheStoreEntry {
                key: plan.key.clone(),
                kind: plan.kind,
                tool: tool_name.to_string(),
                target: prepared.target.clone(),
                scope_hash: plan.scope_hash.clone(),
                size_bytes: payload_json.len() as u64,
                payload_json,
                evidence_id: envelope.evidence_id.clone(),
                created_at: crate::cache::format_rfc3339(now_epoch),
                expires_at: crate::cache::format_rfc3339(
                    now_epoch + plan.ttl_hours.saturating_mul(3600),
                ),
            });
        }
        let _ = self.audit.execution(&ExecutionRecord {
            id: execution_id.clone(),
            session_id: self.config.session_id.clone(),
            task_id: self.task_id.clone(),
            tool: tool_name.to_string(),
            risk_class: risk.as_str().to_string(),
            args_redacted_json: args_redacted.to_string(),
            target: prepared.target.clone(),
            scope_verdict: verdict.as_str().to_string(),
            scope_hash: self.scope_hash(),
            approval_id: Some(approval_id),
            status: outcome.status.as_str().to_string(),
            error_code: outcome.error_code.map(|c| c.as_str().to_string()),
            duration_ms,
            exit_status: outcome.exit_status,
            evidence_id,
            cached: false,
            created_at: rustysec_core::now_rfc3339(),
        });
        GateOutcome {
            envelope,
            execution_id,
            approval_decision: Some(approval_decision),
            abort: false,
        }
    }
}

/// Revalidate a cached envelope before serving (plan §9.4 cache
/// poisoning defense): must parse, match the tool-result/v1 shape,
/// belong to this tool/target, be an ok result, carry a parseable
/// creation time, and pass the redaction scan. Anything else is
/// poisoned: the caller evicts it and executes for real.
fn validate_cached_envelope(
    hit: &crate::cache::CachedEnvelope,
    tool_name: &str,
    target: Option<&str>,
) -> Option<CompactToolResult> {
    crate::cache::parse_rfc3339(&hit.created_at)?;
    if crate::contains_secret_patterns(&hit.payload_json) {
        return None;
    }
    let envelope: CompactToolResult = serde_json::from_str(&hit.payload_json).ok()?;
    envelope.validate_shape().ok()?;
    if envelope.tool != tool_name
        || envelope.target.as_deref() != target
        || envelope.status != crate::envelope::Status::Ok
        || envelope.cached
    {
        return None;
    }
    Some(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::phase2_registry;
    use crate::{
        PreparedCall, RateLimitClass, ScopeCheck, Tool, ToolContext, ToolOutcome, ToolSpec,
    };
    use rustysec_core::Mode;
    use std::path::Path;

    struct CountingHandler {
        decision: ApprovalDecision,
        calls: usize,
    }
    impl ApprovalHandler for CountingHandler {
        fn request(&mut self, _r: &ApprovalRequest) -> ApprovalDecision {
            self.calls += 1;
            self.decision
        }
    }

    struct DummyTool {
        risk: RiskClass,
        network: bool,
    }
    impl Tool for DummyTool {
        fn spec(&self) -> ToolSpec {
            ToolSpec {
                name: "dummy_tool",
                description: "dummy",
                parameters: serde_json::json!({"type":"object"}),
                risk_class: self.risk,
                allowed_modes: &[Mode::Learn, Mode::Lab, Mode::BugBounty, Mode::Audit],
                timeout_default: Duration::from_secs(5),
                timeout_max: Duration::from_secs(5),
                rate_limit_class: RateLimitClass::PerTarget,
            }
        }
        fn prepare(&self, args: &Value) -> Result<PreparedCall, crate::ToolError> {
            let target = args
                .get("target")
                .and_then(|v| v.as_str())
                .unwrap_or("example.com")
                .to_string();
            Ok(PreparedCall {
                tool: "dummy_tool".into(),
                risk_class: self.risk,
                target: Some(target.clone()),
                canonical_args: args.to_string(),
                normalized_args: args.clone(),
                args_redacted: args.clone(),
                scope_check: if self.network {
                    ScopeCheck::Network(target)
                } else {
                    ScopeCheck::None
                },
                cache_extra: Vec::new(),
                revalidate: false,
                auth: None,
                requires_privilege: false,
                execute: Box::new(|_ctx: &ToolContext, _| {
                    let mut outcome = ToolOutcome::ok(
                        "dummy ok",
                        serde_json::json!({}),
                        crate::Counts::new(1, 1),
                        b"raw".to_vec(),
                    );
                    outcome.observations.asset(
                        crate::observations::AssetRef::new("host", "example.com"),
                        None,
                        serde_json::json!({}),
                    );
                    outcome
                }),
            })
        }
    }

    fn gate(
        root: &Path,
        autonomy: Autonomy,
        permissions: BTreeMap<String, String>,
        scope: Option<NetworkScope>,
        dummy: Option<DummyTool>,
    ) -> PolicyGate {
        let mut registry = phase2_registry();
        if let Some(d) = dummy {
            registry.register(Box::new(d));
        }
        let mut gate = PolicyGate::new(
            registry,
            GateConfig {
                mode: Mode::Audit,
                autonomy,
                permissions,
                roots: crate::scope::canonicalize_roots(&[root.to_path_buf()]).unwrap(),
                scope,
                require_scope_for_network_active: true,
                default_timeout: Duration::from_secs(30),
                max_timeout: Duration::from_secs(300),
                capture_cap_bytes: 1024 * 1024,
                rate_limit_per_target_per_minute: 0,
                rate_limit_global_per_minute: 0,
                session_id: "sess_TEST".into(),
                preapproved_classes: vec![],
            },
            Box::new(MemoryAuditSink::default()),
            Box::new(MemoryAuditSink::default()),
        );
        gate.set_task("task_TEST");
        gate
    }

    fn perms() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("read-only".into(), "auto".into()),
            ("network-passive".into(), "auto".into()),
            ("network-active".into(), "approval".into()),
            ("intrusive".into(), "approval".into()),
            ("filesystem-write".into(), "approval".into()),
            ("shell-template".into(), "approval".into()),
        ])
    }

    #[derive(Default)]
    struct RecordingGraphSink {
        writes: std::sync::Arc<std::sync::Mutex<Vec<crate::observations::GraphWrite>>>,
    }
    impl crate::observations::GraphSink for RecordingGraphSink {
        fn ingest(
            &mut self,
            write: &crate::observations::GraphWrite,
        ) -> Result<crate::observations::GraphWriteReport, String> {
            self.writes.lock().unwrap().push(write.clone());
            Ok(crate::observations::GraphWriteReport {
                assets_upserted: 1,
                assets_new: 1,
                edges_upserted: 0,
                coverage_cells_updated: 0,
                exploration_id: "expl_TEST".into(),
            })
        }
    }

    #[test]
    fn graph_sink_writes_only_on_real_execution_before_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let scope = NetworkScope::parse("allowlist=[\"example.com\"]\n").unwrap();
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut g = gate(
            dir.path(),
            Autonomy::Assisted,
            perms(),
            Some(scope),
            Some(DummyTool {
                risk: RiskClass::NetworkActive,
                network: true,
            }),
        );
        g.set_graph_sink(Box::new(RecordingGraphSink {
            writes: writes.clone(),
        }));
        // Denied: no execution, no graph write.
        let mut h = CountingHandler {
            decision: ApprovalDecision::Deny,
            calls: 0,
        };
        let out = g.process("dummy_tool", r#"{"target":"example.com"}"#, &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        assert!(writes.lock().unwrap().is_empty());
        // Approved: exactly one write, with evidence + auth state,
        // and observations never leak into the envelope.
        let mut h = CountingHandler {
            decision: ApprovalDecision::Once,
            calls: 0,
        };
        let out = g.process("dummy_tool", r#"{"target":"example.com"}"#, &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Ok);
        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].tool, "dummy_tool");
        assert_eq!(writes[0].auth_state, "unauthenticated");
        assert!(writes[0].evidence_id.is_some());
        assert_eq!(writes[0].observations.assets.len(), 1);
        assert!(
            !serde_json::to_string(&out.envelope)
                .unwrap()
                .contains("observations")
        );
    }

    #[test]
    fn autonomy_matrix_and_config_floor() {
        let dir = tempfile::tempdir().unwrap();
        // Manual: even read-only prompts.
        let mut g = gate(dir.path(), Autonomy::Manual, perms(), None, None);
        let mut h = CountingHandler {
            decision: ApprovalDecision::Deny,
            calls: 0,
        };
        let out = g.process("fs_list", "{}", &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        assert_eq!(h.calls, 1);
        // Assisted: read-only auto, no prompt.
        let mut g = gate(dir.path(), Autonomy::Assisted, perms(), None, None);
        let mut h = CountingHandler {
            decision: ApprovalDecision::Deny,
            calls: 0,
        };
        let out = g.process("fs_list", "{}", &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Ok);
        assert_eq!(h.calls, 0);
        assert_eq!(out.approval_decision.as_deref(), Some("auto"));
        // Config permission=approval tightens read-only.
        let mut p = perms();
        p.insert("read-only".into(), "approval".into());
        let mut g = gate(dir.path(), Autonomy::Assisted, p, None, None);
        let mut h = CountingHandler {
            decision: ApprovalDecision::Once,
            calls: 0,
        };
        let out = g.process("fs_list", "{}", &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Ok);
        assert_eq!(h.calls, 1);
        // Config permission=auto cannot loosen shell-template in Assisted.
        let mut p = perms();
        p.insert("shell-template".into(), "auto".into());
        let mut g = gate(dir.path(), Autonomy::Assisted, p, None, None);
        let mut h = CountingHandler {
            decision: ApprovalDecision::Deny,
            calls: 0,
        };
        let out = g.process("shell_template", r#"{"template":"git_status"}"#, &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        assert_eq!(h.calls, 1, "shell floor must prompt despite config auto");
        // Deny wins outright.
        let mut p = perms();
        p.insert("read-only".into(), "deny".into());
        let mut g = gate(dir.path(), Autonomy::Autonomous, p, None, None);
        let mut h = CountingHandler {
            decision: ApprovalDecision::Once,
            calls: 0,
        };
        let out = g.process("fs_list", "{}", &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        assert_eq!(h.calls, 0);
    }

    #[test]
    fn scope_before_approval_and_autonomous_cannot_override() {
        let dir = tempfile::tempdir().unwrap();
        let scope = NetworkScope::parse(
            "allowlist=[\"example.com\"]\nexclusions=[\"admin.example.com\"]\nallowed_risk_classes=[\"network-active\"]",
        )
        .unwrap();
        let mut g = gate(
            dir.path(),
            Autonomy::Autonomous,
            perms(),
            Some(scope),
            Some(DummyTool {
                risk: RiskClass::NetworkActive,
                network: true,
            }),
        );
        g.config.preapproved_classes = vec![RiskClass::NetworkActive];
        let mut h = CountingHandler {
            decision: ApprovalDecision::Once,
            calls: 0,
        };
        // Excluded: blocked at scope stage, no prompt, despite pre-approval.
        let out = g.process("dummy_tool", r#"{"target":"admin.example.com"}"#, &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Scope));
        assert_eq!(h.calls, 0);
        // In scope + pre-approved class in Autonomous: runs without prompt.
        let out = g.process("dummy_tool", r#"{"target":"example.com"}"#, &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Ok);
        assert_eq!(h.calls, 0);
        // No scope file + network-active: blocked with guidance.
        let mut g = gate(
            dir.path(),
            Autonomy::Assisted,
            perms(),
            None,
            Some(DummyTool {
                risk: RiskClass::NetworkActive,
                network: true,
            }),
        );
        let out = g.process("dummy_tool", r#"{"target":"example.com"}"#, &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        assert!(out.envelope.summary.contains("scope file"));
    }

    #[test]
    fn session_approval_scoped_and_intrusive_never_preapproved() {
        let dir = tempfile::tempdir().unwrap();
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(dir.path())
            .output()
            .ok();
        let mut g = gate(dir.path(), Autonomy::Assisted, perms(), None, None);
        let mut h = CountingHandler {
            decision: ApprovalDecision::Session,
            calls: 0,
        };
        let out = g.process("shell_template", r#"{"template":"git_status"}"#, &mut h, 0);
        assert_eq!(out.approval_decision.as_deref(), Some("approved-session"));
        // Second call same class+target: no prompt.
        let out = g.process("shell_template", r#"{"template":"git_log"}"#, &mut h, 0);
        // No commits yet: git exits non-zero, but approval was session-scoped.
        assert_eq!(out.approval_decision.as_deref(), Some("approved-session"));
        assert_eq!(h.calls, 1);
        assert_eq!(g.session_approvals().len(), 1);
        assert!(g.revoke_session_approval(0).is_some());
        // Intrusive: session decision degrades to once, never stored.
        let scope = NetworkScope::parse(
            "allowlist=[\"example.com\"]\nallowed_risk_classes=[\"intrusive\"]",
        )
        .unwrap();
        let mut g = gate(
            dir.path(),
            Autonomy::Autonomous,
            perms(),
            Some(scope),
            Some(DummyTool {
                risk: RiskClass::Intrusive,
                network: true,
            }),
        );
        g.config.preapproved_classes = vec![RiskClass::Intrusive];
        let mut h = CountingHandler {
            decision: ApprovalDecision::Session,
            calls: 0,
        };
        let out = g.process("dummy_tool", r#"{"target":"example.com"}"#, &mut h, 0);
        assert_eq!(h.calls, 1, "intrusive always prompts");
        assert_eq!(out.approval_decision.as_deref(), Some("approved-once"));
        assert!(g.session_approvals().is_empty());
    }

    #[test]
    fn audit_failure_fails_closed_and_rate_limit_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let sink = MemoryAuditSink {
            fail_audit: true,
            ..Default::default()
        };
        let mut g = PolicyGate::new(
            phase2_registry(),
            GateConfig {
                mode: Mode::Audit,
                autonomy: Autonomy::Assisted,
                permissions: perms(),
                roots: crate::scope::canonicalize_roots(&[dir.path().to_path_buf()]).unwrap(),
                scope: None,
                require_scope_for_network_active: true,
                default_timeout: Duration::from_secs(30),
                max_timeout: Duration::from_secs(300),
                capture_cap_bytes: 1024,
                rate_limit_per_target_per_minute: 0,
                rate_limit_global_per_minute: 0,
                session_id: "sess_TEST".into(),
                preapproved_classes: vec![],
            },
            Box::new(sink),
            Box::new(MemoryAuditSink::default()),
        );
        g.set_task("task_TEST");
        let mut h = CountingHandler {
            decision: ApprovalDecision::Once,
            calls: 0,
        };
        let out = g.process("fs_list", "{}", &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        assert!(out.envelope.summary.contains("audit"));

        // Rate limit: global 1/min, second call blocked.
        let mut g = gate(dir.path(), Autonomy::Assisted, perms(), None, None);
        g.limiter = RateLimiter::new(0, 1);
        let out = g.process("fs_list", "{}", &mut h, 0);
        assert_eq!(out.envelope.status, crate::Status::Ok);
        let out = g.process("fs_list", "{}", &mut h, 0);
        assert_eq!(out.envelope.error_code, Some(ErrorCode::RateLimited));
    }
    // ------------------------------------------------ Phase 4 cache

    #[derive(Default)]
    struct MemCacheState {
        entries: std::collections::HashMap<String, crate::cache::CachedEnvelope>,
        gets: usize,
        puts: Vec<crate::cache::CacheStoreEntry>,
        deletes: usize,
        touches: usize,
    }
    struct MemCache(std::sync::Arc<std::sync::Mutex<MemCacheState>>);
    impl crate::cache::ToolCache for MemCache {
        fn get(&mut self, key: &str) -> Option<crate::cache::CachedEnvelope> {
            let mut st = self.0.lock().unwrap();
            st.gets += 1;
            st.entries.get(key).cloned()
        }
        fn put(&mut self, entry: crate::cache::CacheStoreEntry) {
            let mut st = self.0.lock().unwrap();
            st.entries.insert(
                entry.key.clone(),
                crate::cache::CachedEnvelope {
                    payload_json: entry.payload_json.clone(),
                    created_at: entry.created_at.clone(),
                    evidence_id: entry.evidence_id.clone(),
                },
            );
            st.puts.push(entry);
        }
        fn delete(&mut self, key: &str) {
            let mut st = self.0.lock().unwrap();
            st.deletes += 1;
            st.entries.remove(key);
        }
        fn touch(&mut self, _key: &str, _now: &str) {
            self.0.lock().unwrap().touches += 1;
        }
    }

    fn cached_gate(
        root: &Path,
        autonomy: Autonomy,
        settings: crate::cache::CacheSettings,
    ) -> (PolicyGate, std::sync::Arc<std::sync::Mutex<MemCacheState>>) {
        let state = std::sync::Arc::new(std::sync::Mutex::new(MemCacheState::default()));
        let mut g = gate(root, autonomy, perms(), None, None);
        g.set_cache(Box::new(MemCache(state.clone())), settings);
        (g, state)
    }

    #[test]
    fn cache_lookup_after_approval_hit_age_and_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        // Manual: read-only prompts, so approval order is observable.
        let (mut g, state) = cached_gate(dir.path(), Autonomy::Manual, Default::default());
        let mut approve = CountingHandler {
            decision: ApprovalDecision::Once,
            calls: 0,
        };
        let mut deny = CountingHandler {
            decision: ApprovalDecision::Deny,
            calls: 0,
        };

        // Denied first: no lookup, no populate.
        let out = g.process("fs_read", r#"{"path":"a.rs"}"#, &mut deny, 0);
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        {
            let st = state.lock().unwrap();
            assert_eq!(
                (st.gets, st.puts.len()),
                (0, 0),
                "denied call must not touch cache"
            );
        }
        // Approved: miss -> execute -> populate.
        let out = g.process("fs_read", r#"{"path":"a.rs"}"#, &mut approve, 0);
        assert_eq!(out.envelope.status, crate::Status::Ok);
        assert!(!out.envelope.cached);
        // Age the entry by an hour, then denied again: still no serve.
        {
            let mut st = state.lock().unwrap();
            for entry in st.entries.values_mut() {
                entry.created_at =
                    crate::cache::format_rfc3339(crate::cache::now_epoch_seconds() - 3600);
            }
        }
        let gets_before = state.lock().unwrap().gets;
        let out = g.process("fs_read", r#"{"path":"a.rs"}"#, &mut deny, 0);
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        assert!(!out.envelope.cached);
        assert_eq!(
            state.lock().unwrap().gets,
            gets_before,
            "no lookup before approval"
        );
        // Approved: hit with age disclosure, no re-execution evidence.
        let out = g.process("fs_read", r#"{"path":"a.rs"}"#, &mut approve, 0);
        assert!(out.envelope.cached);
        let age = out.envelope.cache_age_seconds.expect("age disclosed");
        assert!((3600..=3660).contains(&age), "age {age}");
        out.envelope.validate_shape().unwrap();
        assert_eq!(state.lock().unwrap().touches, 1);
        // Out-of-scope: blocked before any cache access.
        let gets_before = state.lock().unwrap().gets;
        let out = g.process("fs_read", r#"{"path":"../outside.rs"}"#, &mut approve, 0);
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Scope));
        assert_eq!(state.lock().unwrap().gets, gets_before);
        // Content change: different key -> miss -> fresh result.
        std::fs::write(dir.path().join("a.rs"), "fn main() { changed(); }\n").unwrap();
        let out = g.process("fs_read", r#"{"path":"a.rs"}"#, &mut approve, 0);
        assert!(!out.envelope.cached, "content change must miss");
        assert!(out.envelope.data.to_string().contains("changed"));
    }

    #[test]
    fn cache_poison_evicted_no_cache_bypass_and_fs_hash_kind() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.rs"), "fn main() {}\n").unwrap();
        let (mut g, state) = cached_gate(dir.path(), Autonomy::Assisted, Default::default());
        let mut deny = CountingHandler {
            decision: ApprovalDecision::Deny,
            calls: 0,
        };
        let out = g.process("fs_read", r#"{"path":"a.rs"}"#, &mut deny, 0);
        assert!(!out.envelope.cached);
        // Poison the stored payload with a secret-bearing envelope.
        {
            let mut st = state.lock().unwrap();
            for entry in st.entries.values_mut() {
                entry.payload_json = entry
                    .payload_json
                    .replace("fn main", "api_key = \"supersecretvalue123\"");
            }
        }
        let out = g.process("fs_read", r#"{"path":"a.rs"}"#, &mut deny, 0);
        assert_eq!(out.envelope.status, crate::Status::Ok);
        assert!(!out.envelope.cached, "poisoned entry must not be served");
        assert!(
            !out.envelope
                .data
                .to_string()
                .contains("supersecretvalue123")
        );
        {
            let st = state.lock().unwrap();
            assert_eq!(st.deletes, 1, "poisoned entry evicted");
            assert!(
                st.entries
                    .values()
                    .all(|e| !e.payload_json.contains("supersecretvalue123")),
                "repopulated with the clean envelope"
            );
        }
        // --no-cache: bypass read and write entirely.
        let settings = crate::cache::CacheSettings {
            bypass: true,
            ..Default::default()
        };
        let (mut g, state) = cached_gate(dir.path(), Autonomy::Assisted, settings);
        for _ in 0..2 {
            let out = g.process("fs_read", r#"{"path":"a.rs"}"#, &mut deny, 0);
            assert!(!out.envelope.cached);
        }
        {
            let st = state.lock().unwrap();
            assert_eq!(
                (st.gets, st.puts.len()),
                (0, 0),
                "no-cache bypasses both ways"
            );
        }
        // fs_hash stores under the file-hash kind; second call hits.
        let (mut g, state) = cached_gate(dir.path(), Autonomy::Assisted, Default::default());
        let out = g.process("fs_hash", r#"{"path":"a.rs"}"#, &mut deny, 0);
        assert!(!out.envelope.cached);
        let out = g.process("fs_hash", r#"{"path":"a.rs"}"#, &mut deny, 0);
        assert!(out.envelope.cached);
        assert_eq!(
            state.lock().unwrap().puts[0].kind,
            rustysec_token::CacheKind::FileHash
        );
    }

    #[test]
    fn evidence_slice_gate_wiring_and_session_confinement() {
        struct Provider;
        impl crate::evidence::EvidenceProvider for Provider {
            fn fetch(&self, id: &str) -> Option<crate::evidence::EvidenceBlob> {
                match id {
                    "ev_MINE" => Some(crate::evidence::EvidenceBlob {
                        session_id: "sess_TEST".into(),
                        content: b"alpha\nlet api_key = \"supersecretvalue123\";\nomega\n".to_vec(),
                    }),
                    "ev_THEIRS" => Some(crate::evidence::EvidenceBlob {
                        session_id: "sess_OTHER".into(),
                        content: b"other session raw\n".to_vec(),
                    }),
                    _ => None,
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut g = gate(dir.path(), Autonomy::Assisted, perms(), None, None);
        let mut deny = CountingHandler {
            decision: ApprovalDecision::Deny,
            calls: 0,
        };
        // Unwired (pre-chunk-3): typed failure, no guessing.
        let out = g.process(
            "evidence_slice",
            r#"{"evidence_id":"ev_MINE"}"#,
            &mut deny,
            0,
        );
        assert_eq!(out.envelope.status, crate::Status::Error);
        assert!(
            out.envelope.summary.contains("unavailable"),
            "{}",
            out.envelope.summary
        );
        g.set_evidence_provider(std::sync::Arc::new(Provider));
        let out = g.process(
            "evidence_slice",
            r#"{"evidence_id":"ev_MINE"}"#,
            &mut deny,
            0,
        );
        assert_eq!(out.envelope.status, crate::Status::Ok);
        assert_eq!(out.envelope.evidence_id.as_deref(), Some("ev_MINE"));
        assert!(
            !out.envelope
                .data
                .to_string()
                .contains("supersecretvalue123")
        );
        // Cross-session ID refused as blocked/scope, owner not leaked.
        let out = g.process(
            "evidence_slice",
            r#"{"evidence_id":"ev_THEIRS"}"#,
            &mut deny,
            0,
        );
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Scope));
        assert!(!out.envelope.data.to_string().contains("other session"));
        // Unknown ID and malformed ID.
        let out = g.process(
            "evidence_slice",
            r#"{"evidence_id":"ev_NOPE"}"#,
            &mut deny,
            0,
        );
        assert_eq!(out.envelope.status, crate::Status::Error);
        let out = g.process(
            "evidence_slice",
            r#"{"evidence_id":"../etc"}"#,
            &mut deny,
            0,
        );
        assert_eq!(out.envelope.status, crate::Status::Blocked);
    }
}
