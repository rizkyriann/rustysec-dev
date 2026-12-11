//! Async-to-UI bridge (Phase 9 §5.3/§5.4, part 2).
//!
//! Agent work runs on a backend thread owned by the CLI; this module
//! is the channel topology between it and the single UI task:
//!
//! - [`EventBridge`]: bounded `std::sync::mpsc::sync_channel` for
//!   agent events. `AssistantDelta`s coalesce (a pending-delta buffer
//!   merges text when the channel is full, and the UI drains +
//!   coalesces consecutive deltas before redraw); tool/usage/budget/
//!   termination events are never dropped — their send blocks until
//!   the UI drains, exactly like the approval prompt blocks the gate.
//! - [`TuiApprovalHandler`]: the `ApprovalHandler` implementation.
//!   It sends the gate's (already redacted) request to the UI with a
//!   reply channel and blocks. Channel close (UI died) or
//!   `approval_timeout_secs` expiry returns `Deny` — fail-closed,
//!   identical to `DenyAll`. `session_offered` comes from gate
//!   semantics: never for never-preapprovable classes (intrusive /
//!   filesystem-write), and the modal forces it off again.

use crate::app::{ActionRequest, ApprovalPrompt, Screen};
use rustysec_tools::policy::{ApprovalDecision, ApprovalHandler, ApprovalRequest};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

/// Presentation form of an agent event (the CLI maps `AgentEvent`
/// onto this; the TUI crate stays provider/agent-free). All text is
/// untrusted and sanitized at render/scrollback time (§8.3).
#[derive(Debug, Clone, PartialEq)]
pub enum AgentUiEvent {
    Started {
        session_id: String,
        notice: String,
    },
    Classification(String),
    Routing(String),
    Context {
        segments: usize,
        est_tokens: u64,
    },
    AssistantDelta(String),
    ToolProposed {
        tool: String,
        target: Option<String>,
    },
    /// Compact envelope card (never raw output).
    Envelope {
        tool: String,
        status: String,
        summary: String,
        target: Option<String>,
        evidence_id: Option<String>,
        cached: bool,
        approval_decision: Option<String>,
    },
    Usage {
        phase: String,
        input_tokens: u64,
        output_tokens: u64,
        cached_tokens: u64,
        estimated: bool,
        cost_usd: f64,
        task_used: u64,
        session_used: u64,
    },
    Budget(String),
    Notice(String),
    Finished {
        summary: String,
        termination: String,
        exit_code: u8,
        session_id: String,
        task_used: u64,
        session_used: u64,
        tool_calls: u64,
        blocked_calls: u64,
        cache_hits: u64,
    },
    Failed(String),
}

/// Merge consecutive assistant deltas (streaming redraw coalescing,
/// §5.3: at most one redraw per drained batch, text never lost).
pub fn coalesce(events: Vec<AgentUiEvent>) -> Vec<AgentUiEvent> {
    let mut out: Vec<AgentUiEvent> = Vec::with_capacity(events.len());
    for event in events {
        match (out.last_mut(), event) {
            (Some(AgentUiEvent::AssistantDelta(prev)), AgentUiEvent::AssistantDelta(next)) => {
                prev.push_str(&next);
            }
            (_, event) => out.push(event),
        }
    }
    out
}

const EVENT_CHANNEL_CAP: usize = 256;

/// Cloneable sender half. Deltas may coalesce into `pending` when
/// the bounded channel is full; every other event flushes pending
/// deltas first (ordering preserved) and then blocks — never drops.
#[derive(Clone)]
pub struct EventBridge {
    tx: mpsc::SyncSender<AgentUiEvent>,
    pending_delta: Arc<Mutex<String>>,
}

impl EventBridge {
    pub fn channel() -> (EventBridge, mpsc::Receiver<AgentUiEvent>) {
        let (tx, rx) = mpsc::sync_channel(EVENT_CHANNEL_CAP);
        (
            EventBridge {
                tx,
                pending_delta: Arc::new(Mutex::new(String::new())),
            },
            rx,
        )
    }

    pub fn send_delta(&self, text: &str) {
        let mut pending = self.pending_delta.lock().unwrap();
        pending.push_str(text);
        // Try to hand the merged delta over without blocking the
        // provider stream; if the UI is behind, keep coalescing.
        let merged = std::mem::take(&mut *pending);
        match self.tx.try_send(AgentUiEvent::AssistantDelta(merged)) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(AgentUiEvent::AssistantDelta(text))) => {
                *pending = text;
            }
            Err(_) => {} // UI gone; task cancellation handles the rest
        }
    }

    pub fn send(&self, event: AgentUiEvent) {
        if let AgentUiEvent::AssistantDelta(text) = event {
            self.send_delta(&text);
            return;
        }
        self.flush_delta();
        // Never drop tool/usage/budget/termination events.
        let _ = self.tx.send(event);
    }

    pub fn flush_delta(&self) {
        let merged = std::mem::take(&mut *self.pending_delta.lock().unwrap());
        if !merged.is_empty() {
            let _ = self.tx.send(AgentUiEvent::AssistantDelta(merged));
        }
    }
}

/// One approval request travelling gate → UI, with its reply channel.
pub struct ApprovalBridgeMsg {
    pub prompt: ApprovalPrompt,
    pub reply: mpsc::Sender<ApprovalDecision>,
}

/// Control messages from the approval handler to the UI (timeout
/// auto-deny must also close the modal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeControl {
    ApprovalTimeout(u64),
}

/// Cloneable factory for per-task approval handlers. The UI owns
/// the receivers; the backend asks for a handler per task.
#[derive(Clone)]
pub struct ApprovalBridge {
    tx: mpsc::SyncSender<ApprovalBridgeMsg>,
    control_tx: mpsc::SyncSender<BridgeControl>,
    next_id: Arc<AtomicU64>,
    timeout_secs: u64,
    /// Task budget remaining, updated by the backend from usage
    /// events; `u64::MAX` = unknown.
    budget_remaining: Arc<AtomicU64>,
}

impl ApprovalBridge {
    pub fn channel(
        timeout_secs: u64,
    ) -> (
        ApprovalBridge,
        mpsc::Receiver<ApprovalBridgeMsg>,
        mpsc::Receiver<BridgeControl>,
    ) {
        let (tx, rx) = mpsc::sync_channel(16);
        let (control_tx, control_rx) = mpsc::sync_channel(16);
        (
            ApprovalBridge {
                tx,
                control_tx,
                next_id: Arc::new(AtomicU64::new(1)),
                timeout_secs,
                budget_remaining: Arc::new(AtomicU64::new(u64::MAX)),
            },
            rx,
            control_rx,
        )
    }

    pub fn set_budget_remaining(&self, remaining: Option<u64>) {
        self.budget_remaining
            .store(remaining.unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    pub fn handler(&self) -> TuiApprovalHandler {
        TuiApprovalHandler {
            bridge: self.clone(),
        }
    }
}

/// `ApprovalHandler` over the modal bridge (§5.4). Blocks the agent
/// task exactly like the CLI prompt blocks; every failure path —
/// UI channel closed, reply channel closed, timeout — denies.
pub struct TuiApprovalHandler {
    bridge: ApprovalBridge,
}

impl ApprovalHandler for TuiApprovalHandler {
    fn request(&mut self, request: &ApprovalRequest) -> ApprovalDecision {
        let id = self.bridge.next_id.fetch_add(1, Ordering::Relaxed);
        // session_offered from gate semantics: the gate stores a
        // session approval only for preapprovable classes; intrusive
        // and filesystem-write are never offered `s` (D9-6).
        let session_offered = !request.risk_class.never_preapprovable();
        let remaining = self.bridge.budget_remaining.load(Ordering::Relaxed);
        let prompt = ApprovalPrompt::new(
            id,
            request.clone(),
            session_offered,
            (remaining != u64::MAX).then_some(remaining),
        );
        let (reply_tx, reply_rx) = mpsc::channel::<ApprovalDecision>();
        if self
            .bridge
            .tx
            .send(ApprovalBridgeMsg {
                prompt,
                reply: reply_tx,
            })
            .is_err()
        {
            return ApprovalDecision::Deny; // UI gone: fail closed
        }
        if self.bridge.timeout_secs == 0 {
            // Wait indefinitely, like the CLI prompt (D9-6 default).
            return reply_rx.recv().unwrap_or(ApprovalDecision::Deny);
        }
        match reply_rx.recv_timeout(Duration::from_secs(self.bridge.timeout_secs)) {
            Ok(decision) => decision,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Auto-deny (never auto-approve); tell the UI to
                // close the modal. A late operator decision lands on
                // a dropped reply channel and is discarded.
                let _ = self
                    .bridge
                    .control_tx
                    .send(BridgeControl::ApprovalTimeout(id));
                ApprovalDecision::Deny
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => ApprovalDecision::Deny,
        }
    }
}

/// What the operator asked the agent screen to run. Guided variants
/// reuse the CLI `scan --tool` / `audit --tool` deterministic paths
/// (decision 0007); the backend builds prompts/guided calls exactly
/// as the CLI commands do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitRequest {
    Chat(String),
    GuidedScan {
        target: String,
        tools: Vec<String>,
        /// Auth profile label only (never material).
        auth: Option<String>,
    },
    GuidedAudit {
        path: PathBuf,
        tools: Vec<String>,
    },
}

impl SubmitRequest {
    pub fn label(&self) -> String {
        match self {
            SubmitRequest::Chat(prompt) => format!("you: {prompt}"),
            SubmitRequest::GuidedScan {
                target,
                tools,
                auth,
            } => format!(
                "scan {target}{} (tools: {})",
                auth.as_ref()
                    .map(|a| format!(" auth={a}"))
                    .unwrap_or_default(),
                if tools.is_empty() {
                    "default pipeline".to_string()
                } else {
                    tools.join(", ")
                }
            ),
            SubmitRequest::GuidedAudit { path, tools } => format!(
                "audit {} (tools: {})",
                path.display(),
                if tools.is_empty() {
                    "none (guided review)".to_string()
                } else {
                    tools.join(", ")
                }
            ),
        }
    }
}

/// Result of a non-agent action (session/finding/report ops).
#[derive(Debug, Clone, Default)]
pub struct ActionOutcome {
    pub notice: String,
    pub refresh: Option<Screen>,
    /// Session the agent screen is now bound to (resume).
    pub session_id: Option<String>,
}

/// The CLI-owned backend: agent tasks + actions through the same
/// core APIs as the CLI commands (parity §6.3). Implemented in
/// `rustysec-cli`; the TUI crate defines only this seam, so no
/// provider/policy logic lives in the TUI. Provider construction
/// happens inside `submit`, never while browsing.
pub trait Backend: Send {
    /// Start a task on a backend thread; events flow over `sink`,
    /// approvals over `approvals`. `Err` is shown in scrollback and
    /// no task is running (e.g. missing API key — clean error).
    fn submit(
        &mut self,
        request: SubmitRequest,
        sink: EventBridge,
        approvals: ApprovalBridge,
    ) -> Result<(), String>;
    /// Cancel the running task (first Esc/Ctrl-C, D9-16).
    fn cancel(&mut self);
    /// Synchronous storage/report action via existing core APIs.
    fn action(&mut self, action: ActionRequest) -> Result<ActionOutcome, String>;
    /// Quit: cancel any task and release the session (idle).
    fn shutdown(&mut self) {}
}

/// Backend used when no live backend is wired (tests): submitting
/// is a clean error, browsing still works, zero tokens.
pub struct NoBackend;

impl Backend for NoBackend {
    fn submit(
        &mut self,
        _request: SubmitRequest,
        _sink: EventBridge,
        _approvals: ApprovalBridge,
    ) -> Result<(), String> {
        Err("no agent backend wired in this build".to_string())
    }
    fn cancel(&mut self) {}
    fn action(&mut self, _action: ActionRequest) -> Result<ActionOutcome, String> {
        Err("no action backend wired in this build".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustysec_core::RiskClass;
    use rustysec_tools::scope::ScopeVerdict;

    fn request(risk: RiskClass) -> ApprovalRequest {
        ApprovalRequest {
            tool: "dummy_tool".into(),
            target: Some("example.com".into()),
            args_redacted: serde_json::json!({"target": "example.com"}),
            risk_class: risk,
            scope_verdict: ScopeVerdict::InScope,
            cached: false,
            session_tokens: 42,
        }
    }

    #[test]
    fn delta_flood_coalesces_and_non_deltas_never_drop() {
        let (bridge, rx) = EventBridge::channel();
        // Flood far beyond channel capacity from another thread;
        // non-delta sends block until drained, deltas coalesce.
        let producer = {
            let bridge = bridge.clone();
            std::thread::spawn(move || {
                for i in 0..5_000 {
                    bridge.send_delta("x");
                    if i % 1_000 == 999 {
                        bridge.send(AgentUiEvent::Budget(format!("b{}", i / 1_000)));
                    }
                }
                bridge.send(AgentUiEvent::Notice("done".into()));
            })
        };
        let mut events = Vec::new();
        while let Ok(event) = rx.recv() {
            let done = event == AgentUiEvent::Notice("done".into());
            events.push(event);
            if done {
                break;
            }
        }
        producer.join().unwrap();
        let coalesced = coalesce(events);
        let delta_chars: usize = coalesced
            .iter()
            .map(|e| match e {
                AgentUiEvent::AssistantDelta(t) => t.len(),
                _ => 0,
            })
            .sum();
        assert_eq!(delta_chars, 5_000, "no delta text lost");
        let budgets = coalesced
            .iter()
            .filter(|e| matches!(e, AgentUiEvent::Budget(_)))
            .count();
        assert_eq!(budgets, 5, "budget events never drop");
        // Coalescing actually happened: far fewer delta events than sends.
        let delta_events = coalesced
            .iter()
            .filter(|e| matches!(e, AgentUiEvent::AssistantDelta(_)))
            .count();
        assert!(delta_events < 500, "delta events: {delta_events}");
    }

    #[test]
    fn approval_channel_close_and_timeout_deny() {
        // UI receiver dropped before request: deny, no hang.
        let (bridge, rx, _control) = ApprovalBridge::channel(0);
        drop(rx);
        let mut handler = bridge.handler();
        assert_eq!(
            handler.request(&request(RiskClass::NetworkActive)),
            ApprovalDecision::Deny
        );

        // Timeout: deny + control message closes the modal.
        let (bridge, rx, control_rx) = ApprovalBridge::channel(1);
        let mut handler = bridge.handler();
        let worker = std::thread::spawn(move || handler.request(&request(RiskClass::Intrusive)));
        let msg = rx.recv().unwrap();
        assert!(!msg.prompt.session_offered, "intrusive never offers s");
        // Operator never decides; handler times out and denies.
        assert_eq!(worker.join().unwrap(), ApprovalDecision::Deny);
        assert_eq!(
            control_rx.recv().unwrap(),
            BridgeControl::ApprovalTimeout(msg.prompt.id)
        );
        // Late decision is discarded harmlessly.
        let _ = msg.reply.send(ApprovalDecision::Once);
    }

    #[test]
    fn approval_reply_roundtrip_and_session_offered() {
        let (bridge, rx, _control) = ApprovalBridge::channel(0);
        bridge.set_budget_remaining(Some(12_345));
        let mut handler = bridge.handler();
        let worker =
            std::thread::spawn(move || handler.request(&request(RiskClass::NetworkActive)));
        let msg = rx.recv().unwrap();
        assert!(msg.prompt.session_offered);
        assert_eq!(msg.prompt.budget_remaining, Some(12_345));
        msg.reply.send(ApprovalDecision::Session).unwrap();
        assert_eq!(worker.join().unwrap(), ApprovalDecision::Session);
    }
}
