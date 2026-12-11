//! Pure App state machine (Phase 9 §5.3): `update(state, event)`
//! folds input/data/approval/agent events into state and returns
//! effects for the runtime to execute. No terminal, provider, or
//! policy logic lives here; approval decisions, agent submits, and
//! actions are returned as effects for the runtime/backend (the
//! same core APIs the CLI calls, parity §6.3).

use crate::bridge::{AgentUiEvent, SubmitRequest};
use crate::data::{
    AuthRow, DashboardData, DataPatch, EngagementData, ProofView, ReportPreview, ScopeData,
    SessionDetail, Snapshot, ToolRow,
};
use crate::keys::{Action, Keymap, approval};
use crate::sanitize::{sanitize_delta, sanitize_line, sanitize_text};
use crate::theme::Theme;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind};
use rustysec_report::knowledge::{CoverageReport, PrioritizedFinding};
use rustysec_storage::{FindingRow, SessionRow};
use rustysec_tools::policy::{ApprovalDecision, ApprovalRequest};
use std::collections::BTreeMap;
use std::collections::VecDeque;

/// Approval arming delay (D9-6): decision keys arriving sooner are
/// discarded as type-ahead/repeat.
pub const APPROVAL_ARMING_MS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Dashboard,
    Agent,
    Sessions,
    Findings,
    Tools,
    Scope,
    Report,
    Auth,
    Engagement,
}

impl Screen {
    pub const ALL: [Screen; 9] = [
        Screen::Dashboard,
        Screen::Agent,
        Screen::Sessions,
        Screen::Findings,
        Screen::Tools,
        Screen::Scope,
        Screen::Report,
        Screen::Auth,
        Screen::Engagement,
    ];
    pub fn label(&self) -> &'static str {
        match self {
            Screen::Dashboard => "Dashboard",
            Screen::Agent => "Agent",
            Screen::Sessions => "Sessions",
            Screen::Findings => "Findings",
            Screen::Tools => "Tools",
            Screen::Auth => "Auth",
            Screen::Scope => "Scope",
            Screen::Report => "Report",
            Screen::Engagement => "Engage",
        }
    }
    pub fn index(&self) -> usize {
        Screen::ALL.iter().position(|s| s == self).unwrap_or(0)
    }
    fn from_index(i: usize) -> Screen {
        Screen::ALL[i % Screen::ALL.len()]
    }
}

/// Header/footer facts resolved by the CLI from config + global
/// flags (mode/autonomy/scope/budget/model apply as in `chat`).
#[derive(Debug, Clone, Default)]
pub struct Header {
    pub mode: String,
    pub autonomy: String,
    pub scope_label: String,
    pub session_label: String,
    pub model_label: String,
    pub budget_task: u64,
    pub budget_session: u64,
    /// (phase, limit) in display order.
    pub budget_phases: Vec<(String, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalChoice {
    Once,
    Session,
    Deny,
    Abort,
}

/// One queued approval request. The part-2 bridge constructs this
/// from the gate's `ApprovalRequest` (already redacted) plus a
/// correlation `id` and whether the gate offers a session approval
/// (never for intrusive/filesystem-write; the modal also refuses
/// `s` when `session_offered` is false regardless of risk class).
#[derive(Debug, Clone)]
pub struct ApprovalPrompt {
    pub id: u64,
    pub request: ApprovalRequest,
    pub session_offered: bool,
    pub budget_remaining: Option<u64>,
    /// When this prompt became the visible modal (arming starts
    /// then, not at enqueue time). Set by `App`.
    pub opened_at_ms: Option<u64>,
    /// Visual focus; always starts on Deny (D9-6). Enter/Space
    /// never activate a choice, focused or not.
    pub focus: ApprovalChoice,
    /// `v` full-args view (§7.2): long args scroll, never elided.
    pub args_full_view: bool,
    pub args_scroll: usize,
}

impl ApprovalPrompt {
    pub fn new(
        id: u64,
        request: ApprovalRequest,
        session_offered: bool,
        budget_remaining: Option<u64>,
    ) -> ApprovalPrompt {
        let session_offered = session_offered && !request.risk_class.never_preapprovable();
        ApprovalPrompt {
            id,
            request,
            // Defense in depth: never offer session approval for
            // classes the gate itself never session-approves.
            session_offered,
            budget_remaining,
            opened_at_ms: None,
            focus: ApprovalChoice::Deny,
            args_full_view: false,
            args_scroll: 0,
        }
    }

    pub fn armed(&self, now_ms: u64) -> bool {
        self.opened_at_ms
            .is_some_and(|opened| now_ms >= opened.saturating_add(APPROVAL_ARMING_MS))
    }
}

/// Non-agent operator action, executed by the backend through the
/// same storage/report APIs as the CLI (parity §6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionRequest {
    SessionResume {
        id: String,
    },
    SessionRename {
        id: String,
        title: String,
    },
    SessionArchive {
        id: String,
        archived: bool,
    },
    SessionDelete {
        id: String,
        with_findings: bool,
    },
    SessionExport {
        id: String,
        out: std::path::PathBuf,
    },
    FindingStatus {
        id: String,
        status: String,
        evidence: Option<String>,
        notes: Option<String>,
    },
    FindingExport {
        format: String,
        out: std::path::PathBuf,
    },
    ReportExport {
        report_type: String,
        format: String,
        out: std::path::PathBuf,
    },
    /// Wave D: safe validation re-probe (confirm modal = the
    /// intrusive approve-each decision; backend runs yes=true).
    FindingValidate {
        id: String,
    },
    /// Forget an auth profile (destructive confirm; labels only).
    AuthForget {
        label: String,
    },
    /// Wave F: approve a proposed intent (queue state only;
    /// intrusive tool calls still approve-each at the gate).
    IntentApprove {
        id: String,
    },
    /// Wave F: skip an open intent.
    IntentSkip {
        id: String,
    },
}

/// Destructive-action confirm (§7.4): same discipline as the
/// approval modal — default Deny, 300 ms arming, Enter/Space and
/// paste/mouse can never confirm.
#[derive(Debug, Clone)]
pub struct ConfirmPrompt {
    pub title: String,
    pub body: String,
    pub action: ActionRequest,
    pub opened_at_ms: u64,
}

impl ConfirmPrompt {
    pub fn armed(&self, now_ms: u64) -> bool {
        now_ms >= self.opened_at_ms.saturating_add(APPROVAL_ARMING_MS)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormKind {
    RenameSession { id: String },
    SessionExport { id: String },
    FindingExport,
    ReportExport,
    FindingStatus { id: String },
    GuidedScan,
    GuidedAudit,
}

/// Single-line form (rename/export path/status/guided launch).
/// Guided forms carry tool toggles; the status form cycles the
/// Phase 6 status list with Tab. Storage rules are enforced by
/// storage and surfaced, never pre-judged here.
#[derive(Debug, Clone)]
pub struct Form {
    pub kind: FormKind,
    pub label: String,
    pub hint: String,
    pub input: String,
    pub tools: Vec<(String, bool)>,
    pub status_idx: usize,
    /// Guided forms: Tab moves focus input <-> tool toggles
    /// (digits belong to the target/path text, e.g. 127.0.0.1).
    pub tools_focus: bool,
    pub tool_idx: usize,
    /// Guided scan: optional auth profile label (never material).
    pub auth_input: String,
    pub auth_focus: bool,
}

pub const FINDING_STATUSES: [&str; 6] = [
    "candidate",
    "unverified",
    "validated",
    "reported",
    "resolved",
    "rejected-false-positive",
];

#[derive(Debug, Clone)]
pub enum UiEvent {
    /// Key with a monotonic timestamp (ms) for approval arming.
    Key(KeyEvent, u64),
    Paste(String, u64),
    Mouse(MouseEvent, u64),
    Resize(u16, u16),
    Data(DataPatch),
    /// Enqueue an approval prompt (part-2 bridge entry point).
    Approval(ApprovalPrompt, u64),
    /// Approval timeout fired for this prompt id: auto-deny (D9-6,
    /// timeout never approves). Sent by the bridge, not a UI timer.
    ApprovalTimeout(u64, u64),
    /// SIGINT/SIGTERM observed by the runtime.
    Signal(u64),
    /// Live agent event from the backend bridge (part 2).
    Agent(AgentUiEvent),
    /// Backend action finished (notice/error + optional refresh).
    ActionDone {
        notice: String,
        refresh: Option<Screen>,
        session_id: Option<String>,
        is_error: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    Quit,
    Refresh(Screen),
    LoadSessionDetail(String),
    /// Agent submit (chat / guided scan / guided audit) for the
    /// backend to run through the existing agent loop/guided paths.
    Submit(SubmitRequest),
    /// Cancel the running task (first Esc/Ctrl-C, D9-16).
    CancelTask,
    /// Wave F: load another engagement's synthesis view.
    LoadEngagement(Option<String>),
    /// Operator action for the backend (session/finding/report).
    Action(ActionRequest),
    /// Operator decision for the bridge to return to the gate.
    ApprovalDecision {
        id: u64,
        decision: ApprovalDecision,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputMode {
    Normal,
    Filter,
    AgentPrompt,
    ScopeTest,
    Form,
}

pub struct App {
    pub screen: Screen,
    pub header: Header,
    pub theme: Theme,
    pub keymap: Keymap,
    pub mouse_enabled: bool,
    pub approval_timeout_secs: u64,
    pub size: (u16, u16),
    pub should_quit: bool,
    pub help_open: bool,
    pub status_msg: Option<String>,

    pub dashboard: DashboardData,
    pub sessions: Vec<SessionRow>,
    pub findings: Vec<FindingRow>,
    pub tools: Option<Vec<ToolRow>>,
    pub prioritized: Vec<PrioritizedFinding>,
    pub coverage: CoverageReport,
    pub proof: BTreeMap<String, Vec<ProofView>>,
    pub engagement: EngagementData,
    pub auth_profiles: Vec<AuthRow>,
    pub scope: Option<ScopeData>,
    pub report: ReportPreview,
    pub session_detail: Option<SessionDetail>,

    /// Selected row per screen (index into the filtered list).
    pub selected: [usize; 9],
    /// Scroll offset (lines) per screen for text screens.
    pub scroll: [usize; 9],
    pub detail_open: bool,
    pub filter: String,

    input_mode: InputMode,
    pub agent_prompt: String,
    pub agent_cursor: usize, // char index
    pub scrollback: Vec<String>,
    pub scrollback_cap: usize,
    pub agent_running: bool,

    pub scope_input: String,
    pub scope_verdict: Option<String>,

    pub report_type: String,
    pub report_format: String,

    pub approvals: VecDeque<ApprovalPrompt>,
    pub confirm: Option<ConfirmPrompt>,
    pub form: Option<Form>,
    /// Live budget gauges for the running/last task (part 2).
    pub agent_task_used: u64,
    pub agent_session_used: u64,
    pub classification_line: Option<String>,
    pub cancel_requested: bool,
    pub current_session: Option<String>,
    /// True while assistant deltas append to the last scrollback line.
    streaming: bool,
    last_now_ms: u64,
}

impl App {
    // Constructor mirrors TuiOptions fields resolved by the CLI.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        header: Header,
        theme: Theme,
        keymap: Keymap,
        mouse_enabled: bool,
        approval_timeout_secs: u64,
        scrollback_cap: usize,
        report_type: String,
        report_format: String,
        snapshot: Snapshot,
    ) -> App {
        App {
            screen: Screen::Dashboard,
            header,
            theme,
            keymap,
            mouse_enabled,
            approval_timeout_secs,
            size: (80, 24),
            should_quit: false,
            help_open: false,
            status_msg: None,
            dashboard: snapshot.dashboard,
            sessions: snapshot.sessions,
            findings: snapshot.findings,
            prioritized: snapshot.prioritized,
            coverage: snapshot.coverage,
            proof: snapshot.proof,
            engagement: snapshot.engagement,
            auth_profiles: snapshot.auth_profiles,
            tools: snapshot.tools,
            scope: snapshot.scope,
            report: snapshot.report,
            session_detail: None,
            selected: [0; 9],
            scroll: [0; 9],
            detail_open: false,
            filter: String::new(),
            input_mode: InputMode::Normal,
            agent_prompt: String::new(),
            agent_cursor: 0,
            scrollback: vec![
                "Agent screen: Enter sends through the same budgeted agent loop as `chat`."
                    .to_string(),
                "Esc to navigation, then s = guided scan form, a = guided audit form.".to_string(),
                "Browsing spends zero tokens; the provider is constructed only on submit."
                    .to_string(),
            ],
            scrollback_cap: scrollback_cap.max(1),
            agent_running: false,
            scope_input: String::new(),
            scope_verdict: None,
            report_type,
            report_format,
            approvals: VecDeque::new(),
            confirm: None,
            form: None,
            agent_task_used: 0,
            agent_session_used: 0,
            classification_line: None,
            cancel_requested: false,
            current_session: None,
            streaming: false,
            last_now_ms: 0,
        }
    }

    pub fn input_active(&self) -> bool {
        self.input_mode != InputMode::Normal
    }

    pub fn current_approval(&self) -> Option<&ApprovalPrompt> {
        self.approvals.front()
    }

    /// Approvals waiting behind the visible modal.
    pub fn approval_queue_count(&self) -> usize {
        self.approvals.len().saturating_sub(1)
    }

    fn page_size(&self) -> usize {
        (self.size.1 as usize).saturating_sub(6).max(1)
    }

    // ------------------------------------------------------------ filters

    fn matches(&self, haystacks: &[&str]) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        let needle = self.filter.to_ascii_lowercase();
        haystacks
            .iter()
            .any(|h| h.to_ascii_lowercase().contains(&needle))
    }

    pub fn filtered_sessions(&self) -> Vec<usize> {
        self.sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                self.matches(&[&s.id, s.title.as_deref().unwrap_or(""), &s.mode, &s.status])
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn filtered_findings(&self) -> Vec<usize> {
        self.findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                self.matches(&[
                    &f.id,
                    &f.title,
                    &f.asset,
                    &f.severity,
                    &f.status,
                    f.rule_id.as_deref().unwrap_or(""),
                ])
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn filtered_tools(&self) -> Vec<usize> {
        match &self.tools {
            Some(tools) => tools
                .iter()
                .enumerate()
                .filter(|(_, t)| {
                    self.matches(&[&t.tool, &t.binary, &t.risk_class, &t.availability])
                })
                .map(|(i, _)| i)
                .collect(),
            None => Vec::new(),
        }
    }

    fn list_len(&self, screen: Screen) -> usize {
        match screen {
            Screen::Sessions => self.filtered_sessions().len(),
            Screen::Findings => self.filtered_findings().len(),
            Screen::Tools => self.filtered_tools().len(),
            Screen::Auth => self.auth_profiles.len(),
            Screen::Engagement => self
                .engagement
                .synthesis
                .as_ref()
                .map(|s| s.prioritized_intents.len())
                .unwrap_or(0),
            _ => 0,
        }
    }

    fn clamp_selection(&mut self) {
        for screen in Screen::ALL {
            let len = self.list_len(screen);
            let sel = &mut self.selected[screen.index()];
            *sel = if len == 0 { 0 } else { (*sel).min(len - 1) };
        }
    }

    pub fn selected_session(&self) -> Option<&SessionRow> {
        self.filtered_sessions()
            .get(self.selected[Screen::Sessions.index()])
            .map(|&i| &self.sessions[i])
    }

    pub fn selected_intent(&self) -> Option<&rustysec_report::synthesis::ScoredIntent> {
        self.engagement.synthesis.as_ref().and_then(|syn| {
            syn.prioritized_intents
                .get(self.selected[Screen::Engagement.index()])
        })
    }

    pub fn selected_finding(&self) -> Option<&FindingRow> {
        self.filtered_findings()
            .get(self.selected[Screen::Findings.index()])
            .map(|&i| &self.findings[i])
    }

    // ------------------------------------------------------------ scrollback

    pub fn push_scrollback(&mut self, text: &str) {
        for line in sanitize_text(text).split('\n') {
            self.scrollback.push(line.to_string());
        }
        if self.scrollback.len() > self.scrollback_cap {
            let excess = self.scrollback.len() - self.scrollback_cap;
            self.scrollback.drain(..excess);
        }
    }

    // ------------------------------------------------------------ update

    pub fn update(&mut self, event: UiEvent) -> Vec<Effect> {
        match event {
            UiEvent::Resize(w, h) => {
                // Resize preserves all state, including modal arming.
                self.size = (w, h);
                Vec::new()
            }
            UiEvent::Data(patch) => {
                self.apply_patch(patch);
                Vec::new()
            }
            UiEvent::Approval(prompt, now_ms) => {
                let mut prompt = prompt;
                if self.approvals.is_empty() {
                    prompt.opened_at_ms = Some(now_ms);
                    prompt.focus = ApprovalChoice::Deny;
                }
                self.approvals.push_back(prompt);
                Vec::new()
            }
            UiEvent::ApprovalTimeout(id, now_ms) => {
                if self.current_approval().is_some_and(|p| p.id == id) {
                    self.decide(ApprovalDecision::Deny, now_ms)
                } else {
                    // Queued prompt timed out before display: deny it
                    // in place so the bridge never hangs.
                    if let Some(pos) = self.approvals.iter().position(|p| p.id == id) {
                        self.approvals.remove(pos);
                        return vec![Effect::ApprovalDecision {
                            id,
                            decision: ApprovalDecision::Deny,
                        }];
                    }
                    Vec::new()
                }
            }
            UiEvent::Signal(now_ms) => {
                // Fail closed: deny a pending approval, cancel any
                // running task, then quit.
                let mut effects = Vec::new();
                if self.current_approval().is_some() {
                    effects.extend(self.decide(ApprovalDecision::Deny, now_ms));
                }
                self.confirm = None;
                if self.agent_running {
                    effects.push(Effect::CancelTask);
                }
                self.should_quit = true;
                effects.push(Effect::Quit);
                effects
            }
            UiEvent::Agent(event) => self.on_agent_event(event),
            UiEvent::ActionDone {
                notice,
                refresh,
                session_id,
                is_error,
            } => {
                if let Some(id) = session_id {
                    self.current_session = Some(id.clone());
                    self.header.session_label = id.chars().take(18).collect();
                    // Resume lands on the Agent screen (§6.1/plan
                    // open question 2 default).
                    self.screen = Screen::Agent;
                    self.input_mode = InputMode::AgentPrompt;
                    self.detail_open = false;
                }
                self.status_msg = Some(if is_error {
                    format!("action failed: {}", sanitize_line(&notice))
                } else {
                    sanitize_line(&notice)
                });
                match refresh {
                    Some(screen) => vec![Effect::Refresh(screen)],
                    None => Vec::new(),
                }
            }
            UiEvent::Paste(text, _now_ms) => self.on_paste(&text),
            UiEvent::Mouse(mouse, _now_ms) => self.on_mouse(mouse),
            UiEvent::Key(key, now_ms) => self.on_key(key, now_ms),
        }
    }

    fn pin_agent_bottom(&mut self) {
        self.scroll[Screen::Agent.index()] = usize::MAX / 2;
    }

    /// Fold one live agent event into scrollback/gauges. Envelope
    /// cards are compact lines (tool/status/counts/evidence/cache);
    /// raw output never reaches the TUI (§8.3).
    fn on_agent_event(&mut self, event: AgentUiEvent) -> Vec<Effect> {
        match event {
            AgentUiEvent::Started { session_id, notice } => {
                self.agent_running = true;
                self.cancel_requested = false;
                self.agent_task_used = 0;
                self.current_session = Some(session_id.clone());
                self.header.session_label = session_id.chars().take(18).collect();
                if !notice.is_empty() {
                    self.push_scrollback(&notice);
                }
            }
            AgentUiEvent::Classification(line) => {
                self.classification_line = Some(sanitize_line(&line));
                self.push_scrollback(&format!("[classification {line}]"));
            }
            AgentUiEvent::Routing(line) => {
                self.push_scrollback(&format!("[routed: {line}]"));
            }
            AgentUiEvent::Context {
                segments,
                est_tokens,
            } => {
                self.push_scrollback(&format!(
                    "[context: {segments} segments, ~{est_tokens} est. tokens]"
                ));
            }
            AgentUiEvent::AssistantDelta(text) => {
                // Append to the streaming line; sanitize per chunk
                // (hostile model output is plain text, §8.3).
                let clean = sanitize_delta(&text);
                if !self.streaming {
                    self.scrollback.push("assistant: ".to_string());
                    self.streaming = true;
                }
                for (i, part) in clean.split('\n').enumerate() {
                    if i > 0 {
                        self.scrollback.push(String::new());
                    }
                    if let Some(last) = self.scrollback.last_mut() {
                        // Cap a single streaming line; scrollback cap
                        // bounds total lines.
                        if last.chars().count() < 4_000 {
                            last.push_str(part);
                        }
                    }
                }
                if self.scrollback.len() > self.scrollback_cap {
                    let excess = self.scrollback.len() - self.scrollback_cap;
                    self.scrollback.drain(..excess);
                }
            }
            AgentUiEvent::ToolProposed { tool, target } => {
                self.streaming = false;
                self.push_scrollback(&format!(
                    "[tool proposed: {tool}{}]",
                    target.map(|t| format!(" -> {t}")).unwrap_or_default()
                ));
            }
            AgentUiEvent::Envelope {
                tool,
                status,
                summary,
                target,
                evidence_id,
                cached,
                approval_decision,
            } => {
                self.streaming = false;
                self.push_scrollback(&format!(
                    "▸ {tool}{} — {status}: {summary}{}{}{}",
                    target.map(|t| format!(" {t}")).unwrap_or_default(),
                    evidence_id
                        .map(|e| format!(" · evidence {e}"))
                        .unwrap_or_default(),
                    if cached { " · cached" } else { "" },
                    approval_decision
                        .map(|d| format!(" · approval {d}"))
                        .unwrap_or_default()
                ));
            }
            AgentUiEvent::Usage {
                phase,
                input_tokens,
                output_tokens,
                cached_tokens,
                estimated,
                cost_usd,
                task_used,
                session_used,
            } => {
                self.agent_task_used = task_used;
                self.agent_session_used = session_used;
                self.push_scrollback(&format!(
                    "[tokens phase={phase} in={input_tokens} out={output_tokens} cached={cached_tokens}{} · est. cost ${cost_usd:.6} · task {task_used}/{} session {session_used}/{}]",
                    if estimated { " estimated" } else { "" },
                    self.header.budget_task,
                    self.header.budget_session
                ));
            }
            AgentUiEvent::Budget(line) => {
                self.push_scrollback(&format!("[budget: {line}]"));
            }
            AgentUiEvent::Notice(line) => {
                self.streaming = false;
                self.push_scrollback(&line);
            }
            AgentUiEvent::Finished {
                summary,
                termination,
                exit_code,
                session_id,
                task_used,
                session_used,
                tool_calls,
                blocked_calls,
                cache_hits,
            } => {
                self.streaming = false;
                self.agent_running = false;
                self.cancel_requested = false;
                self.agent_task_used = task_used;
                self.agent_session_used = session_used;
                self.current_session = Some(session_id.clone());
                self.header.session_label = session_id.chars().take(18).collect();
                self.push_scrollback(&format!(
                    "[{termination} exit={exit_code} · task {task_used}/{} session {session_used}/{} tokens · tools={tool_calls} blocked={blocked_calls} cache_hits={cache_hits}]",
                    self.header.budget_task, self.header.budget_session
                ));
                if !summary.is_empty() {
                    self.push_scrollback(&summary);
                }
                self.status_msg = Some(format!("task {termination} (exit {exit_code})"));
            }
            AgentUiEvent::Failed(message) => {
                self.streaming = false;
                self.agent_running = false;
                self.cancel_requested = false;
                self.push_scrollback(&format!("[error: {message}]"));
                self.status_msg = Some(sanitize_line(&message));
            }
        }
        self.pin_agent_bottom();
        Vec::new()
    }

    /// Submit through the backend; one task at a time.
    fn submit(&mut self, request: SubmitRequest) -> Vec<Effect> {
        if self.agent_running {
            self.status_msg = Some("a task is already running; Esc/Ctrl-C cancels it".to_string());
            return Vec::new();
        }
        self.agent_running = true;
        self.cancel_requested = false;
        self.streaming = false;
        self.push_scrollback(&request.label());
        self.pin_agent_bottom();
        vec![Effect::Submit(request)]
    }

    /// D9-16: first Esc/Ctrl-C cancels the running task, second exits.
    fn cancel_or_quit(&mut self) -> Vec<Effect> {
        if self.agent_running && !self.cancel_requested {
            self.cancel_requested = true;
            self.status_msg = Some("cancelling… (again to exit)".to_string());
            self.push_scrollback("[cancelling task…]");
            return vec![Effect::CancelTask];
        }
        self.should_quit = true;
        vec![Effect::Quit]
    }

    fn apply_patch(&mut self, patch: DataPatch) {
        match patch {
            DataPatch::Dashboard(d) => self.dashboard = d,
            DataPatch::Sessions(s) => self.sessions = s,
            DataPatch::Findings(bundle) => {
                self.findings = bundle.findings;
                self.prioritized = bundle.prioritized;
                self.coverage = bundle.coverage;
                self.proof = bundle.proof;
            }
            DataPatch::Engagement(data) => {
                self.engagement = *data;
                self.selected[Screen::Engagement.index()] = 0;
                self.scroll[Screen::Engagement.index()] = 0;
            }
            DataPatch::Auth(rows) => self.auth_profiles = rows,
            DataPatch::Tools(t) => self.tools = Some(t),
            DataPatch::Report(r) => {
                self.report = r;
                self.scroll[Screen::Report.index()] = 0;
            }
            DataPatch::SessionDetail(d) => self.session_detail = Some(d),
            DataPatch::Error(msg) => {
                self.status_msg = Some(format!("refresh failed: {}", sanitize_line(&msg)));
                return;
            }
            DataPatch::Notice(msg) => {
                self.status_msg = Some(sanitize_line(&msg));
                return;
            }
        }
        self.status_msg = None;
        self.clamp_selection();
    }

    fn decide(&mut self, decision: ApprovalDecision, now_ms: u64) -> Vec<Effect> {
        let Some(prompt) = self.approvals.pop_front() else {
            return Vec::new();
        };
        // Next queued prompt arms from when it becomes visible.
        if let Some(next) = self.approvals.front_mut() {
            next.opened_at_ms = Some(now_ms);
            next.focus = ApprovalChoice::Deny;
        }
        vec![Effect::ApprovalDecision {
            id: prompt.id,
            decision,
        }]
    }

    fn on_paste(&mut self, text: &str) -> Vec<Effect> {
        // Paste is discarded wholesale while a modal or help is open
        // (D9-6: untrusted text must never approve anything).
        if self.current_approval().is_some() || self.confirm.is_some() || self.help_open {
            return Vec::new();
        }
        let flat = sanitize_text(text).replace('\n', " ");
        let flat: String = flat.chars().take(4_000).collect();
        match self.input_mode {
            InputMode::AgentPrompt => {
                for c in flat.chars() {
                    self.insert_prompt_char(c);
                }
            }
            InputMode::ScopeTest => self.scope_input.push_str(flat.trim()),
            InputMode::Filter => {
                self.filter.push_str(flat.trim());
                self.clamp_selection();
            }
            InputMode::Form => {
                if let Some(form) = &mut self.form {
                    form.input.push_str(flat.trim());
                }
            }
            InputMode::Normal => {}
        }
        Vec::new()
    }

    fn on_mouse(&mut self, mouse: MouseEvent) -> Vec<Effect> {
        // Mouse can never approve, even when enabled (D9-6).
        if !self.mouse_enabled
            || self.current_approval().is_some()
            || self.confirm.is_some()
            || self.help_open
        {
            return Vec::new();
        }
        match mouse.kind {
            MouseEventKind::ScrollDown => self.move_selection(1),
            MouseEventKind::ScrollUp => self.move_selection(-1),
            MouseEventKind::Down(crossterm::event::MouseButton::Left) => {
                // Tab bar is row 1 (header row 0); labels laid out
                // exactly as render::tab_labels.
                if mouse.row == 1 && self.input_mode == InputMode::Normal {
                    let mut x = 0u16;
                    for screen in Screen::ALL {
                        let width = tab_label(screen).chars().count() as u16;
                        if mouse.column >= x && mouse.column < x + width {
                            return self.switch_screen(screen);
                        }
                        x += width;
                    }
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn switch_screen(&mut self, screen: Screen) -> Vec<Effect> {
        self.screen = screen;
        self.detail_open = false;
        self.input_mode = if screen == Screen::Agent {
            InputMode::AgentPrompt
        } else {
            InputMode::Normal
        };
        // Lazy-load tools doctor on first entry (version probes).
        if screen == Screen::Tools && self.tools.is_none() {
            return vec![Effect::Refresh(Screen::Tools)];
        }
        Vec::new()
    }

    fn move_selection(&mut self, delta: isize) -> Vec<Effect> {
        let idx = self.screen.index();
        match self.screen {
            Screen::Sessions | Screen::Findings | Screen::Tools | Screen::Engagement => {
                let len = self.list_len(self.screen);
                if len > 0 {
                    let cur = self.selected[idx] as isize;
                    self.selected[idx] = (cur + delta).clamp(0, len as isize - 1) as usize;
                }
            }
            _ => {
                let cur = self.scroll[idx] as isize;
                self.scroll[idx] = (cur + delta).max(0) as usize;
            }
        }
        Vec::new()
    }

    fn on_key(&mut self, key: KeyEvent, now_ms: u64) -> Vec<Effect> {
        self.last_now_ms = now_ms;
        if key.kind == KeyEventKind::Release {
            return Vec::new();
        }
        // Approval modal captures everything.
        if self.current_approval().is_some() {
            return self.on_approval_key(key, now_ms);
        }
        if self.confirm.is_some() {
            return self.on_confirm_key(key, now_ms);
        }
        if self.help_open {
            match key.code {
                KeyCode::Esc => self.help_open = false,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return self.cancel_or_quit();
                }
                KeyCode::Char(c) if self.keymap.action_for(c) == Some(Action::Help) => {
                    self.help_open = false;
                }
                _ => {}
            }
            return Vec::new();
        }
        match self.input_mode {
            InputMode::Filter => self.on_filter_key(key),
            InputMode::AgentPrompt => self.on_prompt_key(key),
            InputMode::ScopeTest => self.on_scope_key(key),
            InputMode::Form => self.on_form_key(key),
            InputMode::Normal => self.on_normal_key(key),
        }
    }

    fn on_approval_key(&mut self, key: KeyEvent, now_ms: u64) -> Vec<Effect> {
        let prompt = self.current_approval().expect("checked by caller");
        // `v` full-args view (§7.2) is inspection, not a decision:
        // allowed during arming so long args can be read first.
        if key.code == KeyCode::Char('v')
            && !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            if let Some(p) = self.approvals.front_mut() {
                p.args_full_view = !p.args_full_view;
                p.args_scroll = 0;
            }
            return Vec::new();
        }
        if prompt.args_full_view {
            match key.code {
                KeyCode::Char('j') | KeyCode::Down => {
                    if let Some(p) = self.approvals.front_mut() {
                        p.args_scroll = p.args_scroll.saturating_add(1);
                    }
                    return Vec::new();
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    if let Some(p) = self.approvals.front_mut() {
                        p.args_scroll = p.args_scroll.saturating_sub(1);
                    }
                    return Vec::new();
                }
                _ => {}
            }
        }
        // Arming window: every decision key is discarded
        // (type-ahead, repeats).
        if !prompt.armed(now_ms) {
            return Vec::new();
        }
        let session_offered = prompt.session_offered;
        match key.code {
            // Enter/Space never approve, whatever has focus.
            KeyCode::Enter | KeyCode::Char(' ') => Vec::new(),
            KeyCode::Esc => self.decide(ApprovalDecision::Deny, now_ms),
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.decide(ApprovalDecision::Deny, now_ms)
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                match c {
                    approval::ONCE => self.decide(ApprovalDecision::Once, now_ms),
                    approval::SESSION if session_offered => {
                        self.decide(ApprovalDecision::Session, now_ms)
                    }
                    approval::SESSION => Vec::new(), // not offered: no-op
                    approval::DENY => self.decide(ApprovalDecision::Deny, now_ms),
                    approval::ABORT => self.decide(ApprovalDecision::Abort, now_ms),
                    _ => Vec::new(),
                }
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab => {
                // Visual focus only; activation stays letter-key-only.
                let choices = [
                    ApprovalChoice::Once,
                    ApprovalChoice::Session,
                    ApprovalChoice::Deny,
                    ApprovalChoice::Abort,
                ];
                if let Some(p) = self.approvals.front_mut() {
                    let cur = choices.iter().position(|c| *c == p.focus).unwrap_or(2);
                    let next = if matches!(key.code, KeyCode::Left | KeyCode::BackTab) {
                        (cur + choices.len() - 1) % choices.len()
                    } else {
                        (cur + 1) % choices.len()
                    };
                    p.focus = choices[next];
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn insert_prompt_char(&mut self, c: char) {
        let byte = self
            .agent_prompt
            .char_indices()
            .nth(self.agent_cursor)
            .map(|(b, _)| b)
            .unwrap_or(self.agent_prompt.len());
        self.agent_prompt.insert(byte, c);
        self.agent_cursor += 1;
    }

    fn on_prompt_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.cancel_or_quit()
            }
            KeyCode::Esc => {
                if self.agent_running {
                    // D9-16: Esc cancels the running task first.
                    return self.cancel_or_quit();
                }
                // Leave input focus; number/q/j/k navigation resumes.
                self.input_mode = InputMode::Normal;
                Vec::new()
            }
            KeyCode::Enter => {
                let prompt = self.agent_prompt.trim().to_string();
                if prompt.is_empty() {
                    return Vec::new();
                }
                self.agent_prompt.clear();
                self.agent_cursor = 0;
                self.submit(SubmitRequest::Chat(prompt))
            }
            KeyCode::Backspace => {
                if self.agent_cursor > 0 {
                    self.agent_cursor -= 1;
                    let byte = self
                        .agent_prompt
                        .char_indices()
                        .nth(self.agent_cursor)
                        .map(|(b, _)| b)
                        .unwrap_or(0);
                    self.agent_prompt.remove(byte);
                }
                Vec::new()
            }
            KeyCode::Delete => {
                if self.agent_cursor < self.agent_prompt.chars().count() {
                    let byte = self
                        .agent_prompt
                        .char_indices()
                        .nth(self.agent_cursor)
                        .map(|(b, _)| b)
                        .unwrap_or(self.agent_prompt.len());
                    if byte < self.agent_prompt.len() {
                        self.agent_prompt.remove(byte);
                    }
                }
                Vec::new()
            }
            KeyCode::Left => {
                self.agent_cursor = self.agent_cursor.saturating_sub(1);
                Vec::new()
            }
            KeyCode::Right => {
                self.agent_cursor = (self.agent_cursor + 1).min(self.agent_prompt.chars().count());
                Vec::new()
            }
            KeyCode::Home => {
                self.agent_cursor = 0;
                Vec::new()
            }
            KeyCode::End => {
                self.agent_cursor = self.agent_prompt.chars().count();
                Vec::new()
            }
            KeyCode::Tab => self.switch_screen(Screen::from_index(self.screen.index() + 1)),
            KeyCode::BackTab => self.switch_screen(Screen::from_index(
                self.screen.index() + Screen::ALL.len() - 1,
            )),
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if self.agent_prompt.chars().count() < 4_000 {
                    self.insert_prompt_char(c);
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn on_filter_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.cancel_or_quit()
            }
            KeyCode::Esc => {
                self.filter.clear();
                self.input_mode = InputMode::Normal;
                self.clamp_selection();
                Vec::new()
            }
            KeyCode::Enter => {
                self.input_mode = InputMode::Normal;
                Vec::new()
            }
            KeyCode::Backspace => {
                self.filter.pop();
                self.clamp_selection();
                Vec::new()
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if self.filter.chars().count() < 200 {
                    self.filter.push(c);
                    self.selected[self.screen.index()] = 0;
                    self.clamp_selection();
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn on_scope_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.cancel_or_quit()
            }
            KeyCode::Esc => {
                self.input_mode = InputMode::Normal;
                Vec::new()
            }
            KeyCode::Enter => {
                let target = self.scope_input.trim().to_string();
                self.scope_verdict = Some(match &self.scope {
                    None => "no scope file loaded; network-active work is blocked".to_string(),
                    Some(data) if target.is_empty() => "enter a target to test".to_string(),
                    Some(data) => {
                        let verdict = data.scope.verdict(&target);
                        let domain = data.scope.domain_query_verdict(&target);
                        format!(
                            "{} -> {} (domain query: {}); scope is enforcement, not legal permission",
                            sanitize_line(&target),
                            verdict.as_str(),
                            domain.as_str()
                        )
                    }
                });
                self.input_mode = InputMode::Normal;
                Vec::new()
            }
            KeyCode::Backspace => {
                self.scope_input.pop();
                Vec::new()
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if self.scope_input.chars().count() < 512 {
                    self.scope_input.push(c);
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn on_normal_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.cancel_or_quit()
            }
            KeyCode::Tab => self.switch_screen(Screen::from_index(self.screen.index() + 1)),
            KeyCode::BackTab => self.switch_screen(Screen::from_index(
                self.screen.index() + Screen::ALL.len() - 1,
            )),
            KeyCode::Down => self.move_selection(1),
            KeyCode::Up => self.move_selection(-1),
            KeyCode::PageDown => self.move_selection(self.page_size() as isize),
            KeyCode::PageUp => self.move_selection(-(self.page_size() as isize)),
            KeyCode::Home => {
                self.selected[self.screen.index()] = 0;
                self.scroll[self.screen.index()] = 0;
                Vec::new()
            }
            KeyCode::End => {
                let len = self.list_len(self.screen);
                if len > 0 {
                    self.selected[self.screen.index()] = len - 1;
                }
                self.scroll[self.screen.index()] = usize::MAX / 2;
                Vec::new()
            }
            KeyCode::Esc => {
                if self.agent_running {
                    return self.cancel_or_quit();
                }
                if self.detail_open {
                    self.detail_open = false;
                } else if !self.filter.is_empty() {
                    self.filter.clear();
                    self.clamp_selection();
                }
                Vec::new()
            }
            KeyCode::Enter => match self.screen {
                Screen::Sessions => {
                    self.detail_open = !self.detail_open;
                    if self.detail_open
                        && let Some(s) = self.selected_session()
                    {
                        let id = s.id.clone();
                        if self
                            .session_detail
                            .as_ref()
                            .is_none_or(|d| d.session_id != id)
                        {
                            return vec![Effect::LoadSessionDetail(id)];
                        }
                    }
                    Vec::new()
                }
                Screen::Findings | Screen::Tools | Screen::Engagement => {
                    self.detail_open = !self.detail_open;
                    Vec::new()
                }
                Screen::Scope => {
                    self.input_mode = InputMode::ScopeTest;
                    Vec::new()
                }
                Screen::Agent => {
                    self.input_mode = InputMode::AgentPrompt;
                    Vec::new()
                }
                _ => Vec::new(),
            },
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if ('1'..='9').contains(&c) {
                    let idx = c as usize - '1' as usize;
                    return self.switch_screen(Screen::from_index(idx));
                }
                if let Some(action) = self.keymap.action_for(c) {
                    return self.on_action(action);
                }
                // Screen-local keys (after configurable actions, so a
                // user binding always wins).
                match (self.screen, c) {
                    (Screen::Report, 'f') => {
                        const FORMATS: [&str; 5] = ["md", "json", "html", "csv", "sarif"];
                        let cur = FORMATS
                            .iter()
                            .position(|f| *f == self.report_format)
                            .unwrap_or(0);
                        self.report_format = FORMATS[(cur + 1) % FORMATS.len()].to_string();
                        return vec![Effect::Refresh(Screen::Report)];
                    }
                    (Screen::Report, 't') => {
                        const TYPES: [&str; 6] = [
                            "findings",
                            "session",
                            "project",
                            "bug-bounty",
                            "audit",
                            "executive",
                        ];
                        let cur = TYPES
                            .iter()
                            .position(|t| *t == self.report_type)
                            .unwrap_or(0);
                        self.report_type = TYPES[(cur + 1) % TYPES.len()].to_string();
                        return vec![Effect::Refresh(Screen::Report)];
                    }
                    (Screen::Scope, 'i') => {
                        self.input_mode = InputMode::ScopeTest;
                    }
                    (Screen::Agent, 'i') => {
                        self.input_mode = InputMode::AgentPrompt;
                    }
                    (Screen::Agent, 's') => {
                        self.open_form(Form {
                            kind: FormKind::GuidedScan,
                            label: "guided scan target (in-scope; scope is enforcement, not legal permission)".into(),
                            hint: "Tab: tools (j/k + Space; none = default pipeline) → auth label → target · Enter launch · Esc cancel · dalfox_xss is intrusive approve-each".into(),
                            input: String::new(),
                            tools: vec![
                                ("subfinder_enum".into(), false),
                                ("httpx_probe".into(), false),
                                ("nuclei_scan".into(), false),
                                ("nmap_scan".into(), false),
                                ("katana_crawl".into(), false),
                                ("ffuf_discover".into(), false),
                                ("whatweb_fingerprint".into(), false),
                                ("dalfox_xss".into(), false),
                                ("archive_urls".into(), false),
                                ("cert_mining".into(), false),
                                ("dns_resolve".into(), false),
                                ("js_analyze".into(), false),
                                ("param_discover".into(), false),
                                ("ssrf_probe".into(), false),
                                ("ssti_probe".into(), false),
                                ("sqlmap_detect".into(), false),
                                ("idor_probe".into(), false),
                                ("race_probe".into(), false),
                                ("cache_probe".into(), false),
                                ("smuggling_probe".into(), false),
                            ],
                            status_idx: 0,
                            tools_focus: false,
                            tool_idx: 0,
                            auth_input: String::new(),
                            auth_focus: false,
                        });
                    }
                    (Screen::Agent, 'a') => {
                        self.open_form(Form {
                            kind: FormKind::GuidedAudit,
                            label: "guided audit path (local, read-only)".into(),
                            hint: "Tab tool toggles (j/k + Space) · Enter launch · Esc cancel"
                                .into(),
                            input: String::new(),
                            tools: vec![
                                ("gitleaks_scan".into(), true),
                                ("semgrep_scan".into(), true),
                                ("trivy_scan".into(), false),
                            ],
                            status_idx: 0,
                            tools_focus: false,
                            tool_idx: 0,
                            auth_input: String::new(),
                            auth_focus: false,
                        });
                    }
                    (Screen::Findings, 'v') => {
                        if let Some(finding) = self.selected_finding() {
                            let id = finding.id.clone();
                            return self.open_confirm(
                                "Validate finding (intrusive)".to_string(),
                                format!(
                                    "Run the safe deterministic re-probe for {id}? Intrusive approve-each: this confirm is the single-run approval. Scope/auth are re-checked by the gate; promotion only with probe evidence; zero LLM calls. y confirm · n/Esc keep"
                                ),
                                ActionRequest::FindingValidate { id },
                                self.last_now_ms,
                            );
                        }
                    }
                    (Screen::Auth, 'D') => {
                        let idx = self.selected[Screen::Auth.index()];
                        if let Some(row) = self.auth_profiles.get(idx) {
                            let label = row.label.clone();
                            return self.open_confirm(
                                "Forget auth profile".to_string(),
                                format!(
                                    "Delete auth profile '{label}' and its stored header material? This cannot be undone. y confirm · n/Esc keep"
                                ),
                                ActionRequest::AuthForget { label },
                                self.last_now_ms,
                            );
                        }
                    }
                    (Screen::Sessions, 'R') => {
                        if let Some(session) = self.selected_session() {
                            let id = session.id.clone();
                            return self.request_action(
                                ActionRequest::SessionResume { id },
                                self.last_now_ms,
                            );
                        }
                    }
                    (Screen::Sessions, 'e') => {
                        if let Some(session) = self.selected_session() {
                            let (id, title) = (
                                session.id.clone(),
                                session.title.clone().unwrap_or_default(),
                            );
                            self.open_form(Form {
                                kind: FormKind::RenameSession { id },
                                label: "rename session".into(),
                                hint: "Enter save · Esc cancel".into(),
                                input: title,
                                tools: Vec::new(),
                                status_idx: 0,
                                tools_focus: false,
                                tool_idx: 0,
                                auth_input: String::new(),
                                auth_focus: false,
                            });
                        }
                    }
                    (Screen::Sessions, 'A') => {
                        if let Some(session) = self.selected_session() {
                            let (id, archived) = (session.id.clone(), session.archived);
                            return self.request_action(
                                ActionRequest::SessionArchive {
                                    id,
                                    archived: !archived,
                                },
                                self.last_now_ms,
                            );
                        }
                    }
                    (Screen::Sessions, 'D') => {
                        if let Some(session) = self.selected_session() {
                            let (id, tasks) = (session.id.clone(), session.task_count);
                            return self.open_confirm(
                                "Delete session".into(),
                                format!(
                                    "Delete session {id} ({tasks} task(s), evidence files removed; findings kept with links nulled)? Audit deletion record survives. [y] delete · [n/Esc] keep (default)"
                                ),
                                ActionRequest::SessionDelete {
                                    id,
                                    with_findings: false,
                                },
                                self.last_now_ms,
                            );
                        }
                    }
                    (Screen::Sessions, 'x') => {
                        if let Some(session) = self.selected_session() {
                            let id = session.id.clone();
                            self.open_form(Form {
                                kind: FormKind::SessionExport { id: id.clone() },
                                label: format!("export session bundle {id} to path (0600, contains target data)"),
                                hint: "Enter export · Esc cancel".into(),
                                input: format!("rustysec-session-{}.json", &id[..id.len().min(18)]),
                                tools: Vec::new(),
                                status_idx: 0,
                                tools_focus: false,
                                tool_idx: 0,
                            auth_input: String::new(),
                            auth_focus: false,
                            });
                        }
                    }
                    (Screen::Findings, 's') => {
                        if let Some(finding) = self.selected_finding() {
                            let (id, status) = (finding.id.clone(), finding.status.clone());
                            let status_idx = FINDING_STATUSES
                                .iter()
                                .position(|st| *st == status)
                                .unwrap_or(0);
                            self.open_form(Form {
                                kind: FormKind::FindingStatus { id },
                                label: format!("finding status (current {status})"),
                                hint: "Tab cycle status · type evidence id (reported/resolved; validated needs bound proof via CLI) or notes (rejected-false-positive) · Enter apply · Esc cancel; storage rules enforced".into(),
                                input: String::new(),
                                tools: Vec::new(),
                                status_idx,
                                tools_focus: false,
                                tool_idx: 0,
                            auth_input: String::new(),
                            auth_focus: false,
                            });
                        }
                    }
                    (Screen::Findings, 'x') => {
                        self.open_form(Form {
                            kind: FormKind::FindingExport,
                            label: "export findings (json) to path (0600)".into(),
                            hint: "Enter export · Esc cancel".into(),
                            input: "rustysec-findings.json".into(),
                            tools: Vec::new(),
                            status_idx: 0,
                            tools_focus: false,
                            tool_idx: 0,
                            auth_input: String::new(),
                            auth_focus: false,
                        });
                    }
                    (Screen::Report, 'x') => {
                        let ext = self.report_format.clone();
                        self.open_form(Form {
                            kind: FormKind::ReportExport,
                            label: format!(
                                "export {} report ({}) to path (atomic 0600, audit event; redaction gate {})",
                                self.report_type,
                                self.report_format,
                                match &self.report.redaction_gate {
                                    Some(class) => format!("BLOCKED: {class}"),
                                    None => "clean".to_string(),
                                }
                            ),
                            hint: "Enter export · Esc cancel".into(),
                            input: format!(
                                "rustysec-report-{}-{}.{}",
                                self.report_type,
                                &rustysec_core::now_rfc3339()[..10],
                                ext
                            ),
                            tools: Vec::new(),
                            status_idx: 0,
                            tools_focus: false,
                            tool_idx: 0,
                            auth_input: String::new(),
                            auth_focus: false,
                        });
                    }
                    (Screen::Engagement, 'A') => {
                        if let Some(item) = self.selected_intent() {
                            let (id, kind, risk) = (
                                item.intent_id.clone(),
                                item.kind.clone(),
                                item.risk_class.clone(),
                            );
                            return self.open_confirm(
                                "Approve intent".to_string(),
                                format!(
                                    "Approve intent {id} ({kind}, {risk})? This is queue state only: execution still passes scope/approval/rate/budget gates and intrusive tool calls remain approve-each. y confirm · n/Esc keep"
                                ),
                                ActionRequest::IntentApprove { id },
                                self.last_now_ms,
                            );
                        }
                    }
                    (Screen::Engagement, 'S') => {
                        if let Some(item) = self.selected_intent() {
                            let id = item.intent_id.clone();
                            return self.open_confirm(
                                "Skip intent".to_string(),
                                format!(
                                    "Skip intent {id}? It will not execute. y confirm · n/Esc keep"
                                ),
                                ActionRequest::IntentSkip { id },
                                self.last_now_ms,
                            );
                        }
                    }
                    (Screen::Engagement, '[') | (Screen::Engagement, ']') => {
                        let names: Vec<String> = self
                            .engagement
                            .engagements
                            .iter()
                            .map(|(name, _)| name.clone())
                            .collect();
                        if names.len() > 1 {
                            let cur = self
                                .engagement
                                .selected
                                .as_ref()
                                .and_then(|sel| names.iter().position(|n| n == sel))
                                .unwrap_or(0);
                            let next = if c == ']' {
                                (cur + 1) % names.len()
                            } else {
                                (cur + names.len() - 1) % names.len()
                            };
                            return vec![Effect::LoadEngagement(Some(names[next].clone()))];
                        }
                    }
                    _ => {}
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn open_form(&mut self, form: Form) {
        self.form = Some(form);
        self.input_mode = InputMode::Form;
    }

    /// Actions are blocked while a task runs (the backend owns the
    /// session/gate then); browsing stays available.
    fn request_action(&mut self, action: ActionRequest, _now_ms: u64) -> Vec<Effect> {
        if self.agent_running {
            self.status_msg =
                Some("task running; actions are available when it finishes".to_string());
            return Vec::new();
        }
        vec![Effect::Action(action)]
    }

    fn open_confirm(
        &mut self,
        title: String,
        body: String,
        action: ActionRequest,
        now_ms: u64,
    ) -> Vec<Effect> {
        if self.agent_running {
            self.status_msg =
                Some("task running; actions are available when it finishes".to_string());
            return Vec::new();
        }
        self.confirm = Some(ConfirmPrompt {
            title,
            body,
            action,
            opened_at_ms: now_ms,
        });
        Vec::new()
    }

    fn on_confirm_key(&mut self, key: KeyEvent, now_ms: u64) -> Vec<Effect> {
        let confirm = self.confirm.as_ref().expect("checked by caller");
        // Arming window discards type-ahead/repeats (§7.4).
        if !confirm.armed(now_ms) {
            return Vec::new();
        }
        match key.code {
            // Enter/Space never confirm; default is Deny/keep.
            KeyCode::Enter | KeyCode::Char(' ') => Vec::new(),
            KeyCode::Esc => {
                self.confirm = None;
                self.status_msg = Some("cancelled (kept)".to_string());
                Vec::new()
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.confirm = None;
                Vec::new()
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                match c {
                    'y' => {
                        let confirm = self.confirm.take().expect("checked");
                        vec![Effect::Action(confirm.action)]
                    }
                    'n' => {
                        self.confirm = None;
                        self.status_msg = Some("cancelled (kept)".to_string());
                        Vec::new()
                    }
                    _ => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    }

    fn on_form_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.cancel_or_quit()
            }
            KeyCode::Esc => {
                self.form = None;
                self.input_mode = InputMode::Normal;
                Vec::new()
            }
            KeyCode::Tab => {
                if let Some(form) = &mut self.form {
                    match form.kind {
                        FormKind::FindingStatus { .. } => {
                            form.status_idx = (form.status_idx + 1) % FINDING_STATUSES.len();
                        }
                        FormKind::GuidedScan => {
                            // input -> tools -> auth label -> input
                            if form.auth_focus {
                                form.auth_focus = false;
                            } else if form.tools_focus {
                                form.tools_focus = false;
                                form.auth_focus = true;
                            } else {
                                form.tools_focus = true;
                            }
                        }
                        FormKind::GuidedAudit => {
                            form.tools_focus = !form.tools_focus;
                        }
                        _ => {}
                    }
                }
                Vec::new()
            }
            KeyCode::Down | KeyCode::Up => {
                if let Some(form) = &mut self.form
                    && form.tools_focus
                    && !form.tools.is_empty()
                {
                    let n = form.tools.len();
                    form.tool_idx = if key.code == KeyCode::Down {
                        (form.tool_idx + 1) % n
                    } else {
                        (form.tool_idx + n - 1) % n
                    };
                }
                Vec::new()
            }
            KeyCode::Backspace => {
                if let Some(form) = &mut self.form {
                    if form.auth_focus {
                        form.auth_input.pop();
                    } else {
                        form.input.pop();
                    }
                }
                Vec::new()
            }
            KeyCode::Enter => self.submit_form(),
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if let Some(form) = &mut self.form {
                    if form.tools_focus {
                        match c {
                            'j' if !form.tools.is_empty() => {
                                form.tool_idx = (form.tool_idx + 1) % form.tools.len();
                            }
                            'k' if !form.tools.is_empty() => {
                                let n = form.tools.len();
                                form.tool_idx = (form.tool_idx + n - 1) % n;
                            }
                            ' ' => {
                                if let Some(tool) = form.tools.get_mut(form.tool_idx) {
                                    tool.1 = !tool.1;
                                }
                            }
                            _ => {}
                        }
                        return Vec::new();
                    }
                    if form.auth_focus {
                        if form.auth_input.chars().count() < 128 && !c.is_whitespace() {
                            form.auth_input.push(c);
                        }
                    } else if form.input.chars().count() < 1_000 {
                        form.input.push(c);
                    }
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn submit_form(&mut self) -> Vec<Effect> {
        let Some(form) = self.form.take() else {
            self.input_mode = InputMode::Normal;
            return Vec::new();
        };
        self.input_mode = InputMode::Normal;
        let input = form.input.trim().to_string();
        let now = self.last_now_ms;
        match form.kind {
            FormKind::RenameSession { id } => {
                if input.is_empty() {
                    self.status_msg = Some("rename requires a title".to_string());
                    return Vec::new();
                }
                self.request_action(ActionRequest::SessionRename { id, title: input }, now)
            }
            FormKind::SessionExport { id } => {
                if input.is_empty() {
                    self.status_msg = Some("export requires a path".to_string());
                    return Vec::new();
                }
                self.request_action(
                    ActionRequest::SessionExport {
                        id,
                        out: input.into(),
                    },
                    now,
                )
            }
            FormKind::FindingExport => {
                if input.is_empty() {
                    self.status_msg = Some("export requires a path".to_string());
                    return Vec::new();
                }
                self.request_action(
                    ActionRequest::FindingExport {
                        format: "json".into(),
                        out: input.into(),
                    },
                    now,
                )
            }
            FormKind::ReportExport => {
                if input.is_empty() {
                    self.status_msg = Some("export requires a path".to_string());
                    return Vec::new();
                }
                self.request_action(
                    ActionRequest::ReportExport {
                        report_type: self.report_type.clone(),
                        format: self.report_format.clone(),
                        out: input.into(),
                    },
                    now,
                )
            }
            FormKind::FindingStatus { id } => {
                let status = FINDING_STATUSES[form.status_idx % FINDING_STATUSES.len()];
                let (evidence, notes) = match status {
                    "validated" | "reported" | "resolved" => {
                        ((!input.is_empty()).then_some(input), None)
                    }
                    "rejected-false-positive" => (None, (!input.is_empty()).then_some(input)),
                    _ => (None, (!input.is_empty()).then_some(input)),
                };
                self.request_action(
                    ActionRequest::FindingStatus {
                        id,
                        status: status.to_string(),
                        evidence,
                        notes,
                    },
                    now,
                )
            }
            FormKind::GuidedScan => {
                if input.is_empty() {
                    self.status_msg = Some("scan requires an in-scope target".to_string());
                    return Vec::new();
                }
                let tools: Vec<String> = form
                    .tools
                    .iter()
                    .filter(|(_, on)| *on)
                    .map(|(name, _)| name.clone())
                    .collect();
                self.screen = Screen::Agent;
                self.input_mode = InputMode::AgentPrompt;
                let auth = {
                    let label = form.auth_input.trim().to_string();
                    (!label.is_empty()).then_some(label)
                };
                self.submit(SubmitRequest::GuidedScan {
                    target: input,
                    tools,
                    auth,
                })
            }
            FormKind::GuidedAudit => {
                if input.is_empty() {
                    self.status_msg = Some("audit requires a local path".to_string());
                    return Vec::new();
                }
                let tools: Vec<String> = form
                    .tools
                    .iter()
                    .filter(|(_, on)| *on)
                    .map(|(name, _)| name.clone())
                    .collect();
                self.screen = Screen::Agent;
                self.input_mode = InputMode::AgentPrompt;
                self.submit(SubmitRequest::GuidedAudit {
                    path: input.into(),
                    tools,
                })
            }
        }
    }

    fn on_action(&mut self, action: Action) -> Vec<Effect> {
        match action {
            Action::Quit => {
                if self.agent_running {
                    self.status_msg = Some("task running; Esc/Ctrl-C cancels it first".to_string());
                    return Vec::new();
                }
                self.should_quit = true;
                vec![Effect::Quit]
            }
            Action::Help => {
                self.help_open = true;
                Vec::new()
            }
            Action::Refresh => vec![Effect::Refresh(self.screen)],
            Action::Filter => {
                if matches!(
                    self.screen,
                    Screen::Sessions | Screen::Findings | Screen::Tools
                ) {
                    self.input_mode = InputMode::Filter;
                }
                Vec::new()
            }
            Action::Down => self.move_selection(1),
            Action::Up => self.move_selection(-1),
            Action::PageDown => self.move_selection(self.page_size() as isize),
            Action::PageUp => self.move_selection(-(self.page_size() as isize)),
            Action::Top => {
                self.selected[self.screen.index()] = 0;
                self.scroll[self.screen.index()] = 0;
                Vec::new()
            }
            Action::Bottom => {
                let len = self.list_len(self.screen);
                if len > 0 {
                    self.selected[self.screen.index()] = len - 1;
                }
                self.scroll[self.screen.index()] = usize::MAX / 2;
                Vec::new()
            }
        }
    }
}

/// Tab label as rendered (shared by render + mouse hit-testing).
pub fn tab_label(screen: Screen) -> String {
    format!(" {} {} ", screen.index() + 1, screen.label())
}

/// Free-function form of the state machine (plan §5.3).
pub fn update(state: &mut App, event: UiEvent) -> Vec<Effect> {
    state.update(event)
}
