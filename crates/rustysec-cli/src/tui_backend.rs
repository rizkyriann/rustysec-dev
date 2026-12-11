//! Phase 9 TUI backend (CLI-owned): implements
//! `rustysec_tui::Backend` over the exact CLI machinery —
//! `prepare_chat` + `run_agent_task`/`plain_turn` for the agent
//! screen (chat + guided scan/audit forms, decision 0007),
//! phase6/phase8 action helpers for sessions/findings/report.
//! No TUI-only logic (parity §6.3); provider construction happens
//! only on submit, so browsing spends zero tokens.
//!
//! Threading: one backend thread per task holds the `ChatContext`
//! (session/history/gate persist across submits, like the REPL).
//! Events flow over the bounded/coalescing `EventBridge`; approvals
//! block on the modal bridge exactly like the CLI prompt blocks.

use crate::phase6_cli;
use crate::{
    ChatContext, ChatOptions, Cli, UiHooks, finish_chat_session, guided_audit_plan,
    guided_scan_plan_auth, plain_turn, prepare_chat, run_agent_task,
};
use rustysec_agent::{AgentEvent, CancelToken};
use rustysec_core::Mode;
use rustysec_tui::{
    ActionOutcome, ActionRequest, AgentUiEvent, ApprovalBridge, Backend, EventBridge, Screen,
    SubmitRequest,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Profile {
    Chat,
    Scan(Option<String>),
    Audit(std::path::PathBuf),
}

#[derive(Default)]
struct BackendState {
    ctx: Option<ChatContext>,
    profile: Option<Profile>,
    pending_session: Option<String>,
    current_session: Option<String>,
    track: Option<Arc<Mutex<UsageTrack>>>,
}

pub(crate) struct CliBackend {
    cli: Arc<Cli>,
    state: Arc<Mutex<BackendState>>,
    cancel: CancelToken,
    gate_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    running: Arc<AtomicBool>,
}

impl CliBackend {
    pub(crate) fn new(cli: Cli) -> Self {
        CliBackend {
            cli: Arc::new(cli),
            state: Arc::new(Mutex::new(BackendState::default())),
            cancel: CancelToken::new(),
            gate_cancel: Arc::new(Mutex::new(None)),
            running: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[derive(Default)]
struct UsageTrack {
    task_used: u64,
    session_prior: u64,
    task_limit: u64,
}

fn map_event(
    event: &AgentEvent,
    sink: &EventBridge,
    approvals: &ApprovalBridge,
    track: &Mutex<UsageTrack>,
) {
    match event {
        AgentEvent::Classification(c) => sink.send(AgentUiEvent::Classification(format!(
            "{} · tools={} · {}",
            c.category, c.needs_tools, c.reason
        ))),
        AgentEvent::ContextAssembled { segments, routing } => {
            if let Some(decision) = routing {
                sink.send(AgentUiEvent::Routing(if decision.selected.is_empty() {
                    "none".to_string()
                } else {
                    decision.selected.join(", ")
                }));
            }
            sink.send(AgentUiEvent::Context {
                segments: segments.len(),
                est_tokens: segments.iter().map(|s| s.est_tokens).sum(),
            });
        }
        AgentEvent::AssistantDelta(text) => sink.send_delta(text),
        AgentEvent::ToolProposed { tool, target } => sink.send(AgentUiEvent::ToolProposed {
            tool: tool.clone(),
            target: target.clone(),
        }),
        AgentEvent::ToolResult {
            envelope,
            approval_decision,
        } => {
            let mut summary = envelope.summary.clone();
            if envelope.counts.total > 0 {
                summary.push_str(&format!(
                    " ({} item(s), {} shown)",
                    envelope.counts.total, envelope.counts.shown
                ));
            }
            if let Some(age) = envelope.cache_age_seconds {
                summary.push_str(&format!(" · cache age {age}s"));
            }
            sink.send(AgentUiEvent::Envelope {
                tool: envelope.tool.clone(),
                status: envelope.status.as_str().to_string(),
                summary,
                target: envelope.target.clone(),
                evidence_id: envelope.evidence_id.clone(),
                cached: envelope.cached,
                approval_decision: approval_decision.clone(),
            });
        }
        AgentEvent::Usage { event, recorded } => {
            let (task_used, session_used, remaining) = {
                let mut track = track.lock().unwrap();
                track.task_used += event.input_tokens + event.output_tokens;
                (
                    track.task_used,
                    track.session_prior + track.task_used,
                    track.task_limit.saturating_sub(track.task_used),
                )
            };
            approvals.set_budget_remaining(Some(remaining));
            sink.send(AgentUiEvent::Usage {
                phase: event.phase.clone(),
                input_tokens: event.input_tokens,
                output_tokens: event.output_tokens,
                cached_tokens: event.cached_tokens,
                estimated: event.estimated,
                cost_usd: recorded.cost_usd,
                task_used,
                session_used,
            });
        }
        AgentEvent::Budget(budget_event) => {
            use rustysec_token::BudgetEvent;
            let line = match budget_event {
                BudgetEvent::SoftWarning {
                    which,
                    limit,
                    used,
                    fraction,
                } => format!(
                    "warning: {} {used}/{limit} tokens ({:.0}%)",
                    which.as_str(),
                    fraction * 100.0
                ),
                BudgetEvent::HardExceeded { which, limit, used } => {
                    format!("exhausted: {} {used}/{limit} tokens", which.as_str())
                }
            };
            sink.send(AgentUiEvent::Budget(line));
        }
    }
}

impl Backend for CliBackend {
    fn submit(
        &mut self,
        request: SubmitRequest,
        sink: EventBridge,
        approvals: ApprovalBridge,
    ) -> Result<(), String> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Err("a task is already running".to_string());
        }
        self.cancel.reset();
        let cli = self.cli.clone();
        let state = self.state.clone();
        let cancel = self.cancel.clone();
        let gate_cancel = self.gate_cancel.clone();
        let running = self.running.clone();
        std::thread::spawn(move || {
            crate::SUPPRESS_STDERR_NOTICES.with(|q| q.set(true));
            let result = run_submit(
                &cli,
                &state,
                &cancel,
                &gate_cancel,
                request,
                &sink,
                &approvals,
            );
            if let Err(message) = result {
                sink.send(AgentUiEvent::Failed(message));
            }
            running.store(false, Ordering::SeqCst);
        });
        Ok(())
    }

    fn cancel(&mut self) {
        self.cancel.cancel();
        if let Some(flag) = self.gate_cancel.lock().unwrap().as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
    }

    fn action(&mut self, action: ActionRequest) -> Result<ActionOutcome, String> {
        crate::SUPPRESS_STDERR_NOTICES.with(|q| q.set(true));
        phase6_cli::WRITE_OUT_QUIET.with(|q| q.set(true));
        let result = self.action_inner(action);
        phase6_cli::WRITE_OUT_QUIET.with(|q| q.set(false));
        crate::SUPPRESS_STDERR_NOTICES.with(|q| q.set(false));
        result
    }

    fn shutdown(&mut self) {
        self.cancel();
        if let Ok(mut state) = self.state.try_lock()
            && let Some(ctx) = state.ctx.take()
        {
            finish_chat_session(&ctx, &Ok(0));
        }
    }
}

impl CliBackend {
    fn action_inner(&mut self, action: ActionRequest) -> Result<ActionOutcome, String> {
        if self.running.load(Ordering::SeqCst) {
            return Err("task running; actions are available when it finishes".to_string());
        }
        let cli = &self.cli;
        let err = |e: crate::CliError| format!("{} (exit {})", e.message, e.code);
        match action {
            ActionRequest::SessionResume { id } => {
                // Offline pre-checks now; full resume validation
                // repeats in prepare_chat on submit, before any
                // provider call (D6-3/D6-4).
                let (_loaded, store) = phase6_cli::open_store(cli).map_err(err)?;
                let session = store
                    .get_session(&id)
                    .map_err(|e| err(phase6_cli::storage_err(e)))?;
                let prior = store
                    .session_totals(&session.id)
                    .map(|t| t.input_tokens + t.output_tokens)
                    .unwrap_or(0);
                let scope_note = match (&session.scope_hash, &cli.scope) {
                    (Some(_), Some(path)) => {
                        let text = std::fs::read_to_string(path)
                            .map_err(|e| format!("cannot read scope file: {e}"))?;
                        let scope = rustysec_tools::scope::NetworkScope::parse(&text)
                            .map_err(|e| format!("invalid scope file: {e}"))?;
                        if Some(&scope.hash) != session.scope_hash.as_ref() {
                            return Err(format!(
                                "resume blocked: supplied scope hash does not match session {} stored scope hash (D6-3); zero provider calls made",
                                session.id
                            ));
                        }
                        "scope hash matches"
                    }
                    (Some(_), None) => {
                        "LOCAL-ONLY resume: no scope re-supplied, network-active tools blocked"
                    }
                    _ => "unscoped session",
                };
                let mut state = self.state.lock().unwrap();
                if let Some(ctx) = state.ctx.take() {
                    finish_chat_session(&ctx, &Ok(0));
                }
                state.profile = None;
                state.pending_session = Some(session.id.clone());
                state.current_session = Some(session.id.clone());
                Ok(ActionOutcome {
                    notice: format!(
                        "resuming session {} ({} task(s), prior tokens={prior}, {scope_note}; approvals not carried) — type a prompt to continue",
                        session.id, session.task_count
                    ),
                    refresh: Some(Screen::Sessions),
                    session_id: Some(session.id),
                })
            }
            ActionRequest::SessionRename { id, title } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: phase6_cli::session_rename(&store, &id, &title).map_err(err)?,
                    refresh: Some(Screen::Sessions),
                    session_id: None,
                })
            }
            ActionRequest::SessionArchive { id, archived } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: phase6_cli::session_archive(&store, &id, archived).map_err(err)?,
                    refresh: Some(Screen::Sessions),
                    session_id: None,
                })
            }
            ActionRequest::SessionDelete { id, with_findings } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                let (notice, _report) =
                    phase6_cli::session_delete(&store, &id, with_findings).map_err(err)?;
                let mut state = self.state.lock().unwrap();
                if state.current_session.as_deref() == Some(id.as_str())
                    || state.pending_session.as_deref() == Some(id.as_str())
                {
                    if let Some(ctx) = state.ctx.take() {
                        finish_chat_session(&ctx, &Ok(0));
                    }
                    state.profile = None;
                    state.current_session = None;
                    state.pending_session = None;
                }
                Ok(ActionOutcome {
                    notice,
                    refresh: Some(Screen::Sessions),
                    session_id: None,
                })
            }
            ActionRequest::SessionExport { id, out } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: phase6_cli::session_export(&store, &id, &out, false).map_err(err)?,
                    refresh: None,
                    session_id: None,
                })
            }
            ActionRequest::FindingStatus {
                id,
                status,
                evidence,
                notes,
            } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: phase6_cli::finding_status(
                        &store,
                        &id,
                        &status,
                        evidence.as_deref(),
                        notes.as_deref(),
                    )
                    .map_err(err)?,
                    refresh: Some(Screen::Findings),
                    session_id: None,
                })
            }
            ActionRequest::FindingExport { format, out } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: phase6_cli::findings_export(&store, &format, &out).map_err(err)?,
                    refresh: None,
                    session_id: None,
                })
            }
            ActionRequest::FindingValidate { id } => {
                let (loaded, store) = phase6_cli::open_store(cli).map_err(err)?;
                Ok(ActionOutcome {
                    notice: crate::phase10_cli::findings_validate_capture(
                        cli, &loaded, &store, &id,
                    )
                    .map_err(err)?,
                    refresh: Some(Screen::Findings),
                    session_id: None,
                })
            }
            ActionRequest::AuthForget { label } => {
                let loaded = crate::load_config(cli).map_err(err)?;
                crate::require_valid(&loaded).map_err(err)?;
                rustysec_tools::auth::AuthVault::new(&loaded.paths.data_dir).forget(&label)?;
                Ok(ActionOutcome {
                    notice: format!("auth profile '{label}' forgotten (material deleted)"),
                    refresh: Some(Screen::Auth),
                    session_id: None,
                })
            }
            ActionRequest::IntentApprove { id } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                let row = store
                    .approve_intent(&id)
                    .map_err(|e| err(phase6_cli::storage_err(e)))?;
                Ok(ActionOutcome {
                    notice: format!(
                        "intent {} approved (queue state only; intrusive tool calls still approve-each at the gate)",
                        row.id
                    ),
                    refresh: Some(Screen::Engagement),
                    session_id: None,
                })
            }
            ActionRequest::IntentSkip { id } => {
                let (_l, store) = phase6_cli::open_store(cli).map_err(err)?;
                let row = store
                    .skip_intent(&id)
                    .map_err(|e| err(phase6_cli::storage_err(e)))?;
                Ok(ActionOutcome {
                    notice: format!("intent {} skipped", row.id),
                    refresh: Some(Screen::Engagement),
                    session_id: None,
                })
            }
            ActionRequest::ReportExport {
                report_type,
                format,
                out,
            } => Ok(ActionOutcome {
                notice: crate::phase8_cli::report_export(cli, &report_type, &format, &out)
                    .map_err(err)?,
                refresh: Some(Screen::Report),
                session_id: None,
            }),
        }
    }
}

fn run_submit(
    cli: &Cli,
    state: &Arc<Mutex<BackendState>>,
    cancel: &CancelToken,
    gate_cancel: &Arc<Mutex<Option<Arc<AtomicBool>>>>,
    request: SubmitRequest,
    sink: &EventBridge,
    approvals: &ApprovalBridge,
) -> Result<(), String> {
    let (profile, prompt, guided) = match &request {
        SubmitRequest::Chat(prompt) => (Profile::Chat, prompt.clone(), None),
        SubmitRequest::GuidedScan {
            target,
            tools,
            auth,
        } => {
            let (prompt, guided) = guided_scan_plan_auth(cli, target, tools, true, auth.as_deref())
                .map_err(|e| format!("{} (exit {})", e.message, e.code))?;
            (Profile::Scan(auth.clone()), prompt, Some(guided))
        }
        SubmitRequest::GuidedAudit { path, tools } => {
            for tool in tools {
                if !matches!(
                    tool.as_str(),
                    "gitleaks_scan" | "semgrep_scan" | "trivy_scan"
                ) {
                    return Err(format!(
                        "unknown local scanner tool '{tool}' (gitleaks_scan|semgrep_scan|trivy_scan) (exit 2)"
                    ));
                }
            }
            let (prompt, guided) = guided_audit_plan(path, tools, None);
            (
                Profile::Audit(path.clone()),
                prompt.unwrap_or_else(|| crate::DEFAULT_AUDIT_PROMPT.to_string()),
                Some(guided),
            )
        }
    };

    let mut state = state.lock().unwrap();
    let need_prepare = state.ctx.is_none()
        || state.profile.as_ref() != Some(&profile)
        || state
            .pending_session
            .as_ref()
            .is_some_and(|id| state.ctx.as_ref().is_none_or(|ctx| &ctx.session_id != id));
    if need_prepare {
        if let Some(ctx) = state.ctx.take() {
            finish_chat_session(&ctx, &Ok(0));
        }
        let session = state
            .pending_session
            .clone()
            .or_else(|| state.current_session.clone());
        let mut options = ChatOptions {
            session,
            skills_compat_dirs: cli.skills_compat_dirs.clone(),
            ..Default::default()
        };
        match &profile {
            Profile::Chat => {}
            Profile::Scan(auth) => {
                options.require_scope = true;
                options.auth_profile = auth.clone();
                if cli.mode.is_none() {
                    options.mode_override = Some(Mode::BugBounty);
                }
            }
            Profile::Audit(path) => {
                options.audit_path = Some(path.clone());
                if cli.mode.is_none() {
                    options.mode_override = Some(Mode::Audit);
                }
            }
        }
        let track = Arc::new(Mutex::new(UsageTrack::default()));
        let hooks = UiHooks {
            on_event: {
                let sink = sink.clone();
                let approvals = approvals.clone();
                let track = track.clone();
                Arc::new(move |event: &AgentEvent| map_event(event, &sink, &approvals, &track))
            },
            approval: Some(Box::new(approvals.handler())),
            cancel: cancel.clone(),
        };
        // Provider construction happens here, on submit only.
        let ctx = prepare_chat(cli, &options, Some(&prompt), Some(hooks))
            .map_err(|e| format!("{} (exit {})", e.message, e.code))?;
        let prior = ctx
            .store
            .lock()
            .unwrap()
            .session_totals(&ctx.session_id)
            .map(|t| t.input_tokens + t.output_tokens)
            .unwrap_or(0);
        {
            let mut track = track.lock().unwrap();
            track.session_prior = prior;
            track.task_limit = ctx.budget_limits.task;
        }
        approvals.set_budget_remaining(Some(ctx.budget_limits.task));
        if let Some(gate) = &ctx.gate {
            *gate_cancel.lock().unwrap() = Some(gate.cancel.clone());
        }
        state.current_session = Some(ctx.session_id.clone());
        state.pending_session = None;
        state.profile = Some(profile);
        state.track = Some(track);
        state.ctx = Some(ctx);
    }
    // Reset per-task usage tracking (session prior from storage).
    if let Some(track) = &state.track {
        let prior = state
            .ctx
            .as_ref()
            .map(|ctx| {
                ctx.store
                    .lock()
                    .unwrap()
                    .session_totals(&ctx.session_id)
                    .map(|t| t.input_tokens + t.output_tokens)
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        let mut track = track.lock().unwrap();
        track.task_used = 0;
        track.session_prior = prior;
        if let Some(ctx) = &state.ctx {
            track.task_limit = ctx.budget_limits.task;
        }
    }
    let ctx = state.ctx.as_mut().expect("prepared above");
    if let Some(gate) = &mut ctx.gate {
        gate.cancel.store(false, Ordering::Relaxed);
    }
    ctx.next_guided = guided;
    sink.send(AgentUiEvent::Started {
        session_id: ctx.session_id.clone(),
        notice: format!(
            "[session {} · mode={} autonomy={} model={} tools={} · {}]",
            ctx.session_id,
            ctx.mode,
            ctx.autonomy,
            ctx.model,
            if ctx.tools_enabled { "on" } else { "off" },
            ctx.scope_summary
        ),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start async runtime: {e}"))?;
    let exit = if ctx.tools_enabled {
        run_agent_task(cli, ctx, &runtime, &prompt)
            .map_err(|e| format!("{} (exit {})", e.message, e.code))?
    } else {
        let mut history = std::mem::take(&mut ctx.plain_history);
        let result = plain_turn(cli, ctx, &runtime, &mut history, &prompt);
        ctx.plain_history = history;
        match result {
            Ok(outcome) => {
                if outcome.budget_exceeded {
                    4
                } else {
                    0
                }
            }
            Err(e) if e.code == 130 => 130,
            Err(e) => return Err(format!("{} (exit {})", e.message, e.code)),
        }
    };
    let (session_used, task_used) = {
        let store = ctx.store.lock().unwrap();
        let totals = store.session_totals(&ctx.session_id).unwrap_or_default();
        let task_used = store
            .usage_rows(Some(&ctx.session_id))
            .map(|rows| {
                rows.iter()
                    .filter(|r| r.task_id == ctx.task_id)
                    .map(|r| r.input_tokens + r.output_tokens)
                    .sum()
            })
            .unwrap_or(0);
        (totals.input_tokens + totals.output_tokens, task_used)
    };
    sink.send(AgentUiEvent::Finished {
        summary: ctx.last_summary.clone(),
        termination: if ctx.last_termination.is_empty() {
            "completed".to_string()
        } else {
            ctx.last_termination.clone()
        },
        exit_code: exit,
        session_id: ctx.session_id.clone(),
        task_used,
        session_used,
        tool_calls: ctx.last_tool_calls,
        blocked_calls: ctx.last_blocked_calls,
        cache_hits: ctx.last_cache_hits,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::io::{Read as IoRead, Write as IoWrite};
    use std::time::Duration;

    fn sse_final(text: &str) -> String {
        format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{text}\"}},\"finish_reason\":\"stop\"}}]}}\n\n\
             data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":120,\"completion_tokens\":30}}}}\n\n\
             data: [DONE]\n\n"
        )
    }

    fn mock_provider(responses: Vec<String>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for body in responses {
                let Ok((mut socket, _)) = listener.accept() else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut content_length = 0usize;
                loop {
                    let n = socket.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    let text = String::from_utf8_lossy(&buf);
                    if let Some(pos) = text.find("\r\n\r\n") {
                        for line in text[..pos].lines() {
                            if let Some(v) =
                                line.to_ascii_lowercase().strip_prefix("content-length:")
                            {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                        if buf.len() >= pos + 4 + content_length {
                            break;
                        }
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes());
                let _ = socket.flush();
            }
        });
        format!("http://{addr}/v1")
    }

    fn write_config(dir: &std::path::Path, base_url: &str, key_env: &str) -> std::path::PathBuf {
        let cfg = dir.join("config.toml");
        std::fs::write(
            &cfg,
            format!(
                "[provider]\nbase_url = \"{base_url}\"\napi_key_env = \"{key_env}\"\n\
                 [models]\ncheap = \"mock-cheap\"\nstandard = \"mock-standard\"\nstrong = \"mock-strong\"\n\
                 [models.pricing]\nstandard_input = 1.0\nstandard_output = 2.0\ncheap_input = 0.5\ncheap_output = 1.0\n\
                 [agent]\nmode = \"audit\"\nautonomy = \"assisted\"\n\
                 [storage]\ndata_dir = \"{}\"\n\
                 [paths]\ninstructions_dir = \"{}\"\n",
                dir.join("data").display(),
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../instructions")
                    .canonicalize()
                    .unwrap()
                    .display()
            ),
        )
        .unwrap();
        cfg
    }

    fn usage_totals(db: &std::path::Path) -> (u64, u64, u64) {
        let store = rustysec_storage::Store::open(db).unwrap();
        let rows = store.usage_rows(None).unwrap();
        (
            rows.len() as u64,
            rows.iter().map(|r| r.input_tokens).sum(),
            rows.iter().map(|r| r.output_tokens).sum(),
        )
    }

    /// Usage parity (§11): same scripted mock task via CLI `chat`
    /// and via the TUI backend records identical usage.
    #[test]
    fn usage_parity_mock_cli_vs_tui_backend() {
        // SAFETY: unique env names for this test; no other test in
        // this binary reads them.
        unsafe {
            std::env::set_var("RUSTYSEC_TUI_PARITY_KEY", "synthetic-key-0000");
        }
        let script = || vec![sse_final("Parity answer.")];

        // CLI path.
        let cli_dir = tempfile::tempdir().unwrap();
        let cli_url = mock_provider(script());
        let cli_cfg = write_config(cli_dir.path(), &cli_url, "RUSTYSEC_TUI_PARITY_KEY");
        let cli = Cli::try_parse_from([
            "rustysec",
            "--config",
            cli_cfg.to_str().unwrap(),
            "chat",
            "hello parity",
        ])
        .unwrap();
        let exit = crate::chat_command(
            &cli,
            &["hello".to_string(), "parity".to_string()],
            &ChatOptions::default(),
        )
        .unwrap_or_else(|e| panic!("cli chat failed: {} (exit {})", e.message, e.code));
        assert_eq!(exit, 0);
        let cli_usage = usage_totals(&cli_dir.path().join("data/rustysec.db"));

        // TUI backend path, same script/config shape.
        let tui_dir = tempfile::tempdir().unwrap();
        let tui_url = mock_provider(script());
        let tui_cfg = write_config(tui_dir.path(), &tui_url, "RUSTYSEC_TUI_PARITY_KEY");
        let cli = Cli::try_parse_from(["rustysec", "--config", tui_cfg.to_str().unwrap(), "tui"])
            .unwrap();
        let mut backend = CliBackend::new(cli.for_tui_backend());
        let (sink, rx) = EventBridge::channel();
        let (approvals, _approval_rx, _control_rx) = ApprovalBridge::channel(0);
        backend
            .submit(SubmitRequest::Chat("hello parity".into()), sink, approvals)
            .unwrap();
        let mut finished = None;
        while let Ok(event) = rx.recv_timeout(Duration::from_secs(30)) {
            match event {
                AgentUiEvent::Finished {
                    exit_code,
                    task_used,
                    ..
                } => {
                    finished = Some((exit_code, task_used));
                    break;
                }
                AgentUiEvent::Failed(message) => panic!("backend failed: {message}"),
                _ => {}
            }
        }
        let (exit, task_used) = finished.expect("finished event");
        assert_eq!(exit, 0);
        let tui_usage = usage_totals(&tui_dir.path().join("data/rustysec.db"));
        assert_eq!(cli_usage, tui_usage, "identical recorded usage");
        assert_eq!(task_used, cli_usage.1 + cli_usage.2);
        backend.shutdown();
    }

    #[test]
    fn submit_without_key_is_clean_error_zero_tokens() {
        let dir = tempfile::tempdir().unwrap();
        // api_key_env names a variable that is not set.
        let cfg = write_config(
            dir.path(),
            "http://127.0.0.1:9/v1",
            "RUSTYSEC_TUI_MISSING_KEY_XYZ",
        );
        let cli =
            Cli::try_parse_from(["rustysec", "--config", cfg.to_str().unwrap(), "tui"]).unwrap();
        let mut backend = CliBackend::new(cli.for_tui_backend());
        let (sink, rx) = EventBridge::channel();
        let (approvals, _a, _c) = ApprovalBridge::channel(0);
        backend
            .submit(SubmitRequest::Chat("hello".into()), sink, approvals)
            .unwrap();
        match rx.recv_timeout(Duration::from_secs(30)).unwrap() {
            AgentUiEvent::Failed(message) => {
                assert!(message.contains("no API key"), "{message}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        // No usage recorded (db may not even exist yet).
        let db = dir.path().join("data/rustysec.db");
        if db.exists() {
            assert_eq!(usage_totals(&db), (0, 0, 0));
        }
    }

    #[test]
    fn actions_via_existing_core_apis() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = write_config(
            dir.path(),
            "http://127.0.0.1:9/v1",
            "RUSTYSEC_TUI_MISSING_KEY_XYZ",
        );
        // Seed session + finding directly in storage.
        let db = dir.path().join("data/rustysec.db");
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        let (session_id, finding_id) = {
            let store = rustysec_storage::Store::open(&db).unwrap();
            store
                .create_session("sess_act", "audit", "assisted")
                .unwrap();
            let (row, _) = store
                .upsert_finding(&rustysec_storage::FindingInput {
                    source_class: "manual".into(),
                    title: "fixture finding".into(),
                    severity: "high".into(),
                    confidence: "high".into(),
                    status: "candidate".into(),
                    asset: "example.com".into(),
                    detail_json: "{\"schema_version\":\"finding/v1\"}".into(),
                    ..Default::default()
                })
                .unwrap();
            ("sess_act".to_string(), row.id)
        };
        let cli =
            Cli::try_parse_from(["rustysec", "--config", cfg.to_str().unwrap(), "tui"]).unwrap();
        let mut backend = CliBackend::new(cli.for_tui_backend());

        let out = backend
            .action(ActionRequest::SessionRename {
                id: session_id.clone(),
                title: "renamed".into(),
            })
            .unwrap();
        assert!(out.notice.contains("renamed"), "{}", out.notice);
        let out = backend
            .action(ActionRequest::SessionArchive {
                id: session_id.clone(),
                archived: true,
            })
            .unwrap();
        assert!(out.notice.contains("archived"), "{}", out.notice);
        // Resume pre-check (archived reactivates on submit).
        let out = backend
            .action(ActionRequest::SessionResume {
                id: session_id.clone(),
            })
            .unwrap();
        assert_eq!(out.session_id.as_deref(), Some(session_id.as_str()));
        // Finding status: storage rules surfaced (validated needs
        // bound proof, DH-10 — bare evidence does not promote).
        let err = backend
            .action(ActionRequest::FindingStatus {
                id: finding_id.clone(),
                status: "validated".into(),
                evidence: Some("ev_fixture".into()),
                notes: None,
            })
            .unwrap_err();
        assert!(err.contains("proof"), "{err}");
        {
            let store = rustysec_storage::Store::open(&db).unwrap();
            store
                .add_proof(
                    &finding_id,
                    None,
                    None,
                    None,
                    Some("ev_fixture"),
                    None,
                    "validation",
                )
                .unwrap();
        }
        let out = backend
            .action(ActionRequest::FindingStatus {
                id: finding_id.clone(),
                status: "validated".into(),
                evidence: Some("ev_fixture".into()),
                notes: None,
            })
            .unwrap();
        assert!(out.notice.contains("status=validated"), "{}", out.notice);
        // Exports write 0600 files + audit events.
        let bundle = dir.path().join("bundle.json");
        backend
            .action(ActionRequest::SessionExport {
                id: session_id.clone(),
                out: bundle.clone(),
            })
            .unwrap();
        assert!(bundle.exists());
        let report = dir.path().join("report.md");
        let out = backend
            .action(ActionRequest::ReportExport {
                report_type: "findings".into(),
                format: "md".into(),
                out: report.clone(),
            })
            .unwrap();
        assert!(out.notice.contains("0600"), "{}", out.notice);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&report).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Overwrite refused like CLI without --force.
        assert!(
            backend
                .action(ActionRequest::ReportExport {
                    report_type: "findings".into(),
                    format: "md".into(),
                    out: report.clone(),
                })
                .is_err()
        );
        let store = rustysec_storage::Store::open(&db).unwrap();
        let types = store.audit_event_types(&session_id).unwrap();
        assert!(types.iter().any(|t| t == "session_renamed"), "{types:?}");
        assert!(types.iter().any(|t| t == "session_exported"), "{types:?}");
    }
}
