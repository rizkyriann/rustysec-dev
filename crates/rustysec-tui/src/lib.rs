//! RustySec terminal UI (Phase 9, FR-CLI-4; plan D9-1..D9-16).
//!
//! Crate + `rustysec tui` entry, terminal lifecycle, pure App state
//! machine, screens (Dashboard/Usage, live Agent, Sessions,
//! Findings, Tools doctor, Scope viewer + matcher test, Report
//! preview/export), help overlay, and the approval modal with its
//! safety rules (Phase 9 parts 1+2).
//!
//! The live agent screen, approval bridge, and actions run through
//! a CLI-owned [`Backend`] over the same core APIs the CLI uses.
//! The TUI is a renderer, not a second core: no policy logic, no
//! provider construction or calls while browsing (zero tokens).

pub mod app;
pub mod bridge;
pub mod data;
pub mod keys;
pub mod render;
pub mod sanitize;
pub mod theme;

pub use app::{
    ActionRequest, App, ApprovalPrompt, ConfirmPrompt, Effect, Form, FormKind, Header, Screen,
    UiEvent, update,
};
pub use bridge::{
    ActionOutcome, AgentUiEvent, ApprovalBridge, Backend, BridgeControl, EventBridge, NoBackend,
    SubmitRequest, TuiApprovalHandler, coalesce,
};
pub use data::{DataPatch, Loader, Snapshot};
pub use keys::Keymap;
pub use theme::{Theme, ThemeKind};

use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use rustysec_core::Config;
use rustysec_tools::external::ExternalSettings;
use rustysec_tools::scope::NetworkScope;
use std::io::{IsTerminal, Stdout, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Everything the CLI resolves before handing over: validated
/// config, parsed scope, budget/model header facts from global
/// flags. The TUI never re-derives policy from raw flags.
pub struct TuiOptions {
    pub config: Config,
    pub db_path: PathBuf,
    pub external: ExternalSettings,
    pub scope: Option<NetworkScope>,
    pub scope_source: Option<String>,
    pub header: Header,
    pub report_type: String,
    pub report_format: String,
    /// CLI-owned live backend (agent tasks + actions). Constructed
    /// without a provider; provider construction happens on submit.
    pub backend: Box<dyn Backend>,
}

/// No-TTY discipline (D9-10): stdin and stdout must both be TTYs.
/// Pure so the exit-2 path is unit-testable without a terminal.
pub fn check_tty(stdin_is_tty: bool, stdout_is_tty: bool) -> Result<(), String> {
    if stdin_is_tty && stdout_is_tty {
        Ok(())
    } else {
        Err(
            "rustysec tui requires an interactive terminal (stdin and stdout must be TTYs); \
             use the CLI instead: usage, chat, session list, findings list, tools doctor, report"
                .to_string(),
        )
    }
}

static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);
static MOUSE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Restore the terminal: mouse/paste off, leave alternate screen,
/// raw mode off, cursor shown. Idempotent; safe from panic hook,
/// signal path, error return, and normal exit (§9.3).
pub fn restore_terminal() {
    if !TERMINAL_ACTIVE.swap(false, Ordering::SeqCst) {
        return;
    }
    let mut stdout = std::io::stdout();
    if MOUSE_ACTIVE.swap(false, Ordering::SeqCst) {
        let _ = execute!(stdout, DisableMouseCapture);
    }
    let _ = execute!(stdout, DisableBracketedPaste, LeaveAlternateScreen);
    let _ = disable_raw_mode();
    let _ = execute!(stdout, crossterm::cursor::Show);
    let _ = stdout.flush();
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

fn install_panic_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let original = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal();
            original(info);
        }));
    });
}

fn enter_terminal(mouse: bool) -> Result<Terminal<CrosstermBackend<Stdout>>, String> {
    install_panic_hook();
    enable_raw_mode().map_err(|e| {
        format!(
            "cannot enable raw terminal mode ({e}); use the CLI instead: usage, chat, session list, findings list, tools doctor, report"
        )
    })?;
    TERMINAL_ACTIVE.store(true, Ordering::SeqCst);
    let mut stdout = std::io::stdout();
    let mut setup = || -> std::io::Result<()> {
        execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
        if mouse {
            execute!(stdout, EnableMouseCapture)?;
            MOUSE_ACTIVE.store(true, Ordering::SeqCst);
        }
        Ok(())
    };
    if let Err(e) = setup() {
        restore_terminal();
        return Err(format!("cannot initialize terminal ({e})"));
    }
    Terminal::new(CrosstermBackend::new(stdout))
        .map_err(|e| format!("cannot initialize terminal ({e})"))
}

/// Run the TUI until quit. Returns the process exit code (0 on
/// normal quit; usage problems are `Err` for the CLI to map to 2).
pub fn run(options: TuiOptions) -> Result<u8, String> {
    check_tty(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    )?;
    let started = Instant::now();
    let theme = Theme::new(ThemeKind::from_env(&options.config.tui.theme));
    let keymap = Keymap::from_config(&options.config.tui.keys);
    let loader = Loader {
        config: options.config.clone(),
        db_path: options.db_path.clone(),
        external: options.external.clone(),
        scope: options.scope.clone(),
        scope_source: options.scope_source.clone(),
        mode: options.header.mode.clone(),
    };
    let snapshot = loader.load_initial(&options.report_type, &options.report_format);
    let mut app = App::new(
        options.header.clone(),
        theme,
        keymap,
        options.config.tui.mouse,
        options.config.tui.approval_timeout_secs,
        options.config.tui.scrollback_lines as usize,
        options.report_type.clone(),
        options.report_format.clone(),
        snapshot,
    );
    if let Ok((w, h)) = crossterm::terminal::size() {
        app.size = (w, h);
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start async runtime ({e})"))?;
    let mut backend = options.backend;
    let result = runtime.block_on(event_loop(
        &mut app,
        &loader,
        &mut *backend,
        options.config.tui.mouse,
        options.config.tui.approval_timeout_secs,
        started,
    ));
    backend.shutdown();
    restore_terminal();
    if std::env::var_os("RUSTYSEC_TUI_TIMING").is_some() {
        // Measurement aid only (D9-13); printed after restore.
        if let Ok(ms) = result.1 {
            eprintln!("rustysec tui: first frame in {ms} ms");
        }
    }
    result.0
}

/// Returns (exit result, first-frame milliseconds).
async fn event_loop(
    app: &mut App,
    loader: &Loader,
    backend: &mut dyn Backend,
    mouse: bool,
    approval_timeout_secs: u64,
    started: Instant,
) -> (Result<u8, String>, Result<u128, ()>) {
    let mut terminal = match enter_terminal(mouse) {
        Ok(t) => t,
        Err(e) => return (Err(e), Err(())),
    };
    let _guard = TerminalGuard;
    let mut first_frame_ms = Err(());
    let draw =
        |terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &App| -> Result<(), String> {
            terminal
                .draw(|frame| render::draw(frame, app))
                .map(|_| ())
                .map_err(|e| format!("terminal draw failed ({e})"))
        };
    if let Err(e) = draw(&mut terminal, app) {
        return (Err(e), first_frame_ms);
    }
    first_frame_ms = Ok(started.elapsed().as_millis());

    // Input on a detached reader thread (a spawn_blocking reader
    // hung process exit after quit — found by PTY smoke in part 1).
    // Agent events + approval requests arrive over bounded std
    // channels, forwarded by detached threads into Tokio mpsc so
    // the UI task select!s on everything with no tick timer (D9-11).
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Event>();
    std::thread::spawn(move || {
        while let Ok(event) = crossterm::event::read() {
            if tx.send(event).is_err() {
                break;
            }
        }
    });
    let (event_bridge, agent_rx) = EventBridge::channel();
    let (agent_tx, mut agent_events) = tokio::sync::mpsc::unbounded_channel::<Vec<AgentUiEvent>>();
    std::thread::spawn(move || {
        while let Ok(first) = agent_rx.recv() {
            // Drain + coalesce deltas before waking the UI: bounded
            // redraw rate during streaming (§5.3), nothing dropped.
            let mut batch = vec![first];
            while batch.len() < 512 {
                match agent_rx.try_recv() {
                    Ok(event) => batch.push(event),
                    Err(_) => break,
                }
            }
            if agent_tx.send(coalesce(batch)).is_err() {
                break;
            }
        }
    });
    let (approval_bridge, approval_rx, control_rx) = ApprovalBridge::channel(approval_timeout_secs);
    let (approval_tx, mut approval_msgs) =
        tokio::sync::mpsc::unbounded_channel::<bridge::ApprovalBridgeMsg>();
    std::thread::spawn(move || {
        while let Ok(msg) = approval_rx.recv() {
            if approval_tx.send(msg).is_err() {
                break;
            }
        }
    });
    let (control_tx, mut control_msgs) = tokio::sync::mpsc::unbounded_channel::<BridgeControl>();
    std::thread::spawn(move || {
        while let Ok(msg) = control_rx.recv() {
            if control_tx.send(msg).is_err() {
                break;
            }
        }
    });
    // Pending approval replies by prompt id.
    let mut approval_replies: std::collections::HashMap<
        u64,
        std::sync::mpsc::Sender<rustysec_tools::policy::ApprovalDecision>,
    > = std::collections::HashMap::new();

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();

    let now_ms = |started: Instant| started.elapsed().as_millis() as u64;
    loop {
        // Collect one UI event, or a whole agent batch.
        let mut ui_events: Vec<UiEvent> = Vec::new();
        tokio::select! {
            biased;
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => ui_events.push(UiEvent::Signal(now_ms(started))),
            _ = async {
                match sigint.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => ui_events.push(UiEvent::Signal(now_ms(started))),
            maybe = approval_msgs.recv() => if let Some(msg) = maybe {
                approval_replies.insert(msg.prompt.id, msg.reply);
                ui_events.push(UiEvent::Approval(msg.prompt, now_ms(started)));
            },
            maybe = control_msgs.recv() => match maybe {
                Some(BridgeControl::ApprovalTimeout(id)) => {
                    ui_events.push(UiEvent::ApprovalTimeout(id, now_ms(started)));
                }
                None => {}
            },
            maybe = agent_events.recv() => if let Some(batch) = maybe {
                for event in batch {
                    ui_events.push(UiEvent::Agent(event));
                }
            },
            maybe = rx.recv() => match maybe {
                Some(Event::Key(key)) => ui_events.push(UiEvent::Key(key, now_ms(started))),
                Some(Event::Paste(text)) => ui_events.push(UiEvent::Paste(text, now_ms(started))),
                Some(Event::Mouse(mouse)) => ui_events.push(UiEvent::Mouse(mouse, now_ms(started))),
                Some(Event::Resize(w, h)) => ui_events.push(UiEvent::Resize(w, h)),
                Some(_) => continue,
                None => break,
            },
        }
        let mut effects = Vec::new();
        for event in ui_events {
            effects.extend(app.update(event));
        }
        // Execute effects; results fold back through update.
        let mut rounds = 0;
        while !effects.is_empty() && rounds < 8 {
            rounds += 1;
            let mut next = Vec::new();
            for effect in effects {
                match effect {
                    Effect::Quit => {}
                    Effect::Refresh(screen) => {
                        let patch = refresh_patch(loader, app, screen);
                        next.extend(app.update(UiEvent::Data(patch)));
                    }
                    Effect::LoadSessionDetail(id) => {
                        let patch = match loader.load_session_detail(&id) {
                            Ok(detail) => DataPatch::SessionDetail(detail),
                            Err(e) => DataPatch::Error(e),
                        };
                        next.extend(app.update(UiEvent::Data(patch)));
                    }
                    Effect::Submit(request) => {
                        if let Err(e) =
                            backend.submit(request, event_bridge.clone(), approval_bridge.clone())
                        {
                            // Clean error in scrollback (e.g. no API
                            // key): no task running, zero tokens.
                            next.extend(app.update(UiEvent::Agent(AgentUiEvent::Failed(e))));
                        }
                    }
                    Effect::CancelTask => backend.cancel(),
                    Effect::LoadEngagement(name) => {
                        let patch = match loader.load_engagement(name.as_deref()) {
                            Ok(data) => DataPatch::Engagement(Box::new(data)),
                            Err(e) => DataPatch::Error(e),
                        };
                        next.extend(app.update(UiEvent::Data(patch)));
                    }
                    Effect::Action(action) => {
                        let event = match backend.action(action) {
                            Ok(outcome) => UiEvent::ActionDone {
                                notice: outcome.notice,
                                refresh: outcome.refresh,
                                session_id: outcome.session_id,
                                is_error: false,
                            },
                            Err(e) => UiEvent::ActionDone {
                                notice: e,
                                refresh: None,
                                session_id: None,
                                is_error: true,
                            },
                        };
                        next.extend(app.update(event));
                    }
                    Effect::ApprovalDecision { id, decision } => {
                        if let Some(reply) = approval_replies.remove(&id) {
                            // Late decision after timeout: receiver
                            // dropped, send fails, discarded.
                            let _ = reply.send(decision);
                        }
                    }
                }
            }
            effects = next;
        }
        if app.should_quit {
            break;
        }
        if let Err(e) = draw(&mut terminal, app) {
            return (Err(e), first_frame_ms);
        }
    }
    (Ok(0), first_frame_ms)
}

fn refresh_patch(loader: &Loader, app: &App, screen: Screen) -> DataPatch {
    match screen {
        Screen::Dashboard => match loader.load_dashboard() {
            Ok(d) => DataPatch::Dashboard(d),
            Err(e) => DataPatch::Error(e),
        },
        Screen::Sessions => match loader.load_sessions() {
            Ok(s) => DataPatch::Sessions(s),
            Err(e) => DataPatch::Error(e),
        },
        Screen::Findings => match loader.load_findings_bundle() {
            Ok(f) => DataPatch::Findings(f),
            Err(e) => DataPatch::Error(e),
        },
        Screen::Tools => DataPatch::Tools(loader.load_tools()),
        Screen::Engagement => match loader.load_engagement(app.engagement.selected.as_deref()) {
            Ok(data) => DataPatch::Engagement(Box::new(data)),
            Err(e) => DataPatch::Error(e),
        },
        Screen::Auth => DataPatch::Auth(loader.load_auth_profiles()),
        Screen::Report => match loader.load_report(&app.report_type, &app.report_format) {
            Ok(r) => DataPatch::Report(r),
            Err(e) => DataPatch::Error(e),
        },
        Screen::Agent => DataPatch::Dashboard(loader.load_dashboard().unwrap_or_default()),
        Screen::Scope => {
            // Scope file is operator-authored; reload is a no-op
            // (restart to pick up edits, like config).
            DataPatch::Notice(
                "scope is read at startup; restart to pick up scope file edits".to_string(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_tty_is_usage_error_with_cli_pointer() {
        assert!(check_tty(true, true).is_ok());
        for (stdin, stdout) in [(false, true), (true, false), (false, false)] {
            let err = check_tty(stdin, stdout).unwrap_err();
            assert!(err.contains("TTY"), "{err}");
            assert!(err.contains("session list"), "{err}");
        }
    }
}
