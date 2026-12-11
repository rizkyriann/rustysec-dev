//! Phase 9 tests (parts 1+2) (plan §12): TestBackend snapshots per
//! screen at 80x24 and 200x60 (mono), pure state transitions,
//! approval safety (release-blocking), hostile-text fixtures,
//! small-terminal collapse, and loader read models over a temp DB.
//! No PTY, network, API key, or scanner binaries required.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use rustysec_core::{Config, RiskClass};
use rustysec_storage::{FindingInput, FindingRow, SessionRow, Store, UsageRow};
use rustysec_tools::external::ExternalSettings;
use rustysec_tools::policy::{ApprovalDecision, ApprovalRequest};
use rustysec_tools::scope::{NetworkScope, ScopeVerdict};
use rustysec_tui::app::{ApprovalChoice, ApprovalPrompt, Effect, Header, Screen, UiEvent};
use rustysec_tui::data::{DashboardData, Loader, ReportPreview, ScopeData, Snapshot, ToolRow};
use rustysec_tui::render::render_to_string;
use rustysec_tui::{App, Keymap, Theme, ThemeKind};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn session(id: &str, title: &str) -> SessionRow {
    SessionRow {
        id: id.to_string(),
        created_at: "2026-12-10T00:00:00Z".to_string(),
        updated_at: "2026-12-10T01:00:00Z".to_string(),
        mode: "audit".to_string(),
        autonomy: "assisted".to_string(),
        status: "completed".to_string(),
        scope_hash: Some("abc123".to_string()),
        project_id: None,
        title: Some(title.to_string()),
        transcript_mode: "summary".to_string(),
        archived: false,
        task_count: 2,
        findings_count: 1,
        input_tokens: 1000,
        output_tokens: 200,
    }
}

fn finding(id: &str, title: &str, severity: &str) -> FindingRow {
    FindingRow {
        id: id.to_string(),
        fingerprint: "fp".to_string(),
        fingerprint_version: "1".to_string(),
        project_id: None,
        source_class: "gitleaks".to_string(),
        rule_id: Some("generic-api-key".to_string()),
        title: title.to_string(),
        severity: severity.to_string(),
        confidence: "high".to_string(),
        status: "unverified".to_string(),
        asset: "example.com/config.txt".to_string(),
        cvss_vector: None,
        cvss_score: None,
        detail_json: "{\"impact\":\"synthetic\"}".to_string(),
        first_seen_at: "2026-12-10T00:00:00Z".to_string(),
        last_seen_at: "2026-12-10T01:00:00Z".to_string(),
        seen_count: 3,
        regressed_at: None,
        created_at: "2026-12-10T00:00:00Z".to_string(),
        updated_at: "2026-12-10T01:00:00Z".to_string(),
        evidence_ids: vec!["ev_1".to_string()],
    }
}

fn fixture_app() -> App {
    let scope = NetworkScope::parse(
        "name = \"lab\"\nallowlist = [\"example.com\", \"*.lab.example.com\"]\nexclusions = [\"admin.lab.example.com\"]\nrate_limit_per_target_per_minute = 30\n",
    )
    .unwrap();
    let snapshot = Snapshot {
        dashboard: DashboardData {
            latest_session_id: Some("sess_1".to_string()),
            latest_session_used: 1200,
            latest_task_id: Some("task_1".to_string()),
            latest_task_used: 1200,
            all_time_calls: 10,
            all_time_input: 50_000,
            all_time_output: 5_000,
            all_time_cached: 4_096,
            all_time_cost_usd: 0.01,
            by_phase: vec![("analysis".to_string(), 1200, 10)],
            cache_entries: 3,
            cache_hits: 2,
            cache_bytes: 1024,
            recent_sessions: vec![session("sess_1", "fixture audit")],
            db_present: true,
        },
        sessions: vec![
            session("sess_1", "fixture audit"),
            session("sess_2", "second"),
        ],
        findings: vec![
            finding("find_1", "Hardcoded secret pattern", "high"),
            finding("find_2", "Missing header", "low"),
        ],
        tools: Some(vec![ToolRow {
            tool: "gitleaks_scan".to_string(),
            binary: "gitleaks".to_string(),
            risk_class: "read-only".to_string(),
            cache_class: "local-content".to_string(),
            availability: "missing".to_string(),
            available: false,
            install_hint: "install gitleaks yourself".to_string(),
        }]),
        scope: Some(ScopeData {
            name: scope.name.clone(),
            source: Some("scope.toml".to_string()),
            allowlist: scope.allowlist_raw().to_vec(),
            exclusions: scope.exclusions_raw().to_vec(),
            allowed_risk_classes: vec![],
            rate_limit_per_target_per_minute: scope.rate_limit_per_target_per_minute,
            hash: scope.hash.clone(),
            scope,
        }),
        report: ReportPreview {
            report_type: "findings".to_string(),
            format: "md".to_string(),
            text: "# RustySec Report\n\n## Findings\n\n- HIGH unverified\n".to_string(),
            size_bytes: 48,
            findings_total: 2,
            truncated: false,
            total_matching: 2,
            completeness_errors: vec![],
            completeness_warnings: vec![],
            redaction_gate: None,
        },
        ..Default::default()
    };
    App::new(
        Header {
            mode: "audit".to_string(),
            autonomy: "assisted".to_string(),
            scope_label: "lab".to_string(),
            session_label: "latest".to_string(),
            model_label: "standard-model (standard)".to_string(),
            budget_task: 40_000,
            budget_session: 200_000,
            budget_phases: vec![("analysis".to_string(), 20_000)],
        },
        Theme::new(ThemeKind::Mono),
        Keymap::default(),
        false,
        0,
        2000,
        "findings".to_string(),
        "md".to_string(),
        snapshot,
    )
}

fn key(app: &mut App, code: KeyCode) -> Vec<Effect> {
    app.update(UiEvent::Key(
        KeyEvent::new(code, KeyModifiers::NONE),
        10_000,
    ))
}
fn key_at(app: &mut App, code: KeyCode, now_ms: u64) -> Vec<Effect> {
    app.update(UiEvent::Key(
        KeyEvent::new(code, KeyModifiers::NONE),
        now_ms,
    ))
}
fn ch(app: &mut App, c: char) -> Vec<Effect> {
    key(app, KeyCode::Char(c))
}
fn ch_at(app: &mut App, c: char, now_ms: u64) -> Vec<Effect> {
    key_at(app, KeyCode::Char(c), now_ms)
}

// ------------------------------------------------------------- snapshots

#[test]
fn snapshots_every_screen_80x24_and_200x60_mono() {
    let expect: [(Screen, &str); 7] = [
        (Screen::Dashboard, "latest session"),
        (Screen::Agent, "zero tokens"),
        (Screen::Sessions, "fixture audit"),
        (Screen::Findings, "HIGH"),
        (Screen::Tools, "gitleaks_scan"),
        (Screen::Scope, "Allowlist"),
        (Screen::Report, "redaction gate: clean"),
    ];
    for (screen, needle) in expect {
        let mut app = fixture_app();
        app.screen = screen;
        for (w, h) in [(80u16, 24u16), (200, 60)] {
            let text = render_to_string(&app, w, h);
            assert_eq!(text.lines().count(), h as usize, "{screen:?} {w}x{h}");
            assert!(
                text.lines().all(|l| l.chars().count() == w as usize),
                "{screen:?} {w}x{h} line widths"
            );
            assert!(text.contains("RustySec"), "{screen:?} header:\n{text}");
            assert!(text.contains("1 Dashboard"), "{screen:?} tabs:\n{text}");
            assert!(
                text.contains(needle),
                "{screen:?} missing {needle}:\n{text}"
            );
            assert!(!text.contains('\u{1b}'), "{screen:?} leaked ESC");
        }
    }
}

#[test]
fn dashboard_labels_latest_vs_all_time() {
    let app = fixture_app();
    let text = render_to_string(&app, 100, 30);
    assert!(text.contains("all-time (not vs caps)"), "{text}");
    assert!(text.contains("1200/40000"), "{text}");
    assert!(text.contains("severity:"), "{text}");
}

#[test]
fn hostile_text_is_sanitized_in_render() {
    let mut app = fixture_app();
    app.findings[0].title =
        "\x1b[31mFAKE\x1b[0m \x1b]8;;https://evil.example\x07link\x07 \u{202e}moc.elpmaxe\u{202c}"
            .to_string();
    app.findings[0].asset = "a".repeat(10_000);
    app.sessions[0].title = Some("\x1b[2Jcleared".to_string());
    app.screen = Screen::Findings;
    let text = render_to_string(&app, 80, 24);
    assert!(!text.contains('\u{1b}'), "ESC leaked:\n{text:?}");
    assert!(!text.contains('\u{202e}'), "bidi leaked");
    assert!(text.contains("FAKE"), "{text}");
    app.screen = Screen::Sessions;
    let text = render_to_string(&app, 80, 24);
    assert!(text.contains("cleared"), "{text}");
    assert!(!text.contains('\u{1b}'));
}

#[test]
fn small_terminal_collapse_and_too_small_notice() {
    let mut app = fixture_app();
    app.screen = Screen::Findings;
    app.detail_open = true;
    // <80x24 but >=60x15: single pane (detail replaces list).
    let text = render_to_string(&app, 70, 20);
    assert!(text.contains("Finding detail"), "{text}");
    // <60x15: too-small notice, no garbled overlap.
    let text = render_to_string(&app, 50, 10);
    assert!(text.contains("Terminal too small"), "{text}");
    assert!(text.contains("use the CLI"), "{text}");
}

#[test]
fn help_overlay_lists_fixed_approval_keys() {
    let mut app = fixture_app();
    ch(&mut app, '?');
    assert!(app.help_open);
    let text = render_to_string(&app, 100, 40);
    assert!(text.contains("Enter/Space never approve"), "{text}");
    key(&mut app, KeyCode::Esc);
    assert!(!app.help_open);
}

// ------------------------------------------------------------- transitions

#[test]
fn navigation_numbers_tab_and_quit() {
    let mut app = fixture_app();
    ch(&mut app, '3');
    assert_eq!(app.screen, Screen::Sessions);
    key(&mut app, KeyCode::Tab);
    assert_eq!(app.screen, Screen::Findings);
    key(&mut app, KeyCode::BackTab);
    assert_eq!(app.screen, Screen::Sessions);
    // Agent screen captures typing; Esc returns to navigation.
    ch(&mut app, '2');
    assert_eq!(app.screen, Screen::Agent);
    ch(&mut app, 'q');
    assert!(!app.should_quit, "q types into prompt");
    assert_eq!(app.agent_prompt, "q");
    key(&mut app, KeyCode::Esc);
    let effects = ch(&mut app, 'q');
    assert!(app.should_quit);
    assert_eq!(effects, vec![Effect::Quit]);
}

#[test]
fn list_movement_paging_filter_detail_refresh() {
    let mut app = fixture_app();
    ch(&mut app, '4'); // Findings
    ch(&mut app, 'j');
    assert_eq!(app.selected[Screen::Findings.index()], 1);
    ch(&mut app, 'G');
    assert_eq!(app.selected[Screen::Findings.index()], 1);
    ch(&mut app, 'g');
    assert_eq!(app.selected[Screen::Findings.index()], 0);
    key(&mut app, KeyCode::PageDown);
    assert_eq!(app.selected[Screen::Findings.index()], 1);
    key(&mut app, KeyCode::PageUp);
    assert_eq!(app.selected[Screen::Findings.index()], 0);
    // Filter narrows to the low finding.
    ch(&mut app, '/');
    for c in "header".chars() {
        ch(&mut app, c);
    }
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.filtered_findings().len(), 1);
    assert_eq!(app.selected_finding().unwrap().id, "find_2");
    key(&mut app, KeyCode::Esc); // clear filter
    assert_eq!(app.filtered_findings().len(), 2);
    // Detail toggle + Esc back.
    key(&mut app, KeyCode::Enter);
    assert!(app.detail_open);
    key(&mut app, KeyCode::Esc);
    assert!(!app.detail_open);
    // Refresh effect names the current screen.
    assert_eq!(ch(&mut app, 'r'), vec![Effect::Refresh(Screen::Findings)]);
}

#[test]
fn sessions_detail_requests_load() {
    let mut app = fixture_app();
    ch(&mut app, '3');
    let effects = key(&mut app, KeyCode::Enter);
    assert!(app.detail_open);
    assert_eq!(
        effects,
        vec![Effect::LoadSessionDetail("sess_1".to_string())]
    );
}

#[test]
fn tools_lazy_load_on_first_entry() {
    let mut app = fixture_app();
    app.tools = None;
    let effects = ch(&mut app, '5');
    assert_eq!(effects, vec![Effect::Refresh(Screen::Tools)]);
}

#[test]
fn agent_prompt_submit_emits_effect_and_scrollback_capped() {
    let mut app = fixture_app();
    app.scrollback_cap = 5;
    ch(&mut app, '2');
    for c in "audit ./repo".chars() {
        ch(&mut app, c);
    }
    let effects = key(&mut app, KeyCode::Enter);
    assert_eq!(
        effects,
        vec![Effect::Submit(rustysec_tui::SubmitRequest::Chat(
            "audit ./repo".to_string()
        ))]
    );
    assert!(app.agent_running);
    assert!(app.agent_prompt.is_empty());
    assert!(
        app.scrollback
            .iter()
            .any(|l| l.contains("you: audit ./repo")),
        "{:?}",
        app.scrollback
    );
    for i in 0..20 {
        app.push_scrollback(&format!("line {i}"));
    }
    assert_eq!(app.scrollback.len(), 5);
    assert_eq!(app.scrollback.last().unwrap(), "line 19");
}

#[test]
fn scope_matcher_test_uses_gate_matcher() {
    let mut app = fixture_app();
    ch(&mut app, '6');
    key(&mut app, KeyCode::Enter); // focus input
    for c in "admin.lab.example.com".chars() {
        ch(&mut app, c);
    }
    key(&mut app, KeyCode::Enter); // test
    let verdict = app.scope_verdict.clone().unwrap();
    assert!(verdict.contains("excluded"), "{verdict}");
    // Exclusions win; allowlist apex is in scope.
    app.scope_input = "example.com".to_string();
    key(&mut app, KeyCode::Enter); // focus input
    key(&mut app, KeyCode::Enter); // test
    assert!(
        app.scope_verdict.as_deref().unwrap().contains("in-scope"),
        "{:?}",
        app.scope_verdict
    );
}

#[test]
fn report_type_and_format_cycle_with_refresh() {
    let mut app = fixture_app();
    ch(&mut app, '7');
    assert_eq!(ch(&mut app, 'f'), vec![Effect::Refresh(Screen::Report)]);
    assert_eq!(app.report_format, "json");
    assert_eq!(ch(&mut app, 't'), vec![Effect::Refresh(Screen::Report)]);
    assert_eq!(app.report_type, "session");
}

#[test]
fn resize_preserves_state() {
    let mut app = fixture_app();
    ch(&mut app, '4');
    ch(&mut app, 'j');
    app.update(UiEvent::Resize(200, 60));
    assert_eq!(app.size, (200, 60));
    assert_eq!(app.screen, Screen::Findings);
    assert_eq!(app.selected[Screen::Findings.index()], 1);
    app.update(UiEvent::Resize(70, 20));
    assert_eq!(app.selected[Screen::Findings.index()], 1);
}

#[test]
fn mouse_tab_and_wheel_but_never_approve() {
    let mut app = fixture_app();
    app.mouse_enabled = true;
    // Click "3 Sessions" tab (row 1). Labels: " 1 Dashboard " (13)
    // + " 2 Agent " (9) = x 22 starts Sessions.
    app.update(UiEvent::Mouse(
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 24,
            row: 1,
            modifiers: KeyModifiers::NONE,
        },
        10_000,
    ));
    assert_eq!(app.screen, Screen::Sessions);
    app.update(UiEvent::Mouse(
        MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 10,
            row: 5,
            modifiers: KeyModifiers::NONE,
        },
        10_000,
    ));
    assert_eq!(app.selected[Screen::Sessions.index()], 1);
}

// ------------------------------------------------------------- approval safety

fn approval_app(session_offered: bool, risk: RiskClass) -> App {
    let mut app = fixture_app();
    app.mouse_enabled = true;
    let request = ApprovalRequest {
        tool: "httpx_probe".to_string(),
        target: Some("example.com".to_string()),
        args_redacted: serde_json::json!({"targets": ["example.com"]}),
        risk_class: risk,
        scope_verdict: ScopeVerdict::InScope,
        cached: false,
        session_tokens: 1200,
    };
    app.update(UiEvent::Approval(
        ApprovalPrompt::new(1, request, session_offered, Some(38_800)),
        1_000,
    ));
    app
}

#[test]
fn approval_defaults_to_deny_focus_and_arms_after_300ms() {
    let mut app = approval_app(true, RiskClass::NetworkActive);
    assert_eq!(app.current_approval().unwrap().focus, ApprovalChoice::Deny);
    // Type-ahead during arming is discarded, even 'y' and Esc.
    assert!(ch_at(&mut app, 'y', 1_100).is_empty());
    assert!(key_at(&mut app, KeyCode::Esc, 1_299).is_empty());
    assert!(app.current_approval().is_some());
    // At exactly +300ms keys arm.
    let effects = ch_at(&mut app, 'y', 1_300);
    assert_eq!(
        effects,
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Once
        }]
    );
    assert!(app.current_approval().is_none());
}

#[test]
fn approval_enter_space_paste_mouse_never_approve() {
    let mut app = approval_app(true, RiskClass::NetworkActive);
    assert!(key_at(&mut app, KeyCode::Enter, 2_000).is_empty());
    assert!(ch_at(&mut app, ' ', 2_000).is_empty());
    assert!(
        app.update(UiEvent::Paste("y".to_string(), 2_000))
            .is_empty()
    );
    assert!(
        app.update(UiEvent::Mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: 40,
                row: 12,
                modifiers: KeyModifiers::NONE,
            },
            2_000,
        ))
        .is_empty()
    );
    assert!(app.current_approval().is_some(), "still undecided");
    // Esc denies.
    let effects = key_at(&mut app, KeyCode::Esc, 2_100);
    assert_eq!(
        effects,
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Deny
        }]
    );
}

#[test]
fn approval_session_only_when_offered_and_never_intrusive() {
    // Offered + network-active: s works.
    let mut app = approval_app(true, RiskClass::NetworkActive);
    assert_eq!(
        ch_at(&mut app, 's', 2_000),
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Session
        }]
    );
    // Not offered: s is a no-op, modal stays.
    let mut app = approval_app(false, RiskClass::NetworkActive);
    assert!(ch_at(&mut app, 's', 2_000).is_empty());
    assert!(app.current_approval().is_some());
    // Intrusive: session_offered is forced off even if caller asks.
    let mut app = approval_app(true, RiskClass::Intrusive);
    assert!(!app.current_approval().unwrap().session_offered);
    assert!(ch_at(&mut app, 's', 2_000).is_empty());
    assert!(app.current_approval().is_some());
    // n denies, a aborts.
    assert_eq!(
        ch_at(&mut app, 'n', 2_100),
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Deny
        }]
    );
    let mut app = approval_app(true, RiskClass::NetworkActive);
    assert_eq!(
        ch_at(&mut app, 'a', 2_000),
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Abort
        }]
    );
}

#[test]
fn approval_queue_serializes_and_rearms() {
    let mut app = approval_app(true, RiskClass::NetworkActive);
    let request = ApprovalRequest {
        tool: "nuclei_scan".to_string(),
        target: Some("example.com".to_string()),
        args_redacted: serde_json::json!({}),
        risk_class: RiskClass::NetworkActive,
        scope_verdict: ScopeVerdict::InScope,
        cached: false,
        session_tokens: 0,
    };
    app.update(UiEvent::Approval(
        ApprovalPrompt::new(2, request, true, None),
        1_100,
    ));
    assert_eq!(app.approval_queue_count(), 1);
    let text = render_to_string(&app, 100, 40);
    assert!(text.contains("1 more approval(s) queued"), "{text}");
    assert!(text.contains("Approval required"), "{text}");
    assert!(text.contains("httpx_probe"), "{text}");
    assert!(text.contains("example.com"), "{text}");
    // Decide first at t=2000; second arms from 2000, not enqueue.
    ch_at(&mut app, 'y', 2_000);
    assert_eq!(app.current_approval().unwrap().id, 2);
    assert_eq!(app.current_approval().unwrap().focus, ApprovalChoice::Deny);
    assert!(ch_at(&mut app, 'y', 2_100).is_empty(), "re-armed");
    assert_eq!(
        ch_at(&mut app, 'y', 2_300),
        vec![Effect::ApprovalDecision {
            id: 2,
            decision: ApprovalDecision::Once
        }]
    );
}

#[test]
fn approval_timeout_and_signal_deny() {
    let mut app = approval_app(true, RiskClass::NetworkActive);
    assert_eq!(
        app.update(UiEvent::ApprovalTimeout(1, 5_000)),
        vec![Effect::ApprovalDecision {
            id: 1,
            decision: ApprovalDecision::Deny
        }]
    );
    let mut app = approval_app(true, RiskClass::NetworkActive);
    let effects = app.update(UiEvent::Signal(5_000));
    assert!(effects.contains(&Effect::ApprovalDecision {
        id: 1,
        decision: ApprovalDecision::Deny
    }));
    assert!(effects.contains(&Effect::Quit));
    assert!(app.should_quit);
}

#[test]
fn keymap_override_cannot_rebind_approval() {
    let mut keys = BTreeMap::new();
    keys.insert("approve_once".to_string(), "x".to_string());
    keys.insert("quit".to_string(), "y".to_string());
    let km = Keymap::from_config(&keys);
    assert_eq!(km.action_for('y'), None);
    assert_eq!(km.action_for('x'), None);
    // Core validation rejects it too (config error, exit 2 upstream).
    let mut config = Config::default();
    config.tui.keys = keys;
    let (errors, _) = config.validate();
    assert!(
        errors.iter().any(|e| e.contains("cannot be rebound")),
        "{errors:?}"
    );
}

// ------------------------------------------------------------- loader

#[test]
fn loader_reads_usage_sessions_findings_report_tools() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("rustysec.db");
    {
        let store = Store::open(&db_path).unwrap();
        store.create_session("sess_1", "audit", "assisted").unwrap();
        store.create_task("task_1", "sess_1").unwrap();
        store
            .insert_usage(&UsageRow {
                id: "use_1".to_string(),
                session_id: "sess_1".to_string(),
                task_id: "task_1".to_string(),
                provider: "fixture".to_string(),
                model: "fixture-model".to_string(),
                tier: "standard".to_string(),
                phase: "analysis".to_string(),
                input_tokens: 1000,
                output_tokens: 200,
                cached_tokens: 0,
                estimated_cost_usd: 0.001,
                estimated: false,
                api_calls: 1,
                latency_ms: None,
                routing_reason: None,
                est_input_tokens: None,
                est_output_tokens: None,
                created_at: "2026-12-10T00:00:00Z".to_string(),
            })
            .unwrap();
        store
            .upsert_finding(&FindingInput {
                source_class: "gitleaks".to_string(),
                rule_id: Some("generic-api-key".to_string()),
                title: "Hardcoded secret pattern".to_string(),
                severity: "high".to_string(),
                status: "unverified".to_string(),
                asset: "example.com/config.txt".to_string(),
                session_id: Some("sess_1".to_string()),
                ..Default::default()
            })
            .unwrap();
    }
    // Hermetic tools doctor: configured paths that do not exist, so
    // no version probe ever runs (decision 0006 lesson).
    let mut external = ExternalSettings::default();
    for tool in [
        "gitleaks_scan",
        "semgrep_scan",
        "subfinder_enum",
        "httpx_probe",
        "nuclei_scan",
    ] {
        external
            .binary_paths
            .insert(tool.to_string(), PathBuf::from("/nonexistent/tool"));
    }
    let loader = Loader {
        config: Config::default(),
        db_path,
        external,
        scope: None,
        scope_source: None,
        mode: "audit".to_string(),
    };
    let snapshot = loader.load_initial("findings", "md");
    assert_eq!(snapshot.dashboard.latest_session_used, 1200);
    assert_eq!(snapshot.dashboard.all_time_input, 1000);
    assert_eq!(snapshot.sessions.len(), 1);
    assert_eq!(snapshot.findings.len(), 1);
    assert!(snapshot.tools.is_none(), "tools lazy");
    assert!(
        snapshot.report.text.contains("Hardcoded secret pattern"),
        "{}",
        snapshot.report.text
    );
    assert!(snapshot.report.redaction_gate.is_none());
    let tools = loader.load_tools();
    assert_eq!(tools.len(), 23 + 7, "23 adapters + built-ins: {tools:?}");
    assert!(tools.iter().any(|t| t.tool == "fs_read" && t.available));
    assert!(
        tools
            .iter()
            .any(|t| t.tool == "gitleaks_scan" && !t.available)
    );
    let detail = loader.load_session_detail("sess_1").unwrap();
    assert_eq!(detail.tasks.len(), 1);
}

#[test]
fn loader_without_db_is_empty_not_created() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("missing.db");
    let loader = Loader {
        config: Config::default(),
        db_path: db_path.clone(),
        external: ExternalSettings::default(),
        scope: None,
        scope_source: None,
        mode: "learn".to_string(),
    };
    let snapshot = loader.load_initial("findings", "md");
    assert!(!snapshot.dashboard.db_present);
    assert!(snapshot.sessions.is_empty());
    assert!(!db_path.exists(), "browsing must not create a database");
}

#[test]
fn engagement_screen_proof_viewer_and_intent_confirm() {
    use rustysec_report::synthesis::{
        ChainHypothesis, ChainLink, CoverageSummary, EngagementSynthesis, ProofSummary,
        ScoreComponents, ScoredIntent,
    };
    use rustysec_tui::app::ActionRequest;
    use rustysec_tui::data::{EngagementData, ProofView};
    let mut app = fixture_app();
    app.engagement = EngagementData {
        engagements: vec![("example".into(), "active".into())],
        selected: Some("example".into()),
        synthesis: Some(EngagementSynthesis {
            engagement_name: "example".into(),
            assets_total: 3,
            coverage: CoverageSummary {
                applicable_cells: 100,
                tested_cells: 95,
                gap_cells: 5,
                tested_percent: 95.0,
                ..Default::default()
            },
            proof: ProofSummary {
                findings_total: 2,
                validated_findings: 1,
                proof_bound_validated: 1,
                proof_bound_percent: 100.0,
                findings_with_proof: 1,
                proof_rows: 1,
                ..Default::default()
            },
            chains: vec![ChainHypothesis {
                schema_version: "chain/v1".into(),
                id: "chain_abc".into(),
                rule: "ssrf-internal-service".into(),
                title: "SSRF reaching internal service".into(),
                status: "validated".into(),
                source: "deterministic".into(),
                severity_hint: "high".into(),
                links: vec![ChainLink {
                    role: "weakness".into(),
                    label: "ssrf finding".into(),
                    finding_id: Some("find_1".into()),
                    asset_id: None,
                    asset: "https://app.example.com/fetch?url".into(),
                    vuln_class: Some("ssrf".into()),
                    proof_ids: vec!["proof_1".into()],
                    proof_state: "proof-bound".into(),
                }],
                missing_proof: vec![],
                rationale: "fixture".into(),
            }],
            chains_validated: 1,
            prioritized_intents: vec![ScoredIntent {
                intent_id: "intent_1".into(),
                kind: "validate".into(),
                status: "proposed".into(),
                asset: Some("https://app.example.com/admin".into()),
                asset_kind: Some("endpoint".into()),
                vuln_class: Some("idor".into()),
                risk_class: "intrusive".into(),
                base_priority: 48,
                score: 80,
                components: ScoreComponents {
                    asset_value: 25,
                    coverage_gap: 25,
                    signal_strength: 25,
                    cost_efficiency: 5,
                },
                estimated_cost_tokens: 850,
                reasons: vec!["asset_value=25 (endpoint asset, sensitive path)".into()],
            }],
            open_intents: 1,
            awaiting_approval: 1,
            budget_tokens: Some(100_000),
            usage_tokens: 1_200,
            ..Default::default()
        }),
        proof: vec![ProofView {
            finding_id: "find_1".into(),
            proof_id: "proof_1".into(),
            source: "proxy".into(),
            capture_id: Some("cap_1".into()),
            verbatim_quote: Some("internal service banner".into()),
            captured_at: "2026-12-11T00:00:00Z".into(),
            retest_verdict: Some("still-vulnerable".into()),
        }],
    };
    // Screen 9 renders coverage/budget/intent queue.
    ch(&mut app, '9');
    assert_eq!(app.screen, Screen::Engagement);
    let text = render_to_string(&app, 200, 60);
    assert!(text.contains("coverage 95.0% tested"), "{text}");
    assert!(text.contains("score=80"), "{text}");
    assert!(text.contains("chains: 1 validated"), "{text}");
    // Enter opens proof viewer with chain links + bound proof quote.
    key(&mut app, KeyCode::Enter);
    assert!(app.detail_open);
    let text = render_to_string(&app, 200, 60);
    assert!(text.contains("Proof viewer"), "{text}");
    assert!(text.contains("internal service banner"), "{text}");
    assert!(text.contains("proof-bound"), "{text}");
    key(&mut app, KeyCode::Esc);
    assert!(!app.detail_open);
    // A opens confirm (arming + Enter never confirms); y after
    // arming emits the intent-approve action.
    ch_at(&mut app, 'A', 20_000);
    assert!(app.confirm.is_some());
    let effects = key_at(&mut app, KeyCode::Enter, 21_000);
    assert!(effects.is_empty(), "Enter never confirms: {effects:?}");
    assert!(app.confirm.is_some());
    let effects = ch_at(&mut app, 'y', 21_000);
    assert_eq!(
        effects,
        vec![Effect::Action(ActionRequest::IntentApprove {
            id: "intent_1".into()
        })]
    );
}
