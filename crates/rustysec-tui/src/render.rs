//! Rendering (Phase 9 §6, §8). Immediate-mode ratatui widgets over
//! `App` state; every untrusted string is sanitized before it
//! reaches a cell (§8.3). Severity/status always render as text
//! labels, never color alone (D9-8).

use crate::app::{App, ApprovalChoice, FINDING_STATUSES, FormKind, Screen, tab_label};
use crate::sanitize::{sanitize_line, sanitize_text};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use std::collections::BTreeMap;

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    if area.width < 60 || area.height < 15 {
        let msg = Paragraph::new(vec![
            Line::from("RustySec TUI"),
            Line::from(""),
            Line::from("Terminal too small (need at least 60x15; 80x24 recommended)."),
            Line::from("Resize, or use the CLI: usage / session list / findings list / tools doctor / report."),
            Line::from("q quits."),
        ])
        .style(app.theme.header)
        .wrap(Wrap { trim: true });
        frame.render_widget(msg, area);
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(area);
    draw_header(frame, app, chunks[0]);
    draw_tabs(frame, app, chunks[1]);
    draw_screen(frame, app, chunks[2]);
    draw_footer(frame, app, chunks[3]);
    if app.help_open {
        draw_help(frame, app, area);
    }
    if app.form.is_some() {
        draw_form(frame, app, area);
    }
    if app.confirm.is_some() {
        draw_confirm(frame, app, area);
    }
    if app.current_approval().is_some() {
        draw_approval(frame, app, area);
    }
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let h = &app.header;
    let text = format!(
        " RustySec · {} · {} · scope: {} · session: {} · {}",
        sanitize_line(&h.mode),
        sanitize_line(&h.autonomy),
        sanitize_line(&h.scope_label),
        sanitize_line(&h.session_label),
        sanitize_line(&h.model_label),
    );
    frame.render_widget(Paragraph::new(text).style(app.theme.header), area);
}

fn draw_tabs(frame: &mut Frame, app: &App, area: Rect) {
    let spans: Vec<Span> = Screen::ALL
        .iter()
        .map(|s| {
            let style = if *s == app.screen {
                app.theme.tab_active
            } else {
                app.theme.tab_inactive
            };
            Span::styled(tab_label(*s), style)
        })
        .collect();
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn footer_text(app: &App) -> String {
    if let Some(msg) = &app.status_msg {
        return format!(" {msg}");
    }
    if app.agent_running {
        return format!(
            " task running{} · Esc/Ctrl-C cancel · task {}/{} session {}/{} tokens",
            if app.cancel_requested {
                " (cancelling…)"
            } else {
                ""
            },
            app.agent_task_used,
            app.header.budget_task,
            app.agent_session_used,
            app.header.budget_session
        );
    }
    if app.form.is_some() {
        return " form: Enter apply · Esc cancel · Tab cycle/toggles".to_string();
    }
    if app.input_active() {
        return match app.screen {
            Screen::Agent => {
                " Enter send · Esc navigation (s scan form, a audit form) · Tab switch screen · Ctrl-C quit"
                    .to_string()
            }
            Screen::Scope => " Enter test target · Esc back · Ctrl-C quit".to_string(),
            _ => format!(
                " filter: {}_ · Enter keep · Esc clear · Ctrl-C quit",
                sanitize_line(&app.filter)
            ),
        };
    }
    let remaining = app
        .header
        .budget_task
        .saturating_sub(app.dashboard.latest_task_used);
    let filter_note = if app.filter.is_empty() {
        String::new()
    } else {
        format!(" · filter: {}", sanitize_line(&app.filter))
    };
    let actions = match app.screen {
        Screen::Sessions => " · R resume e rename A archive D delete x export",
        Screen::Findings => " · s status v validate x export",
        Screen::Auth => " · D forget (add via CLI auth add)",
        Screen::Report => " · t type f format x export",
        Screen::Engagement => " · Enter proof/chains A approve intent S skip [ ] engagement",
        Screen::Agent => " · i prompt s scan a audit",
        _ => "",
    };
    format!(
        " 1-9/Tab screens · j/k move · / filter · r refresh · ? help · q quit{actions} · task budget remaining {remaining}{filter_note}"
    )
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    frame.render_widget(Paragraph::new(footer_text(app)).style(app.theme.dim), area);
}

fn block<'a>(app: &App, title: &'a str) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(app.theme.border)
        .title(Span::styled(format!(" {title} "), app.theme.title))
}

fn gauge(used: u64, limit: u64, width: usize) -> String {
    if limit == 0 {
        return format!("[{}] {used}/-", "-".repeat(width));
    }
    let filled = ((used as f64 / limit as f64) * width as f64)
        .round()
        .clamp(0.0, width as f64) as usize;
    format!(
        "[{}{}] {used}/{limit}",
        "#".repeat(filled),
        "-".repeat(width - filled)
    )
}

fn window<'a>(lines: &'a [Line<'a>], scroll: usize, height: usize) -> Vec<Line<'a>> {
    if height == 0 {
        return Vec::new();
    }
    let max_start = lines.len().saturating_sub(height);
    let start = scroll.min(max_start);
    lines[start..(start + height).min(lines.len())].to_vec()
}

fn draw_lines(
    frame: &mut Frame,
    app: &App,
    area: Rect,
    title: &str,
    lines: Vec<Line>,
    scroll: usize,
) {
    let inner_h = area.height.saturating_sub(2) as usize;
    let visible = window(&lines, scroll, inner_h);
    frame.render_widget(Paragraph::new(visible).block(block(app, title)), area);
}

/// List with selection highlight; returns nothing, selection window
/// keeps the selected row visible.
fn draw_list(
    frame: &mut Frame,
    app: &App,
    area: Rect,
    title: &str,
    rows: Vec<Line>,
    selected: usize,
) {
    let inner_h = (area.height.saturating_sub(2) as usize).max(1);
    let start = if selected >= inner_h {
        selected + 1 - inner_h
    } else {
        0
    };
    let visible: Vec<Line> = rows
        .into_iter()
        .enumerate()
        .skip(start)
        .take(inner_h)
        .map(|(i, line)| {
            if i == selected {
                Line::from(
                    line.spans
                        .into_iter()
                        .map(|s| Span::styled(s.content, app.theme.selected))
                        .collect::<Vec<_>>(),
                )
            } else {
                line
            }
        })
        .collect();
    frame.render_widget(Paragraph::new(visible).block(block(app, title)), area);
}

/// Split body into list + detail when wide enough; below 100 cols
/// (including the <80x24 collapse) detail replaces the list.
fn list_detail_areas(area: Rect, detail_open: bool) -> (Rect, Option<Rect>) {
    if !detail_open {
        return (area, None);
    }
    if area.width >= 100 {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);
        (chunks[0], Some(chunks[1]))
    } else {
        (area, Some(area))
    }
}

fn draw_screen(frame: &mut Frame, app: &App, area: Rect) {
    match app.screen {
        Screen::Dashboard => draw_dashboard(frame, app, area),
        Screen::Agent => draw_agent(frame, app, area),
        Screen::Sessions => draw_sessions(frame, app, area),
        Screen::Findings => draw_findings(frame, app, area),
        Screen::Tools => draw_tools(frame, app, area),
        Screen::Auth => draw_auth(frame, app, area),
        Screen::Scope => draw_scope(frame, app, area),
        Screen::Report => draw_report(frame, app, area),
        Screen::Engagement => draw_engagement(frame, app, area),
    }
}

/// Wave F engagement view: coverage matrix summary, budget gauge,
/// prioritized intent queue (transparent scores), chains, and a
/// proof viewer detail (Enter). CLI parity: graph
/// coverage|gaps|chains|prioritize, intent approve|skip, proof list.
fn draw_engagement(frame: &mut Frame, app: &App, area: Rect) {
    let data = &app.engagement;
    let Some(syn) = &data.synthesis else {
        draw_lines(
            frame,
            app,
            area,
            "Engagement (Wave F)",
            vec![
                Line::from("no engagements yet"),
                Line::from(
                    "create one: rustysec engagement new --name <name> --scope-file scope.toml",
                ),
                Line::from("then: rustysec hunt --scope scope.toml --engagement <name>"),
                Line::from("browsing spends zero tokens"),
            ],
            0,
        );
        return;
    };
    if app.detail_open {
        // Proof viewer: chains with per-link proof state + bound
        // proof rows (redacted quotes) + selected intent reasons.
        let mut lines: Vec<Line> = Vec::new();
        if let Some(item) = app.selected_intent() {
            lines.push(Line::from(Span::styled(
                format!(
                    "Intent {} score={}",
                    sanitize_line(&item.intent_id),
                    item.score
                ),
                app.theme.title,
            )));
            for reason in &item.reasons {
                lines.push(Line::from(format!("  {}", sanitize_line(reason))));
            }
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            format!(
                "Chains ({} validated, {} unverified; validated = proof per finding link)",
                syn.chains_validated, syn.chains_unverified
            ),
            app.theme.title,
        )));
        if syn.chains.is_empty() {
            lines.push(Line::from(
                "  no chains derived from current graph/findings",
            ));
        }
        for chain in &syn.chains {
            lines.push(Line::from(format!(
                "[{}] {} {} (rule {})",
                sanitize_line(&chain.status.to_ascii_uppercase()),
                sanitize_line(&chain.id),
                sanitize_line(&chain.title),
                sanitize_line(&chain.rule)
            )));
            for link in &chain.links {
                lines.push(Line::from(format!(
                    "  {}: {} — {} [{}] proof={}",
                    sanitize_line(&link.role),
                    sanitize_line(&link.label),
                    sanitize_line(&link.asset),
                    sanitize_line(&link.proof_state),
                    if link.proof_ids.is_empty() {
                        "none".to_string()
                    } else {
                        link.proof_ids.join(",")
                    }
                )));
            }
            for missing in &chain.missing_proof {
                lines.push(Line::from(format!(
                    "  missing proof: {}",
                    sanitize_line(missing)
                )));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "Proof viewer ({} bound proof row(s), redacted quotes)",
                data.proof.len()
            ),
            app.theme.title,
        )));
        if data.proof.is_empty() {
            lines.push(Line::from(
                "  no proof bound yet: proxy run + proof bind, or findings validate (CLI)",
            ));
        }
        for proof in &data.proof {
            lines.push(Line::from(format!(
                "{} finding={} source={} capture={} at={} retest={}",
                sanitize_line(&proof.proof_id),
                sanitize_line(&proof.finding_id),
                sanitize_line(&proof.source),
                sanitize_line(proof.capture_id.as_deref().unwrap_or("-")),
                sanitize_line(&proof.captured_at),
                sanitize_line(proof.retest_verdict.as_deref().unwrap_or("-"))
            )));
            if let Some(quote) = &proof.verbatim_quote {
                lines.push(Line::from(format!("  quote: \"{}\"", sanitize_line(quote))));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(
            "Esc back · CLI: graph chains|prioritize · intent approve|skip · proof list --finding <id>",
        ));
        draw_lines(
            frame,
            app,
            area,
            "Engagement proof/chains — Esc back",
            lines,
            app.scroll[Screen::Engagement.index()],
        );
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(area);
    let mut summary: Vec<Line> = Vec::new();
    summary.push(Line::from(format!(
        "engagement {} [{}] · assets {} ({}) · open intents {} ({} awaiting approval)",
        sanitize_line(&syn.engagement_name),
        data.engagements
            .iter()
            .find(|(name, _)| name == &syn.engagement_name)
            .map(|(_, status)| sanitize_line(status))
            .unwrap_or_default(),
        syn.assets_total,
        syn.assets_by_kind
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" "),
        syn.open_intents,
        syn.awaiting_approval
    )));
    summary.push(Line::from(format!(
        "budget {}",
        gauge(syn.usage_tokens, syn.budget_tokens.unwrap_or(0), 24)
    )));
    summary.push(Line::from(format!(
        "coverage {:.1}% tested ({}/{} cells, {} gaps) — tested-clean = tested with evidence, not secure",
        syn.coverage.tested_percent,
        syn.coverage.tested_cells,
        syn.coverage.applicable_cells,
        syn.coverage.gap_cells
    )));
    // Coverage matrix: one compact line per vuln class.
    let matrix: Vec<String> = syn
        .coverage
        .by_class
        .iter()
        .map(|(class, (tested, applicable))| format!("{class} {tested}/{applicable}"))
        .collect();
    for chunk in matrix.chunks(4) {
        summary.push(Line::from(format!("  {}", chunk.join(" · "))));
    }
    summary.push(Line::from(format!(
        "proof: validated {} ({} proof-bound, {:.1}%) · findings with proof {}/{} · retests {}",
        syn.proof.validated_findings,
        syn.proof.proof_bound_validated,
        syn.proof.proof_bound_percent,
        syn.proof.findings_with_proof,
        syn.proof.findings_total,
        if syn.proof.retests_by_verdict.is_empty() {
            "none".to_string()
        } else {
            syn.proof
                .retests_by_verdict
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(",")
        }
    )));
    summary.push(Line::from(format!(
        "chains: {} validated / {} unverified (Enter = proof viewer)",
        syn.chains_validated, syn.chains_unverified
    )));
    if data.engagements.len() > 1 {
        summary.push(Line::from(format!(
            "engagements: {} ([ ] switch)",
            data.engagements
                .iter()
                .map(|(name, status)| format!("{name}[{status}]"))
                .collect::<Vec<_>>()
                .join(" ")
        )));
    }
    draw_lines(
        frame,
        app,
        chunks[0],
        "Engagement synthesis (deterministic, zero tokens)",
        summary,
        0,
    );
    let rows: Vec<Line> = syn
        .prioritized_intents
        .iter()
        .map(|item| {
            Line::from(format!(
                "score={:<3} {:<10} {:<11} class={:<16} {:<15} {}",
                item.score,
                sanitize_line(&item.status),
                sanitize_line(&item.kind),
                sanitize_line(item.vuln_class.as_deref().unwrap_or("-")),
                sanitize_line(&item.risk_class),
                sanitize_line(item.asset.as_deref().unwrap_or("-"))
            ))
        })
        .collect();
    if rows.is_empty() {
        draw_lines(
            frame,
            app,
            chunks[1],
            "Prioritized intents",
            vec![Line::from(
                "no open intents (hunt proposes from coverage gaps)",
            )],
            0,
        );
    } else {
        draw_list(
            frame,
            app,
            chunks[1],
            "Prioritized intents (score = asset+gap+signal+cost; A approve S skip Enter detail)",
            rows,
            app.selected[Screen::Engagement.index()],
        );
    }
}

fn draw_dashboard(frame: &mut Frame, app: &App, area: Rect) {
    let d = &app.dashboard;
    let mut lines: Vec<Line> = Vec::new();
    if !d.db_present {
        lines.push(Line::from("No database yet — run `rustysec chat` first. Browsing is offline and spends zero tokens."));
    }
    lines.push(Line::from(Span::styled(
        "Usage (latest vs all-time, never mixed)",
        app.theme.title,
    )));
    lines.push(Line::from(format!(
        "latest session {} {}",
        sanitize_line(d.latest_session_id.as_deref().unwrap_or("-")),
        gauge(d.latest_session_used, app.header.budget_session, 20)
    )));
    lines.push(Line::from(format!(
        "latest task    {} {}",
        sanitize_line(d.latest_task_id.as_deref().unwrap_or("-")),
        gauge(d.latest_task_used, app.header.budget_task, 20)
    )));
    for (phase, limit) in &app.header.budget_phases {
        let used = d
            .by_phase
            .iter()
            .find(|(p, _, _)| p == phase)
            .map(|(_, u, _)| *u)
            .unwrap_or(0);
        lines.push(Line::from(format!(
            "  phase {phase:<11} {}",
            gauge(used, *limit, 20)
        )));
    }
    lines.push(Line::from(format!(
        "all-time (not vs caps): calls={} in={} out={} cached={} est. cost ${:.4}",
        d.all_time_calls,
        d.all_time_input,
        d.all_time_output,
        d.all_time_cached,
        d.all_time_cost_usd
    )));
    lines.push(Line::from(format!(
        "cache: entries={} hits={} bytes={} (misses are per-run only)",
        d.cache_entries, d.cache_hits, d.cache_bytes
    )));
    lines.push(Line::from(""));
    // Findings counts from the loaded snapshot (cap disclosed).
    let mut by_sev: BTreeMap<&str, u64> = BTreeMap::new();
    let mut by_status: BTreeMap<&str, u64> = BTreeMap::new();
    for f in &app.findings {
        *by_sev.entry(f.severity.as_str()).or_default() += 1;
        *by_status.entry(f.status.as_str()).or_default() += 1;
    }
    let fmt_counts = |m: &BTreeMap<&str, u64>| {
        if m.is_empty() {
            "none".to_string()
        } else {
            m.iter()
                .map(|(k, v)| format!("{}={v}", sanitize_line(k)))
                .collect::<Vec<_>>()
                .join(" ")
        }
    };
    lines.push(Line::from(Span::styled(
        format!(
            "Findings (loaded {}, cap {})",
            app.findings.len(),
            crate::data::FINDING_CAP
        ),
        app.theme.title,
    )));
    lines.push(Line::from(format!("  severity: {}", fmt_counts(&by_sev))));
    lines.push(Line::from(format!(
        "  status:   {}",
        fmt_counts(&by_status)
    )));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Coverage + prioritized next steps (deterministic, Wave D)",
        app.theme.title,
    )));
    lines.push(Line::from(format!(
        "  {}",
        sanitize_line(&rustysec_report::knowledge::coverage_context_line(
            &app.coverage
        ))
    )));
    for gap in app.coverage.gaps.iter().take(4) {
        lines.push(Line::from(format!("  gap: {}", sanitize_line(gap))));
    }
    for item in app.prioritized.iter().take(3) {
        lines.push(Line::from(format!(
            "  [{}] {} score={} {}",
            sanitize_line(&item.severity),
            sanitize_line(&item.finding_id),
            item.score,
            sanitize_line(&item.next_step)
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("Recent sessions", app.theme.title)));
    if d.recent_sessions.is_empty() {
        lines.push(Line::from("  none"));
    }
    for s in &d.recent_sessions {
        lines.push(Line::from(format!(
            "  {} {} {} tasks={} findings={} tokens={}",
            sanitize_line(&s.id),
            sanitize_line(&s.mode),
            sanitize_line(&s.status),
            s.task_count,
            s.findings_count,
            s.input_tokens + s.output_tokens
        )));
    }
    draw_lines(
        frame,
        app,
        area,
        "Dashboard / Usage — r refresh",
        lines,
        app.scroll[Screen::Dashboard.index()],
    );
}

fn draw_auth(frame: &mut Frame, app: &App, area: Rect) {
    let mut lines = vec![
        Line::from(Span::styled(
            "Auth profiles (label/kind/expiry/hosts only; header values are never rendered)",
            app.theme.title,
        )),
        Line::from(
            "Add with CLI: rustysec --scope scope.toml auth add <label> (material via stdin/--from-file only).",
        ),
        Line::from("Use in guided scan form (Tab to auth label) or CLI scan/chat --auth <label>."),
        Line::from(""),
    ];
    if app.auth_profiles.is_empty() {
        lines.push(Line::from("no auth profiles recorded"));
    }
    for (i, row) in app.auth_profiles.iter().enumerate() {
        lines.push(Line::from(format!(
            "{} {:<24} {:<10} {} hosts={}",
            if i == app.selected[Screen::Auth.index()] {
                ">"
            } else {
                " "
            },
            sanitize_line(&row.label),
            sanitize_line(&row.kind),
            sanitize_line(&row.expiry),
            sanitize_line(&row.hosts.join(","))
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(
        "D forget selected profile (destructive confirm) · r refresh",
    ));
    draw_lines(
        frame,
        app,
        area,
        "Auth",
        lines,
        app.scroll[Screen::Auth.index()],
    );
}

fn draw_agent(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(3),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .split(area);
    let lines: Vec<Line> = app
        .scrollback
        .iter()
        .map(|l| Line::from(sanitize_line(l)))
        .collect();
    draw_lines(
        frame,
        app,
        chunks[0],
        if app.agent_running {
            "Agent (running — Esc/Ctrl-C cancels)"
        } else {
            "Agent"
        },
        lines,
        app.scroll[Screen::Agent.index()],
    );
    let prompt_title = if app.input_active() {
        "prompt (Enter send, Esc navigation)"
    } else {
        "prompt (Enter/i to type)"
    };
    frame.render_widget(
        Paragraph::new(format!("> {}", sanitize_line(&app.agent_prompt)))
            .style(app.theme.input)
            .block(block(app, prompt_title)),
        chunks[1],
    );
    if app.input_active() {
        let x = chunks[1].x + 3 + app.agent_cursor.min(u16::MAX as usize) as u16;
        let y = chunks[1].y + 1;
        if x < chunks[1].x + chunks[1].width.saturating_sub(1) {
            frame.set_cursor_position((x, y));
        }
    }
    // Live gauges once a task has run; dashboard latest otherwise.
    let (task_used, session_used) = if app.agent_task_used > 0 || app.agent_running {
        (app.agent_task_used, app.agent_session_used)
    } else {
        (
            app.dashboard.latest_task_used,
            app.dashboard.latest_session_used,
        )
    };
    frame.render_widget(
        Paragraph::new(format!(
            " budget task {} · session {} · scrollback {}/{} lines{}",
            gauge(task_used, app.header.budget_task, 16),
            gauge(session_used, app.header.budget_session, 16),
            app.scrollback.len(),
            app.scrollback_cap,
            app.classification_line
                .as_ref()
                .map(|c| format!(" · {c}"))
                .unwrap_or_default()
        ))
        .style(app.theme.dim),
        chunks[2],
    );
}

fn draw_sessions(frame: &mut Frame, app: &App, area: Rect) {
    let (list_area, detail_area) = list_detail_areas(area, app.detail_open);
    if detail_area != Some(area) || !app.detail_open {
        let rows: Vec<Line> = app
            .filtered_sessions()
            .iter()
            .map(|&i| {
                let s = &app.sessions[i];
                Line::from(format!(
                    "{} {:<24} {} {} tasks={} findings={} tok={}{}",
                    sanitize_line(&s.id),
                    sanitize_line(s.title.as_deref().unwrap_or("-")),
                    sanitize_line(&s.mode),
                    sanitize_line(&s.status),
                    s.task_count,
                    s.findings_count,
                    s.input_tokens + s.output_tokens,
                    if s.archived { " [archived]" } else { "" }
                ))
            })
            .collect();
        let title = format!(
            "Sessions ({}/{}, Enter detail)",
            rows.len(),
            app.sessions.len()
        );
        if rows.is_empty() {
            draw_lines(
                frame,
                app,
                list_area,
                &title,
                vec![Line::from("no sessions")],
                0,
            );
        } else {
            draw_list(
                frame,
                app,
                list_area,
                &title,
                rows,
                app.selected[Screen::Sessions.index()],
            );
        }
    }
    if let Some(detail) = detail_area
        && app.detail_open
    {
        let mut lines = Vec::new();
        if let Some(s) = app.selected_session() {
            lines.push(Line::from(format!("id: {}", sanitize_line(&s.id))));
            lines.push(Line::from(format!(
                "title: {}",
                sanitize_line(s.title.as_deref().unwrap_or("-"))
            )));
            lines.push(Line::from(format!(
                "mode/autonomy: {} / {}",
                sanitize_line(&s.mode),
                sanitize_line(&s.autonomy)
            )));
            lines.push(Line::from(format!(
                "status: {} archived: {} transcript: {}",
                sanitize_line(&s.status),
                s.archived,
                sanitize_line(&s.transcript_mode)
            )));
            lines.push(Line::from(format!(
                "created: {} updated: {}",
                sanitize_line(&s.created_at),
                sanitize_line(&s.updated_at)
            )));
            lines.push(Line::from(format!(
                "tasks: {} findings: {} tokens in/out: {}/{}",
                s.task_count, s.findings_count, s.input_tokens, s.output_tokens
            )));
            lines.push(Line::from(format!(
                "scope hash: {}",
                sanitize_line(s.scope_hash.as_deref().unwrap_or("-"))
            )));
        }
        match &app.session_detail {
            Some(d) => {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled("Tasks", app.theme.title)));
                for t in &d.tasks {
                    lines.push(Line::from(format!(
                        "{} {} {}",
                        sanitize_line(&t.id),
                        sanitize_line(&t.status),
                        sanitize_line(t.prompt_redacted.as_deref().unwrap_or(""))
                    )));
                    if let Some(final_text) = &t.final_summary_redacted {
                        lines.push(Line::from(format!("  -> {}", sanitize_line(final_text))));
                    }
                }
                if !d.summaries.is_empty() {
                    lines.push(Line::from(format!(
                        "task summaries stored: {}",
                        d.summaries.len()
                    )));
                }
            }
            None => lines.push(Line::from("loading tasks… (r refresh)")),
        }
        lines.push(Line::from(""));
        lines.push(Line::from(
            "R resume · e rename · A archive · D delete (confirm) · x export bundle; CLI: session …",
        ));
        draw_lines(frame, app, detail, "Session detail — Esc back", lines, 0);
    }
}

fn draw_findings(frame: &mut Frame, app: &App, area: Rect) {
    let (list_area, detail_area) = list_detail_areas(area, app.detail_open);
    if detail_area != Some(area) || !app.detail_open {
        let rows: Vec<Line> = app
            .filtered_findings()
            .iter()
            .map(|&i| {
                let f = &app.findings[i];
                Line::from(vec![
                    Span::styled(
                        format!("{:<8}", sanitize_line(&f.severity).to_ascii_uppercase()),
                        app.theme.severity(&f.severity),
                    ),
                    Span::raw(format!(
                        " {:<14} {:<40} {}",
                        sanitize_line(&f.status),
                        sanitize_line(&f.title),
                        sanitize_line(&f.asset)
                    )),
                ])
            })
            .collect();
        let title = format!(
            "Findings ({}/{}, Enter detail)",
            rows.len(),
            app.findings.len()
        );
        if rows.is_empty() {
            draw_lines(
                frame,
                app,
                list_area,
                &title,
                vec![Line::from("no findings")],
                0,
            );
        } else {
            draw_list(
                frame,
                app,
                list_area,
                &title,
                rows,
                app.selected[Screen::Findings.index()],
            );
        }
    }
    if let Some(detail) = detail_area
        && app.detail_open
        && let Some(f) = app.selected_finding()
    {
        let mut lines = vec![
            Line::from(vec![
                Span::styled(
                    sanitize_line(&f.severity).to_ascii_uppercase(),
                    app.theme.severity(&f.severity),
                ),
                Span::raw(format!(
                    " {} · confidence {}",
                    sanitize_line(&f.status),
                    sanitize_line(&f.confidence)
                )),
            ]),
            Line::from(sanitize_line(&f.title)),
            Line::from(format!("id: {}", sanitize_line(&f.id))),
            Line::from(format!("asset: {}", sanitize_line(&f.asset))),
            Line::from(format!(
                "source: {} rule: {}",
                sanitize_line(&f.source_class),
                sanitize_line(f.rule_id.as_deref().unwrap_or("-"))
            )),
            Line::from(format!(
                "seen: {}x first {} last {}{}",
                f.seen_count,
                sanitize_line(&f.first_seen_at),
                sanitize_line(&f.last_seen_at),
                if f.regressed_at.is_some() {
                    " [REGRESSED]"
                } else {
                    ""
                }
            )),
            Line::from(format!(
                "cvss: {} {}",
                sanitize_line(f.cvss_vector.as_deref().unwrap_or("-")),
                f.cvss_score
                    .map(|s| format!("({s:.1})"))
                    .unwrap_or_default()
            )),
            Line::from(format!(
                "evidence: {}",
                if f.evidence_ids.is_empty() {
                    "none (unverified)".to_string()
                } else {
                    f.evidence_ids
                        .iter()
                        .map(|e| sanitize_line(e))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            )),
            Line::from({
                let knowledge = rustysec_report::knowledge::map_finding(f);
                format!(
                    "knowledge: CWE={} CVE={} (mapping: {}){}",
                    knowledge.cwe_ids.join(","),
                    knowledge.cve_ids.join(","),
                    sanitize_line(&knowledge.mapping_source),
                    knowledge
                        .fixed_version
                        .as_ref()
                        .filter(|v| !v.is_empty())
                        .map(|v| format!(" fixed={}", sanitize_line(v)))
                        .unwrap_or_default()
                )
            }),
            Line::from(
                match app.prioritized.iter().find(|p| p.finding_id == f.id) {
                    Some(p) => format!(
                        "priority score={} next: {} ({})",
                        p.score,
                        sanitize_line(&p.next_step),
                        sanitize_line(&p.label)
                    ),
                    None => "priority: not in top deterministic list".to_string(),
                },
            ),
            Line::from(match app.proof.get(&f.id) {
                Some(rows) if !rows.is_empty() => format!(
                    "proof: {}",
                    rows.iter()
                        .map(|p| format!(
                            "{} source={} capture={} retest={}{}",
                            sanitize_line(&p.proof_id),
                            sanitize_line(&p.source),
                            sanitize_line(p.capture_id.as_deref().unwrap_or("-")),
                            sanitize_line(p.retest_verdict.as_deref().unwrap_or("-")),
                            p.verbatim_quote
                                .as_ref()
                                .map(|q| format!(" quote=\"{}\"", sanitize_line(q)))
                                .unwrap_or_default()
                        ))
                        .collect::<Vec<_>>()
                        .join(" · ")
                ),
                _ => "proof: none bound (validated requires proof; CLI proof bind / findings validate)"
                    .to_string(),
            }),
            Line::from(""),
            Line::from(Span::styled("detail (redacted, capped)", app.theme.title)),
        ];
        for line in sanitize_text(&f.detail_json).lines().take(12) {
            lines.push(Line::from(sanitize_line(line)));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(
            "s status · v validate (confirm, intrusive) · x export json; CLI: findings status/validate/prioritize/coverage",
        ));
        draw_lines(frame, app, detail, "Finding detail — Esc back", lines, 0);
    }
}

fn draw_tools(frame: &mut Frame, app: &App, area: Rect) {
    let (list_area, detail_area) = list_detail_areas(area, app.detail_open);
    match &app.tools {
        None => draw_lines(
            frame,
            app,
            area,
            "Tools doctor",
            vec![Line::from("probing tool versions… (r refresh)")],
            0,
        ),
        Some(tools) => {
            if detail_area != Some(area) || !app.detail_open {
                let rows: Vec<Line> = app
                    .filtered_tools()
                    .iter()
                    .map(|&i| {
                        let t = &tools[i];
                        Line::from(format!(
                            "{:<16} {:<10} {:<16} {:<16} {}",
                            sanitize_line(&t.tool),
                            sanitize_line(&t.binary),
                            sanitize_line(&t.risk_class),
                            sanitize_line(&t.cache_class),
                            sanitize_line(&t.availability)
                        ))
                    })
                    .collect();
                draw_list(
                    frame,
                    app,
                    list_area,
                    "Tools doctor (r re-probe, Enter detail)",
                    rows,
                    app.selected[Screen::Tools.index()],
                );
            }
            if let Some(detail) = detail_area
                && app.detail_open
                && let Some(&i) = app
                    .filtered_tools()
                    .get(app.selected[Screen::Tools.index()])
            {
                let t = &tools[i];
                let mut lines = vec![
                    Line::from(format!("tool: {}", sanitize_line(&t.tool))),
                    Line::from(format!("binary: {}", sanitize_line(&t.binary))),
                    Line::from(format!("risk class: {}", sanitize_line(&t.risk_class))),
                    Line::from(format!("cache class: {}", sanitize_line(&t.cache_class))),
                    Line::from(format!("availability: {}", sanitize_line(&t.availability))),
                ];
                if !t.available && !t.install_hint.is_empty() {
                    lines.push(Line::from(format!(
                        "hint: {}",
                        sanitize_line(&t.install_hint)
                    )));
                    lines.push(Line::from("RustySec never auto-installs tools (SEC-12)."));
                }
                draw_lines(frame, app, detail, "Tool detail — Esc back", lines, 0);
            }
        }
    }
}

fn draw_scope(frame: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();
    match &app.scope {
        None => {
            lines.push(Line::from("No scope file loaded (--scope, [scope] scope_file, or security.default_scope_path)."));
            lines.push(Line::from(
                "Network-active work without a declared scope is blocked by the gate.",
            ));
        }
        Some(s) => {
            lines.push(Line::from(format!(
                "name: {}",
                sanitize_line(s.name.as_deref().unwrap_or("-"))
            )));
            lines.push(Line::from(format!(
                "source: {}",
                sanitize_line(s.source.as_deref().unwrap_or("-"))
            )));
            lines.push(Line::from(format!("hash: {}", sanitize_line(&s.hash))));
            lines.push(Line::from(format!(
                "rate limit: {}",
                s.rate_limit_per_target_per_minute
                    .map(|r| format!("{r}/min per target"))
                    .unwrap_or_else(|| "config default".to_string())
            )));
            lines.push(Line::from(format!(
                "allowed risk classes: {}",
                if s.allowed_risk_classes.is_empty() {
                    "all (gate still applies)".to_string()
                } else {
                    s.allowed_risk_classes
                        .iter()
                        .map(|c| sanitize_line(c))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("Allowlist", app.theme.title)));
            for entry in &s.allowlist {
                lines.push(Line::from(format!("  {}", sanitize_line(entry))));
            }
            lines.push(Line::from(Span::styled(
                "Exclusions (always win)",
                app.theme.title,
            )));
            if s.exclusions.is_empty() {
                lines.push(Line::from("  none"));
            }
            for entry in &s.exclusions {
                lines.push(Line::from(format!("  {}", sanitize_line(entry))));
            }
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(format!(
        "test target{}: {}",
        if app.input_active() {
            " (typing)"
        } else {
            " (Enter/i)"
        },
        sanitize_line(&app.scope_input)
    )));
    if let Some(verdict) = &app.scope_verdict {
        lines.push(Line::from(Span::styled(
            sanitize_line(verdict),
            app.theme.warn,
        )));
    }
    lines.push(Line::from(
        "Scope editing stays in your editor; the TUI viewer is read-only.",
    ));
    draw_lines(
        frame,
        app,
        area,
        "Scope viewer + matcher test",
        lines,
        app.scroll[Screen::Scope.index()],
    );
}

fn draw_report(frame: &mut Frame, app: &App, area: Rect) {
    let r = &app.report;
    let mut lines: Vec<Line> = vec![Line::from(format!(
        "type={} format={} size={} bytes findings={}{} (t type, f format, x export, r refresh)",
        sanitize_line(&r.report_type),
        sanitize_line(&r.format),
        r.size_bytes,
        r.findings_total,
        if r.truncated {
            format!(" truncated of {}", r.total_matching)
        } else {
            String::new()
        }
    ))];
    match &r.redaction_gate {
        Some(class) => lines.push(Line::from(Span::styled(
            format!("REDACTION GATE: {class} pattern present — export would block (D8-12)"),
            app.theme.error,
        ))),
        None => lines.push(Line::from(Span::styled(
            "redaction gate: clean",
            app.theme.ok,
        ))),
    }
    for e in &r.completeness_errors {
        lines.push(Line::from(Span::styled(
            format!("completeness error: {}", sanitize_line(e)),
            app.theme.error,
        )));
    }
    for w in &r.completeness_warnings {
        lines.push(Line::from(Span::styled(
            format!("completeness warning: {}", sanitize_line(w)),
            app.theme.warn,
        )));
    }
    lines.push(Line::from(
        "preview (x export via Phase 8 path: atomic 0600 + audit + redaction gate; CLI: report):",
    ));
    lines.push(Line::from(""));
    // Cap preview lines in memory/render; size above is exact.
    for line in sanitize_text(&r.text).lines().take(2_000) {
        lines.push(Line::from(sanitize_line(line)));
    }
    draw_lines(
        frame,
        app,
        area,
        "Report preview (deterministic, zero LLM calls)",
        lines,
        app.scroll[Screen::Report.index()],
    );
}

fn centered(area: Rect, pct_x: u16, pct_y: u16) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - pct_y) / 2),
            Constraint::Percentage(pct_y),
            Constraint::Percentage((100 - pct_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - pct_x) / 2),
            Constraint::Percentage(pct_x),
            Constraint::Percentage((100 - pct_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn draw_help(frame: &mut Frame, app: &App, area: Rect) {
    let rect = centered(area, 80, 80);
    let q = app.keymap.key_for(crate::keys::Action::Quit).unwrap_or('q');
    let lines = vec![
        Line::from("1-9 / Tab / Shift-Tab   switch screen (incl. Auth, Engage)"),
        Line::from("j/k, arrows             move / scroll"),
        Line::from("d/u, PgUp/PgDn          page down/up"),
        Line::from("g/G, Home/End           top/bottom"),
        Line::from("/                       filter list (Sessions/Findings/Tools)"),
        Line::from("Enter                   detail / focus input"),
        Line::from("Esc                     back one level"),
        Line::from("r                       refresh current screen (no polling)"),
        Line::from("t / f / x               report type / format / export (Report)"),
        Line::from("Agent: Enter send · Esc nav · s guided scan · a guided audit"),
        Line::from("Sessions: R resume e rename A archive D delete x export"),
        Line::from("Findings: s status (Tab cycle) v validate (confirm) x export json"),
        Line::from("Auth: labels/expiry only; D forget (confirm); add via CLI `auth add`"),
        Line::from("Engage: coverage/budget/intent queue/chains; Enter proof viewer;"),
        Line::from(
            "        A approve intent S skip (confirm; intrusive still approve-each); [ ] switch engagement",
        ),
        Line::from("Guided scan form: Tab tools -> auth label; dalfox intrusive approve-each"),
        Line::from("Esc/Ctrl-C              cancel running task; again to exit"),
        Line::from(format!("{q}                       quit (idle)")),
        Line::from("Ctrl-C                  quit (idle); cancel task; deny in modal"),
        Line::from(""),
        Line::from("Approval modal (fixed keys, not rebindable):"),
        Line::from("  y once · s session (only if offered) · n/Esc deny · a abort · v full args"),
        Line::from("  Enter/Space never approve; paste and mouse cannot approve;"),
        Line::from("  keys arm 300 ms after the modal opens; focus starts on Deny."),
        Line::from(""),
        Line::from("Browsing spends zero tokens; provider built only on submit."),
        Line::from(
            "CLI parity: usage / chat / session / findings / tools doctor / report / graph chains|prioritize / intent.",
        ),
        Line::from(""),
        Line::from("Esc or ? closes help."),
    ];
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(lines)
            .block(block(app, "Help"))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn risk_meaning(risk: &str) -> &'static str {
    match risk {
        "read-only" => "reads local data, no network",
        "network-passive" => "queries third parties about the target",
        "network-active" => "sends traffic to the target",
        "intrusive" => "intrusive validation; approval every run, never session-approved",
        "filesystem-write" => "writes files; approval every run",
        "shell-template" => "allowlisted read-only shell template",
        _ => "see CLI approval prompt",
    }
}

fn draw_approval(frame: &mut Frame, app: &App, area: Rect) {
    let Some(prompt) = app.current_approval() else {
        return;
    };
    let req = &prompt.request;
    let rect = centered(area, 84, 76);
    let args = serde_json::to_string_pretty(&req.args_redacted)
        .unwrap_or_else(|_| req.args_redacted.to_string());
    let args = sanitize_text(&rustysec_core::redact::redact(&args));
    let arg_lines: Vec<&str> = args.lines().collect();
    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(
            "Approval required — default is DENY",
            app.theme.warn,
        )),
        Line::from(format!("tool: {}", sanitize_line(&req.tool))),
        Line::from(format!(
            "risk: {} ({})",
            req.risk_class.as_str(),
            risk_meaning(req.risk_class.as_str())
        )),
        Line::from(format!(
            "target: {}",
            sanitize_line(req.target.as_deref().unwrap_or("(local)"))
        )),
        Line::from(format!("scope verdict: {}", req.scope_verdict.as_str())),
        Line::from(format!(
            "cache: {}",
            if req.cached {
                "cached result"
            } else {
                "fresh execution"
            }
        )),
        Line::from(format!(
            "session tokens so far: {}{}",
            req.session_tokens,
            prompt
                .budget_remaining
                .map(|b| format!(" · task budget remaining: {b}"))
                .unwrap_or_default()
        )),
        Line::from("args (redacted):"),
    ];
    // Show as many arg lines as fit; truncation is disclosed, never
    // silent. `v` opens the full scrollable view (§7.2).
    let budget = (rect.height as usize).saturating_sub(16).max(1);
    if prompt.args_full_view {
        let start = prompt.args_scroll.min(arg_lines.len().saturating_sub(1));
        for line in arg_lines.iter().skip(start).take(budget) {
            lines.push(Line::from(format!("  {}", sanitize_line(line))));
        }
        lines.push(Line::from(Span::styled(
            format!(
                "  full args {}/{} lines (j/k scroll, v back)",
                (start + budget).min(arg_lines.len()),
                arg_lines.len()
            ),
            app.theme.dim,
        )));
    } else {
        for line in arg_lines.iter().take(budget) {
            lines.push(Line::from(format!("  {}", sanitize_line(line))));
        }
        if arg_lines.len() > budget {
            lines.push(Line::from(Span::styled(
                format!(
                    "  … {} more arg lines not shown; press v for full args before deciding",
                    arg_lines.len() - budget
                ),
                app.theme.warn,
            )));
        }
    }
    lines.push(Line::from(""));
    let choice = |label: &str, c: ApprovalChoice, offered: bool| -> Span<'static> {
        let text = if offered {
            format!(" [{label}] ")
        } else {
            format!(" [{label}: not offered] ")
        };
        if prompt.focus == c {
            Span::styled(text, app.theme.deny_focus)
        } else if offered {
            Span::raw(text)
        } else {
            Span::styled(text, app.theme.dim)
        }
    };
    lines.push(Line::from(vec![
        choice("y once", ApprovalChoice::Once, true),
        choice("s session", ApprovalChoice::Session, prompt.session_offered),
        choice("n deny", ApprovalChoice::Deny, true),
        choice("a abort", ApprovalChoice::Abort, true),
    ]));
    lines.push(Line::from(
        "Enter/Space never approve · paste/mouse cannot approve · keys arm 300 ms after open · v full args",
    ));
    let queued = app.approval_queue_count();
    if queued > 0 {
        lines.push(Line::from(format!("{queued} more approval(s) queued")));
    }
    if app.approval_timeout_secs > 0 {
        lines.push(Line::from(format!(
            "auto-deny after {}s without a decision",
            app.approval_timeout_secs
        )));
    }
    let title = format!(" Approval #{} ", prompt.id);
    let modal_block = Block::default()
        .borders(Borders::ALL)
        .border_style(app.theme.modal_border)
        .title(Span::styled(title, app.theme.warn));
    frame.render_widget(Clear, rect);
    frame.render_widget(Paragraph::new(lines).block(modal_block), rect);
}

fn draw_form(frame: &mut Frame, app: &App, area: Rect) {
    let Some(form) = &app.form else { return };
    let rect = centered(area, 84, 44);
    let mut lines = vec![
        Line::from(Span::styled(sanitize_line(&form.label), app.theme.title)),
        Line::from(""),
    ];
    if matches!(form.kind, FormKind::FindingStatus { .. }) {
        lines.push(Line::from(format!(
            "status: {} (Tab cycles: {})",
            FINDING_STATUSES[form.status_idx % FINDING_STATUSES.len()],
            FINDING_STATUSES.join(" | ")
        )));
    }
    lines.push(Line::from(format!(
        "> {}{}",
        sanitize_line(&form.input),
        if form.tools_focus || form.auth_focus {
            ""
        } else {
            "_"
        }
    )));
    if matches!(form.kind, FormKind::GuidedScan) {
        lines.push(Line::from(format!(
            "auth profile label (optional, label only): {}{}",
            sanitize_line(&form.auth_input),
            if form.auth_focus { "_" } else { "" }
        )));
    }
    if !form.tools.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(if form.tools_focus {
            "tools (j/k move, Space toggle, Tab back to input):"
        } else {
            "tools (Tab to toggle):"
        }));
        for (i, (name, on)) in form.tools.iter().enumerate() {
            lines.push(Line::from(format!(
                "{} [{}] {}",
                if form.tools_focus && i == form.tool_idx {
                    ">"
                } else {
                    " "
                },
                if *on { "x" } else { " " },
                sanitize_line(name)
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        sanitize_line(&form.hint),
        app.theme.dim,
    )));
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(lines)
            .block(block(app, "Form"))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn draw_confirm(frame: &mut Frame, app: &App, area: Rect) {
    let Some(confirm) = &app.confirm else { return };
    let rect = centered(area, 84, 40);
    let lines = vec![
        Line::from(Span::styled(
            format!("{} — default is KEEP (deny)", sanitize_line(&confirm.title)),
            app.theme.warn,
        )),
        Line::from(""),
        Line::from(sanitize_line(&confirm.body)),
        Line::from(""),
        Line::from(" [y confirm]  [n/Esc keep] "),
        Line::from(Span::styled(
            "Enter/Space never confirm · paste/mouse cannot confirm · keys arm 300 ms after open",
            app.theme.dim,
        )),
    ];
    let modal_block = Block::default()
        .borders(Borders::ALL)
        .border_style(app.theme.modal_border)
        .title(Span::styled(" Confirm ", app.theme.warn));
    frame.render_widget(Clear, rect);
    frame.render_widget(
        Paragraph::new(lines)
            .block(modal_block)
            .wrap(Wrap { trim: false }),
        rect,
    );
}

/// Render to a string via TestBackend (snapshot tests + first-frame
/// measurement). Mono or themed per `app.theme`.
pub fn render_to_string(app: &App, width: u16, height: u16) -> String {
    let backend = ratatui::backend::TestBackend::new(width, height);
    let mut terminal = ratatui::Terminal::new(backend).expect("test backend");
    terminal.draw(|frame| draw(frame, app)).expect("test draw");
    let buffer = terminal.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}
