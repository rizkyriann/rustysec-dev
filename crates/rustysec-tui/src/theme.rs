//! Themes (Phase 9 D9-8): `NO_COLOR` (any value) and `TERM=dumb`
//! force mono; config selects default | high-contrast | mono.
//! Severity/status are always text labels; color only reinforces.

use ratatui::style::{Color, Modifier, Style};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeKind {
    Default,
    HighContrast,
    Mono,
}

impl ThemeKind {
    pub fn parse(s: &str) -> ThemeKind {
        match s {
            "high-contrast" => ThemeKind::HighContrast,
            "mono" => ThemeKind::Mono,
            _ => ThemeKind::Default,
        }
    }

    /// Resolve config theme against the environment. `no_color` is
    /// true when NO_COLOR is present with any value (including empty,
    /// per the NO_COLOR convention); TERM=dumb also forces mono.
    pub fn resolve(config_theme: &str, no_color: bool, term: Option<&str>) -> ThemeKind {
        if no_color || term == Some("dumb") {
            return ThemeKind::Mono;
        }
        ThemeKind::parse(config_theme)
    }

    pub fn from_env(config_theme: &str) -> ThemeKind {
        Self::resolve(
            config_theme,
            std::env::var_os("NO_COLOR").is_some(),
            std::env::var("TERM").ok().as_deref(),
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub kind: ThemeKind,
    pub header: Style,
    pub tab_active: Style,
    pub tab_inactive: Style,
    pub border: Style,
    pub border_focused: Style,
    pub title: Style,
    pub dim: Style,
    pub selected: Style,
    pub input: Style,
    pub error: Style,
    pub warn: Style,
    pub ok: Style,
    pub modal_border: Style,
    pub deny_focus: Style,
}

impl Theme {
    pub fn new(kind: ThemeKind) -> Theme {
        match kind {
            ThemeKind::Mono => {
                let plain = Style::default();
                Theme {
                    kind,
                    header: plain.add_modifier(Modifier::BOLD),
                    tab_active: plain.add_modifier(Modifier::BOLD | Modifier::REVERSED),
                    tab_inactive: plain,
                    border: plain,
                    border_focused: plain.add_modifier(Modifier::BOLD),
                    title: plain.add_modifier(Modifier::BOLD),
                    dim: plain.add_modifier(Modifier::DIM),
                    selected: plain.add_modifier(Modifier::REVERSED),
                    input: plain,
                    error: plain.add_modifier(Modifier::BOLD),
                    warn: plain.add_modifier(Modifier::BOLD),
                    ok: plain,
                    modal_border: plain.add_modifier(Modifier::BOLD),
                    deny_focus: plain.add_modifier(Modifier::BOLD | Modifier::REVERSED),
                }
            }
            ThemeKind::Default => Theme {
                kind,
                header: Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
                tab_active: Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
                tab_inactive: Style::default().fg(Color::Gray),
                border: Style::default().fg(Color::DarkGray),
                border_focused: Style::default().fg(Color::Cyan),
                title: Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
                dim: Style::default().fg(Color::DarkGray),
                selected: Style::default()
                    .fg(Color::Black)
                    .bg(Color::Gray)
                    .add_modifier(Modifier::BOLD),
                input: Style::default().fg(Color::White),
                error: Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                warn: Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
                ok: Style::default().fg(Color::Green),
                modal_border: Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
                deny_focus: Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            },
            ThemeKind::HighContrast => Theme {
                kind,
                header: Style::default()
                    .fg(Color::White)
                    .bg(Color::Black)
                    .add_modifier(Modifier::BOLD),
                tab_active: Style::default()
                    .fg(Color::Black)
                    .bg(Color::White)
                    .add_modifier(Modifier::BOLD),
                tab_inactive: Style::default().fg(Color::White).bg(Color::Black),
                border: Style::default().fg(Color::White),
                border_focused: Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
                title: Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
                dim: Style::default().fg(Color::Gray),
                selected: Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
                input: Style::default().fg(Color::White).bg(Color::Black),
                error: Style::default()
                    .fg(Color::LightRed)
                    .add_modifier(Modifier::BOLD),
                warn: Style::default()
                    .fg(Color::LightYellow)
                    .add_modifier(Modifier::BOLD),
                ok: Style::default()
                    .fg(Color::LightGreen)
                    .add_modifier(Modifier::BOLD),
                modal_border: Style::default()
                    .fg(Color::LightYellow)
                    .add_modifier(Modifier::BOLD),
                deny_focus: Style::default()
                    .fg(Color::Black)
                    .bg(Color::LightYellow)
                    .add_modifier(Modifier::BOLD),
            },
        }
    }

    /// Severity style; the text label (CRITICAL/HIGH/...) is always
    /// rendered alongside, never color alone (D9-8).
    pub fn severity(&self, severity: &str) -> Style {
        if self.kind == ThemeKind::Mono {
            return match severity {
                "critical" | "high" => Style::default().add_modifier(Modifier::BOLD),
                _ => Style::default(),
            };
        }
        match severity {
            "critical" => Style::default()
                .fg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
            "high" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            "medium" => Style::default().fg(Color::Yellow),
            "low" => Style::default().fg(Color::Blue),
            _ => Style::default().fg(Color::Gray),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_color_and_dumb_force_mono() {
        assert_eq!(
            ThemeKind::resolve("default", true, Some("xterm-256color")),
            ThemeKind::Mono
        );
        assert_eq!(
            ThemeKind::resolve("high-contrast", false, Some("dumb")),
            ThemeKind::Mono
        );
        assert_eq!(
            ThemeKind::resolve("high-contrast", false, Some("xterm")),
            ThemeKind::HighContrast
        );
        assert_eq!(ThemeKind::resolve("mono", false, None), ThemeKind::Mono);
        assert_eq!(ThemeKind::resolve("bogus", false, None), ThemeKind::Default);
    }
}
