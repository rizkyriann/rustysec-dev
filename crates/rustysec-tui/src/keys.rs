//! Keymap (Phase 9 D9-9): navigation keys may be overridden via
//! `[tui.keys]`; approval keys (y/s/n/a, Esc) are fixed constants
//! here and are never looked up in the configurable map, so no
//! config value can rebind them. Config validation in rustysec-core
//! additionally rejects approval actions/keys in `[tui.keys]`.

use std::collections::BTreeMap;

/// Fixed approval keys. Deliberately not part of [`Keymap`].
pub mod approval {
    pub const ONCE: char = 'y';
    pub const SESSION: char = 's';
    pub const DENY: char = 'n';
    pub const ABORT: char = 'a';
    // Esc = deny, handled as a key code, also fixed.
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Quit,
    Help,
    Refresh,
    Filter,
    Down,
    Up,
    PageDown,
    PageUp,
    Top,
    Bottom,
}

impl Action {
    pub fn name(&self) -> &'static str {
        match self {
            Action::Quit => "quit",
            Action::Help => "help",
            Action::Refresh => "refresh",
            Action::Filter => "filter",
            Action::Down => "down",
            Action::Up => "up",
            Action::PageDown => "page_down",
            Action::PageUp => "page_up",
            Action::Top => "top",
            Action::Bottom => "bottom",
        }
    }
    fn from_name(name: &str) -> Option<Action> {
        Some(match name {
            "quit" => Action::Quit,
            "help" => Action::Help,
            "refresh" => Action::Refresh,
            "filter" => Action::Filter,
            "down" => Action::Down,
            "up" => Action::Up,
            "page_down" => Action::PageDown,
            "page_up" => Action::PageUp,
            "top" => Action::Top,
            "bottom" => Action::Bottom,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Keymap {
    by_char: BTreeMap<char, Action>,
    by_action: BTreeMap<&'static str, char>,
}

impl Default for Keymap {
    fn default() -> Self {
        Self::from_config(&rustysec_core::config::Tui::default().keys)
    }
}

impl Keymap {
    /// Build from `[tui.keys]`. Invalid entries (unknown action,
    /// multi-char, approval key, digit, duplicate) are ignored here
    /// as a second line of defense; core config validation reports
    /// them as errors before the TUI starts.
    pub fn from_config(keys: &BTreeMap<String, String>) -> Keymap {
        let mut by_char: BTreeMap<char, Action> = BTreeMap::new();
        let mut by_action: BTreeMap<&'static str, char> = BTreeMap::new();
        // Defaults first, then overrides replace per action.
        let defaults = rustysec_core::config::Tui::default().keys;
        for (name, key) in defaults.iter().chain(keys.iter()) {
            let Some(action) = Action::from_name(name) else {
                continue;
            };
            let mut chars = key.chars();
            let (Some(c), None) = (chars.next(), chars.next()) else {
                continue;
            };
            if c.is_control()
                || c.is_ascii_digit()
                || matches!(
                    c,
                    approval::ONCE | approval::SESSION | approval::DENY | approval::ABORT
                )
            {
                continue;
            }
            if let Some(old) = by_action.insert(action.name(), c) {
                by_char.remove(&old);
            }
            // A later action stealing a char wins; the loser is unbound
            // rather than ambiguous (config validation flags duplicates).
            if let Some(prev) = by_char.insert(c, action)
                && prev != action
            {
                by_action.remove(prev.name());
            }
        }
        Keymap { by_char, by_action }
    }

    pub fn action_for(&self, c: char) -> Option<Action> {
        self.by_char.get(&c).copied()
    }

    pub fn key_for(&self, action: Action) -> Option<char> {
        self.by_action.get(action.name()).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_overrides() {
        let km = Keymap::default();
        assert_eq!(km.action_for('q'), Some(Action::Quit));
        assert_eq!(km.action_for('j'), Some(Action::Down));
        let mut keys = BTreeMap::new();
        keys.insert("quit".to_string(), "x".to_string());
        let km = Keymap::from_config(&keys);
        assert_eq!(km.action_for('x'), Some(Action::Quit));
        assert_eq!(km.action_for('q'), None);
        assert_eq!(km.key_for(Action::Quit), Some('x'));
    }

    #[test]
    fn approval_keys_cannot_be_rebound() {
        // By action name, by key value, or by stealing: y/s/n/a never
        // resolve to a navigation action, whatever config says.
        let mut keys = BTreeMap::new();
        keys.insert("approve_once".to_string(), "x".to_string());
        keys.insert("deny".to_string(), "z".to_string());
        keys.insert("quit".to_string(), "y".to_string());
        keys.insert("help".to_string(), "s".to_string());
        keys.insert("refresh".to_string(), "n".to_string());
        keys.insert("filter".to_string(), "a".to_string());
        let km = Keymap::from_config(&keys);
        for c in ['y', 's', 'n', 'a'] {
            assert_eq!(km.action_for(c), None, "{c} must stay approval-only");
        }
        assert_eq!(km.action_for('x'), None);
        assert_eq!(km.action_for('z'), None);
        // Fallbacks for the rejected overrides remain the defaults.
        assert_eq!(km.action_for('q'), Some(Action::Quit));
    }
}
