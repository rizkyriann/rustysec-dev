//! Tool registry: registration, advertisement filtering, Phase 3
//! `required_tools` lookup seam.

use crate::{Tool, ToolSpec};
use rustysec_core::{Autonomy, Mode, RiskClass};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Registry {
    tools: BTreeMap<&'static str, Box<dyn Tool>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, tool: Box<dyn Tool>) {
        let spec = tool.spec();
        assert!(
            spec.description.chars().count() <= 200,
            "tool {} description exceeds 200 chars (token budget)",
            spec.name
        );
        assert!(
            self.tools.insert(spec.name, tool).is_none(),
            "duplicate tool registration: {}",
            spec.name
        );
    }

    /// Phase 3 seam: skill `required_tools` validation.
    pub fn contains(&self, name: &str) -> bool {
        self.tools.contains_key(name)
    }

    pub fn get(&self, name: &str) -> Option<&dyn Tool> {
        self.tools.get(name).map(|b| b.as_ref())
    }

    pub fn spec(&self, name: &str) -> Option<ToolSpec> {
        self.get(name).map(|t| t.spec())
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.tools.keys().copied().collect()
    }

    /// Tools usable in this environment (Phase 5): built-ins plus
    /// detected external adapters. Skills `required_tools` checks
    /// against this set, so availability flips with installed
    /// binaries (plan §8).
    pub fn available_names(&self) -> Vec<&'static str> {
        self.tools
            .iter()
            .filter(|(_, tool)| tool.availability().is_available())
            .map(|(name, _)| *name)
            .collect()
    }

    pub fn external_descriptors(&self) -> Vec<crate::external::ExternalDescriptor> {
        self.tools
            .values()
            .filter_map(|t| t.external_descriptor())
            .collect()
    }

    /// Only mode/autonomy/scope-allowed tools are advertised (PRD §11.1):
    /// network classes require a scope file; Learn never sees shell tools
    /// (enforced via allowed_modes on the spec).
    pub fn advertised(&self, mode: Mode, autonomy: Autonomy, has_scope: bool) -> Vec<ToolSpec> {
        self.advertised_filtered(mode, autonomy, has_scope, None)
    }

    /// Advertisement with an optional skill allowlist (D3-13): narrowing
    /// only — the allowlist can remove tools, never add mode/scope-denied
    /// ones. The policy gate receives no skill input.
    pub fn advertised_filtered(
        &self,
        mode: Mode,
        _autonomy: Autonomy,
        has_scope: bool,
        allowlist: Option<&std::collections::HashSet<String>>,
    ) -> Vec<ToolSpec> {
        self.tools
            .values()
            .filter(|t| t.availability().is_available())
            .map(|t| t.spec())
            .filter(|spec| {
                allowlist
                    .map(|allow| allow.contains(spec.name))
                    .unwrap_or(true)
            })
            .filter(|spec| spec.allowed_modes.contains(&mode))
            .filter(|spec| {
                has_scope
                    || !matches!(
                        spec.risk_class,
                        RiskClass::NetworkPassive | RiskClass::NetworkActive | RiskClass::Intrusive
                    )
            })
            .collect()
    }
}

/// Phase 5 registry: Phase 2/4 tools + five external adapters
/// (detection at construction; missing adapters registered but
/// never advertised).
pub fn phase5_registry(settings: &crate::external::ExternalSettings) -> Registry {
    let mut registry = phase2_registry();
    crate::external::register_adapters(&mut registry, settings);
    registry
}

/// The shipped tool set: five read-only filesystem tools + git
/// templates (Phase 2) + `evidence_slice` (Phase 4, plan §8).
pub fn phase2_registry() -> Registry {
    let mut registry = Registry::new();
    registry.register(Box::new(crate::fs_tools::FsList));
    registry.register(Box::new(crate::fs_tools::FsRead));
    registry.register(Box::new(crate::fs_tools::FsSearch));
    registry.register(Box::new(crate::fs_tools::FsHash));
    registry.register(Box::new(crate::fs_tools::FsDiff));
    registry.register(Box::new(crate::shell::ShellTemplate));
    registry.register(Box::new(crate::evidence::EvidenceSlice));
    registry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertisement_filtering_by_mode() {
        let registry = phase2_registry();
        assert!(registry.contains("fs_list"));
        assert!(registry.contains("shell_template"));
        assert!(!registry.contains("nmap_scan"));
        let learn: Vec<&str> = registry
            .advertised(Mode::Learn, Autonomy::Assisted, false)
            .iter()
            .map(|s| s.name)
            .collect();
        assert!(learn.contains(&"fs_list"));
        assert!(!learn.contains(&"shell_template"), "learn: {learn:?}");
        assert!(!learn.contains(&"fs_diff"));
        let audit: Vec<&str> = registry
            .advertised(Mode::Audit, Autonomy::Assisted, false)
            .iter()
            .map(|s| s.name)
            .collect();
        for expected in [
            "fs_list",
            "fs_read",
            "fs_search",
            "fs_hash",
            "fs_diff",
            "shell_template",
            "evidence_slice",
        ] {
            assert!(audit.contains(&expected), "audit missing {expected}");
        }
        for spec in registry.advertised(Mode::Audit, Autonomy::Manual, true) {
            assert!(spec.description.chars().count() <= 200, "{}", spec.name);
        }
    }
}
