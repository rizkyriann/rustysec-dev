//! Role→tier model routing (Phase 4, D4-12, plan §10).
//!
//! Deterministic work uses no model; classification/routing fallback and
//! formatting de-escalate to cheap; the agent loop and audit analysis run
//! on standard. Strong is reachable only via explicit user override or a
//! stated escalation trigger — there is no automatic strong escalation.

use rustysec_core::Tier;
use serde::{Deserialize, Serialize};

/// What kind of work is being routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Parsing, filtering, compression, cache, scope, CVSS, templating.
    Deterministic,
    /// Task-classification fallback (capped, charged to planning).
    Classification,
    /// Skill-routing fallback (capped, charged to planning).
    RoutingFallback,
    /// Formatting/summarizing compact results for display.
    Formatting,
    /// Agent-loop reasoning and skill-guided work.
    AgentLoop,
    /// Audit analysis over evidence.
    AuditAnalysis,
    /// Complex multi-evidence reasoning. Still standard by default:
    /// strong needs a user override or escalation trigger (D4-12).
    ComplexReasoning,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Deterministic => "deterministic",
            Role::Classification => "classification",
            Role::RoutingFallback => "routing_fallback",
            Role::Formatting => "formatting",
            Role::AgentLoop => "agent_loop",
            Role::AuditAnalysis => "audit_analysis",
            Role::ComplexReasoning => "complex_reasoning",
        }
    }
    pub fn all() -> [Role; 7] {
        [
            Role::Deterministic,
            Role::Classification,
            Role::RoutingFallback,
            Role::Formatting,
            Role::AgentLoop,
            Role::AuditAnalysis,
            Role::ComplexReasoning,
        ]
    }
}

/// Exhaustive escalation triggers in Phase 4 (plan §10). Each use must
/// be logged with its reason on the usage record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationTrigger {
    /// Explicit user request (e.g. `--tier strong` for this call).
    UserRequest,
    /// Repeated tool/loop failure after the one recovery attempt
    /// (TOK-LOOP-5); assisted mode additionally needs user confirmation
    /// at the call site.
    RepeatedFailure,
    /// Conflicting evidence flagged by deterministic checks.
    ConflictingEvidence,
}

impl EscalationTrigger {
    pub fn as_str(&self) -> &'static str {
        match self {
            EscalationTrigger::UserRequest => "user_request",
            EscalationTrigger::RepeatedFailure => "repeated_failure",
            EscalationTrigger::ConflictingEvidence => "conflicting_evidence",
        }
    }
}

/// Routing outcome. `tier: None` = no model call at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingDecision {
    pub tier: Option<Tier>,
    /// Stable machine-readable reason for the usage record, e.g.
    /// `role:agent_loop:standard`, `user-override:strong`,
    /// `escalation:conflicting_evidence`.
    pub reason: String,
}

/// Route one unit of work. Precedence: deterministic (no model, even
/// under override — there is nothing to route) → user tier override →
/// escalation trigger (strong) → role default. Routing never changes
/// scope, approvals, or budgets.
pub fn route(
    role: Role,
    user_tier_override: Option<Tier>,
    escalation: Option<EscalationTrigger>,
) -> RoutingDecision {
    if role == Role::Deterministic {
        return RoutingDecision {
            tier: None,
            reason: "deterministic:no-model".to_string(),
        };
    }
    if let Some(tier) = user_tier_override {
        return RoutingDecision {
            tier: Some(tier),
            reason: format!("user-override:{}", tier.as_str()),
        };
    }
    if let Some(trigger) = escalation {
        return RoutingDecision {
            tier: Some(Tier::Strong),
            reason: format!("escalation:{}", trigger.as_str()),
        };
    }
    let tier = match role {
        Role::Classification | Role::RoutingFallback | Role::Formatting => Tier::Cheap,
        Role::AgentLoop | Role::AuditAnalysis | Role::ComplexReasoning => Tier::Standard,
        Role::Deterministic => unreachable!("handled above"),
    };
    RoutingDecision {
        tier: Some(tier),
        reason: format!("role:{}:{}", role.as_str(), tier.as_str()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_table_defaults() {
        assert_eq!(route(Role::Deterministic, None, None).tier, None);
        for role in [
            Role::Classification,
            Role::RoutingFallback,
            Role::Formatting,
        ] {
            assert_eq!(route(role, None, None).tier, Some(Tier::Cheap), "{role:?}");
        }
        for role in [Role::AgentLoop, Role::AuditAnalysis, Role::ComplexReasoning] {
            assert_eq!(
                route(role, None, None).tier,
                Some(Tier::Standard),
                "{role:?}"
            );
        }
    }

    #[test]
    fn no_automatic_strong() {
        for role in Role::all() {
            assert_ne!(
                route(role, None, None).tier,
                Some(Tier::Strong),
                "{role:?} auto-escalated to strong"
            );
        }
    }

    #[test]
    fn strong_only_via_override_or_trigger() {
        let d = route(Role::AgentLoop, Some(Tier::Strong), None);
        assert_eq!(d.tier, Some(Tier::Strong));
        assert_eq!(d.reason, "user-override:strong");
        for trigger in [
            EscalationTrigger::UserRequest,
            EscalationTrigger::RepeatedFailure,
            EscalationTrigger::ConflictingEvidence,
        ] {
            let d = route(Role::ComplexReasoning, None, Some(trigger));
            assert_eq!(d.tier, Some(Tier::Strong));
            assert_eq!(d.reason, format!("escalation:{}", trigger.as_str()));
        }
        // User override wins over trigger (explicit operator choice),
        // including de-escalation below the role default.
        let d = route(
            Role::AgentLoop,
            Some(Tier::Cheap),
            Some(EscalationTrigger::RepeatedFailure),
        );
        assert_eq!(d.tier, Some(Tier::Cheap));
        // Deterministic work is never routed to a model.
        assert_eq!(
            route(Role::Deterministic, Some(Tier::Strong), None).tier,
            None
        );
    }
}
