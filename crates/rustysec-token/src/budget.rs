//! Budget tracker/enforcement types (Phase 4, D4-1…D4-4, plan §6).
//!
//! Pure decisions, no I/O: the caller seeds counters from storage,
//! calls [`BudgetTracker::preflight`] before an LLM call and
//! [`BudgetTracker::record`] after it with provider-reported (or
//! flagged-estimated) input+output. Cached input counts in full (D4-1).
//! Prompt/skill/tool content has no path to these types (SEC-10):
//! overrides are operator CLI/config only, applied by the caller.

use crate::estimator::{ESTIMATOR_VERSION, preflight_estimate};
use rustysec_core::config::Budgets;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Per-task budget phase (plan §6.1). Classification/routing fallback is
/// charged to `Planning`; the agent loop to `Analysis`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BudgetPhase {
    Planning,
    Analysis,
    Validation,
    Reporting,
}

impl BudgetPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            BudgetPhase::Planning => "planning",
            BudgetPhase::Analysis => "analysis",
            BudgetPhase::Validation => "validation",
            BudgetPhase::Reporting => "reporting",
        }
    }
    pub fn all() -> [BudgetPhase; 4] {
        [
            BudgetPhase::Planning,
            BudgetPhase::Analysis,
            BudgetPhase::Validation,
            BudgetPhase::Reporting,
        ]
    }
    fn idx(&self) -> usize {
        match self {
            BudgetPhase::Planning => 0,
            BudgetPhase::Analysis => 1,
            BudgetPhase::Validation => 2,
            BudgetPhase::Reporting => 3,
        }
    }
}

impl fmt::Display for BudgetPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BudgetPhase {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "planning" => Ok(BudgetPhase::Planning),
            "analysis" => Ok(BudgetPhase::Analysis),
            "validation" => Ok(BudgetPhase::Validation),
            "reporting" => Ok(BudgetPhase::Reporting),
            other => Err(format!(
                "invalid budget phase '{other}' (expected planning|analysis|validation|reporting)"
            )),
        }
    }
}

/// Which budget an event/error refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "kind", content = "phase")]
pub enum BudgetKind {
    Session,
    Task,
    Phase(BudgetPhase),
}

impl BudgetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            BudgetKind::Session => "session",
            BudgetKind::Task => "task",
            BudgetKind::Phase(p) => p.as_str(),
        }
    }
}

impl fmt::Display for BudgetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Hard limits. `enabled = false` is `--no-budget`: hard stops disabled,
/// soft warnings remain (D4-4).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BudgetLimits {
    pub session: u64,
    pub task: u64,
    pub planning: u64,
    pub analysis: u64,
    pub validation: u64,
    pub reporting: u64,
    pub soft_fraction: f64,
    pub output_reserve: u64,
    pub enabled: bool,
}

impl Default for BudgetLimits {
    fn default() -> Self {
        Self::from_config(&Budgets::default())
    }
}

impl BudgetLimits {
    pub fn from_config(b: &Budgets) -> Self {
        Self {
            session: b.session_tokens,
            task: b.task_tokens,
            planning: b.planning_tokens,
            analysis: b.analysis_tokens,
            validation: b.validation_tokens,
            reporting: b.reporting_tokens,
            soft_fraction: b.soft_warning_fraction,
            output_reserve: b.output_reserve_tokens,
            enabled: true,
        }
    }

    pub fn phase_limit(&self, phase: BudgetPhase) -> u64 {
        match phase {
            BudgetPhase::Planning => self.planning,
            BudgetPhase::Analysis => self.analysis,
            BudgetPhase::Validation => self.validation,
            BudgetPhase::Reporting => self.reporting,
        }
    }

    fn limit_for(&self, kind: BudgetKind) -> u64 {
        match kind {
            BudgetKind::Session => self.session,
            BudgetKind::Task => self.task,
            BudgetKind::Phase(p) => self.phase_limit(p),
        }
    }
}

/// A budget event for stderr/audit/JSON rendering by the caller.
/// Soft warnings fire once per budget (plan §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "event")]
pub enum BudgetEvent {
    SoftWarning {
        which: BudgetKind,
        limit: u64,
        used: u64,
        fraction: f64,
    },
    HardExceeded {
        which: BudgetKind,
        limit: u64,
        used: u64,
    },
}

/// Pre-flight refusal: the call must not be made (D4-2).
/// `needed` is the tokens this call requires (margin-adjusted estimate
/// + output reserve); `used + needed` is the projected total.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetExceeded {
    pub which: BudgetKind,
    pub limit: u64,
    pub used: u64,
    pub needed: u64,
}

impl fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} budget exceeded: limit {} tokens, used {}, this call needs {} (projected {})",
            self.which,
            self.limit,
            self.used,
            self.needed,
            self.used.saturating_add(self.needed)
        )
    }
}

impl std::error::Error for BudgetExceeded {}

/// Outcome of recording actual usage.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordOutcome {
    pub events: Vec<BudgetEvent>,
    /// True when actuals breached a hard budget: finish recording, then
    /// stop before the next LLM call (D4-2). Always false in no-budget
    /// mode.
    pub hard_exceeded: bool,
}

/// Remaining headroom snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetRemaining {
    pub session: u64,
    pub task: u64,
    pub phase: u64,
}

/// Serializable summary for usage reporting (plan §11).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetSummary {
    pub enabled: bool,
    pub soft_fraction: f64,
    pub output_reserve: u64,
    pub estimator_version: String,
    pub session_used: u64,
    pub session_limit: u64,
    pub session_remaining: u64,
    pub task_used: u64,
    pub task_limit: u64,
    pub task_remaining: u64,
    pub phases: Vec<PhaseBudgetSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhaseBudgetSummary {
    pub phase: BudgetPhase,
    pub used: u64,
    pub limit: u64,
    pub remaining: u64,
}

#[derive(Debug, Clone)]
pub struct BudgetTracker {
    limits: BudgetLimits,
    session_used: u64,
    task_used: u64,
    phase_used: [u64; 4],
    warned_session: bool,
    warned_task: bool,
    warned_phase: [bool; 4],
}

impl BudgetTracker {
    pub fn new(limits: BudgetLimits) -> Self {
        Self {
            limits,
            session_used: 0,
            task_used: 0,
            phase_used: [0; 4],
            warned_session: false,
            warned_task: false,
            warned_phase: [false; 4],
        }
    }

    /// Seed session/task counters from prior persisted usage totals
    /// (plan §6.1). Phase counters start at 0; use
    /// [`Self::seed_phase`] when resuming a task with known phase usage.
    pub fn with_seed(mut self, session_prior: u64, task_prior: u64) -> Self {
        self.session_used = session_prior;
        self.task_used = task_prior;
        self
    }

    pub fn seed_phase(&mut self, phase: BudgetPhase, prior: u64) {
        self.phase_used[phase.idx()] = prior;
    }

    pub fn limits(&self) -> &BudgetLimits {
        &self.limits
    }

    pub fn session_used(&self) -> u64 {
        self.session_used
    }

    pub fn task_used(&self) -> u64 {
        self.task_used
    }

    pub fn phase_used(&self, phase: BudgetPhase) -> u64 {
        self.phase_used[phase.idx()]
    }

    fn used_for(&self, kind: BudgetKind) -> u64 {
        match kind {
            BudgetKind::Session => self.session_used,
            BudgetKind::Task => self.task_used,
            BudgetKind::Phase(p) => self.phase_used[p.idx()],
        }
    }

    fn warned_mut(&mut self, kind: BudgetKind) -> &mut bool {
        match kind {
            BudgetKind::Session => &mut self.warned_session,
            BudgetKind::Task => &mut self.warned_task,
            BudgetKind::Phase(p) => &mut self.warned_phase[p.idx()],
        }
    }

    fn kinds_for(phase: BudgetPhase) -> [BudgetKind; 3] {
        [
            BudgetKind::Phase(phase),
            BudgetKind::Task,
            BudgetKind::Session,
        ]
    }

    /// Emit (once per budget) a soft warning if `projected` crosses the
    /// soft fraction. Marks the budget warned so pre-flight + record do
    /// not double-warn for the same crossing.
    fn soft_events(&mut self, phase: BudgetPhase, projected_add: u64) -> Vec<BudgetEvent> {
        let mut events = Vec::new();
        for kind in Self::kinds_for(phase) {
            let limit = self.limits.limit_for(kind);
            if limit == 0 {
                continue;
            }
            let projected = self.used_for(kind).saturating_add(projected_add);
            let fraction = projected as f64 / limit as f64;
            if fraction >= self.limits.soft_fraction && !*self.warned_mut(kind) {
                *self.warned_mut(kind) = true;
                events.push(BudgetEvent::SoftWarning {
                    which: kind,
                    limit,
                    used: projected,
                    fraction,
                });
            }
        }
        events
    }

    /// Pre-flight check (D4-2): refuse when margin-adjusted estimated
    /// input + output reserve would breach the phase, task, or session
    /// hard budget (checked most-specific first). On success returns any
    /// soft warnings triggered by the projection. In no-budget mode
    /// (`enabled = false`) this never refuses; soft warnings remain.
    pub fn preflight(
        &mut self,
        phase: BudgetPhase,
        est_input_tokens: u64,
    ) -> Result<Vec<BudgetEvent>, BudgetExceeded> {
        self.preflight_with_reserve(phase, est_input_tokens, self.limits.output_reserve)
    }

    /// Pre-flight with an explicit output reserve (plan §6.2: the
    /// call's max-output when smaller than the configured reserve,
    /// e.g. the capped 200-token classification fallback).
    pub fn preflight_with_reserve(
        &mut self,
        phase: BudgetPhase,
        est_input_tokens: u64,
        output_reserve: u64,
    ) -> Result<Vec<BudgetEvent>, BudgetExceeded> {
        let needed = preflight_estimate(est_input_tokens).saturating_add(output_reserve);
        if self.limits.enabled {
            for kind in Self::kinds_for(phase) {
                let limit = self.limits.limit_for(kind);
                let used = self.used_for(kind);
                if used.saturating_add(needed) > limit {
                    return Err(BudgetExceeded {
                        which: kind,
                        limit,
                        used,
                        needed,
                    });
                }
            }
        }
        Ok(self.soft_events(phase, needed))
    }

    /// Record actual input+output for a completed call (D4-1). The
    /// record stands even when it breaches; `hard_exceeded` tells the
    /// caller to stop before the next call.
    pub fn record(
        &mut self,
        phase: BudgetPhase,
        input_tokens: u64,
        output_tokens: u64,
    ) -> RecordOutcome {
        let total = input_tokens.saturating_add(output_tokens);
        self.session_used = self.session_used.saturating_add(total);
        self.task_used = self.task_used.saturating_add(total);
        self.phase_used[phase.idx()] = self.phase_used[phase.idx()].saturating_add(total);

        let mut events = self.soft_events(phase, 0);
        let mut hard_exceeded = false;
        if self.limits.enabled {
            for kind in Self::kinds_for(phase) {
                let limit = self.limits.limit_for(kind);
                let used = self.used_for(kind);
                if used > limit {
                    hard_exceeded = true;
                    events.push(BudgetEvent::HardExceeded {
                        which: kind,
                        limit,
                        used,
                    });
                }
            }
        }
        RecordOutcome {
            events,
            hard_exceeded,
        }
    }

    /// `--budget-tokens <n>` (D4-4): override the task budget; phase
    /// caps scale proportionally with a 500-token floor each. Soft
    /// warnings for task/phase budgets re-arm (plan §6.2: warnings
    /// repeat when the budget is raised by override).
    pub fn override_task(&mut self, new_task: u64) {
        let old_task = self.limits.task.max(1);
        let scale = |old: u64| -> u64 {
            ((old as u128 * new_task as u128) / old_task as u128).max(500) as u64
        };
        self.limits.planning = scale(self.limits.planning);
        self.limits.analysis = scale(self.limits.analysis);
        self.limits.validation = scale(self.limits.validation);
        self.limits.reporting = scale(self.limits.reporting);
        self.limits.task = new_task;
        self.warned_task = false;
        self.warned_phase = [false; 4];
    }

    /// `--no-budget` / re-enable hard enforcement (operator-only, D4-4).
    pub fn set_enabled(&mut self, enabled: bool) {
        self.limits.enabled = enabled;
    }

    pub fn remaining(&self, phase: BudgetPhase) -> BudgetRemaining {
        BudgetRemaining {
            session: self.limits.session.saturating_sub(self.session_used),
            task: self.limits.task.saturating_sub(self.task_used),
            phase: self
                .limits
                .phase_limit(phase)
                .saturating_sub(self.phase_used[phase.idx()]),
        }
    }

    pub fn summary(&self) -> BudgetSummary {
        BudgetSummary {
            enabled: self.limits.enabled,
            soft_fraction: self.limits.soft_fraction,
            output_reserve: self.limits.output_reserve,
            estimator_version: ESTIMATOR_VERSION.to_string(),
            session_used: self.session_used,
            session_limit: self.limits.session,
            session_remaining: self.limits.session.saturating_sub(self.session_used),
            task_used: self.task_used,
            task_limit: self.limits.task,
            task_remaining: self.limits.task.saturating_sub(self.task_used),
            phases: BudgetPhase::all()
                .iter()
                .map(|p| PhaseBudgetSummary {
                    phase: *p,
                    used: self.phase_used[p.idx()],
                    limit: self.limits.phase_limit(*p),
                    remaining: self
                        .limits
                        .phase_limit(*p)
                        .saturating_sub(self.phase_used[p.idx()]),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> BudgetLimits {
        BudgetLimits {
            session: 200_000,
            task: 40_000,
            planning: 4_000,
            analysis: 20_000,
            validation: 8_000,
            reporting: 8_000,
            soft_fraction: 0.8,
            output_reserve: 1_024,
            enabled: true,
        }
    }

    #[test]
    fn preflight_applies_margin_and_reserve() {
        let mut t = BudgetTracker::new(limits());
        // analysis cap 20k: est 16_000 -> 18_400 + 1_024 = 19_424 fits.
        assert!(t.preflight(BudgetPhase::Analysis, 16_000).is_ok());
        // est 17_000 -> 19_550 + 1_024 = 20_574 > 20_000 phase cap.
        let err = t.preflight(BudgetPhase::Analysis, 17_000).unwrap_err();
        assert_eq!(err.which, BudgetKind::Phase(BudgetPhase::Analysis));
        assert_eq!(err.limit, 20_000);
        assert_eq!(err.needed, 19_550 + 1_024);
    }

    #[test]
    fn preflight_checks_task_and_session() {
        let mut l = limits();
        l.planning = 100_000; // phase cap not binding
        let mut t = BudgetTracker::new(l).with_seed(199_000, 39_500);
        let err = t.preflight(BudgetPhase::Planning, 1_000).unwrap_err();
        // task: 39_500 + 1_150 + 1_024 > 40_000 (checked before session).
        assert_eq!(err.which, BudgetKind::Task);
        let mut t = BudgetTracker::new(l).with_seed(199_500, 0);
        let err = t.preflight(BudgetPhase::Planning, 1_000).unwrap_err();
        assert_eq!(err.which, BudgetKind::Session);
    }

    #[test]
    fn soft_warning_once_per_budget() {
        let mut t = BudgetTracker::new(limits());
        // Cross analysis soft (16k) via record: 17k total.
        let out = t.record(BudgetPhase::Analysis, 16_000, 1_000);
        assert!(!out.hard_exceeded);
        let soft: Vec<_> = out
            .events
            .iter()
            .filter(|e| matches!(e, BudgetEvent::SoftWarning { .. }))
            .collect();
        assert_eq!(soft.len(), 1, "{:?}", out.events);
        // Further records/preflights do not re-warn for analysis.
        let out = t.record(BudgetPhase::Analysis, 500, 0);
        assert!(
            !out.events.iter().any(|e| matches!(
                e,
                BudgetEvent::SoftWarning {
                    which: BudgetKind::Phase(_),
                    ..
                }
            )),
            "{:?}",
            out.events
        );
        let events = t.preflight(BudgetPhase::Analysis, 100).unwrap();
        assert!(events.is_empty(), "{events:?}");
    }

    #[test]
    fn postcall_hard_exceeded() {
        let mut t = BudgetTracker::new(limits());
        let out = t.record(BudgetPhase::Planning, 4_500, 500); // 5k > 4k cap
        assert!(out.hard_exceeded);
        assert!(out.events.iter().any(|e| matches!(
            e,
            BudgetEvent::HardExceeded {
                which: BudgetKind::Phase(BudgetPhase::Planning),
                ..
            }
        )));
        // Exactly at the limit is not exceeded.
        let mut t = BudgetTracker::new(limits());
        assert!(!t.record(BudgetPhase::Planning, 4_000, 0).hard_exceeded);
    }

    #[test]
    fn phase_isolation() {
        let mut t = BudgetTracker::new(limits());
        t.record(BudgetPhase::Planning, 3_900, 0);
        assert_eq!(t.phase_used(BudgetPhase::Planning), 3_900);
        assert_eq!(t.phase_used(BudgetPhase::Analysis), 0);
        assert_eq!(t.task_used(), 3_900);
        // Planning is nearly exhausted; analysis still has full headroom
        // (minus shared task/session consumption).
        assert!(t.preflight(BudgetPhase::Planning, 100).is_err());
        assert!(t.preflight(BudgetPhase::Analysis, 1_000).is_ok());
        let r = t.remaining(BudgetPhase::Analysis);
        assert_eq!(r.phase, 20_000);
        assert_eq!(r.task, 40_000 - 3_900);
    }

    #[test]
    fn override_scales_phase_caps_with_floor() {
        let mut t = BudgetTracker::new(limits());
        t.override_task(80_000); // double
        assert_eq!(t.limits().task, 80_000);
        assert_eq!(t.limits().planning, 8_000);
        assert_eq!(t.limits().analysis, 40_000);
        let mut t = BudgetTracker::new(limits());
        t.override_task(4_000); // tenth: planning 400 -> floored to 500
        assert_eq!(t.limits().planning, 500);
        assert_eq!(t.limits().analysis, 2_000);
        assert_eq!(t.limits().validation, 800);
    }

    #[test]
    fn no_budget_disables_hard_but_keeps_soft() {
        let mut l = limits();
        l.enabled = false;
        let mut t = BudgetTracker::new(l);
        // Huge preflight never refuses, but soft warnings still fire.
        let events = t.preflight(BudgetPhase::Planning, 1_000_000).unwrap();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, BudgetEvent::SoftWarning { .. })),
            "{events:?}"
        );
        let out = t.record(BudgetPhase::Planning, 1_000_000, 0);
        assert!(!out.hard_exceeded);
        assert!(
            !out.events
                .iter()
                .any(|e| matches!(e, BudgetEvent::HardExceeded { .. }))
        );
    }

    #[test]
    fn seed_and_summary_serializable() {
        let mut t = BudgetTracker::new(limits()).with_seed(50_000, 10_000);
        t.seed_phase(BudgetPhase::Analysis, 6_000);
        t.record(BudgetPhase::Analysis, 1_000, 500);
        assert_eq!(t.session_used(), 51_500);
        assert_eq!(t.task_used(), 11_500);
        assert_eq!(t.phase_used(BudgetPhase::Analysis), 7_500);
        let summary = t.summary();
        let v = serde_json::to_value(&summary).unwrap();
        assert_eq!(v["session_used"], 51_500);
        assert_eq!(v["task_remaining"], 28_500);
        assert_eq!(v["phases"][1]["phase"], "analysis");
        assert_eq!(v["phases"][1]["used"], 7_500);
        assert_eq!(v["estimator_version"], ESTIMATOR_VERSION);
    }

    #[test]
    fn phase_parsing() {
        assert_eq!(
            "analysis".parse::<BudgetPhase>().unwrap(),
            BudgetPhase::Analysis
        );
        assert!("chat".parse::<BudgetPhase>().is_err());
    }
}
