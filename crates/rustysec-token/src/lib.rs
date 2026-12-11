//! Token Optimization Engine core (Phase 4): calibrated estimator,
//! budget tracker, role routing, cache keys — plus pricing math and
//! usage-record construction. Pure decisions only: no provider or
//! storage I/O (plan §4.1).

use rustysec_core::Tier;
use rustysec_core::config::Pricing;
use serde::{Deserialize, Serialize};

pub mod budget;
pub mod cache_key;
pub mod estimator;
pub mod parse_cache;
pub mod routing;

pub use budget::{
    BudgetEvent, BudgetExceeded, BudgetKind, BudgetLimits, BudgetPhase, BudgetRemaining,
    BudgetSummary, BudgetTracker, PhaseBudgetSummary, RecordOutcome,
};
pub use cache_key::{CacheKind, args_contain_secret, cache_key, canonical_json};
pub use estimator::{
    ContentClass, ESTIMATOR_VERSION, PREFLIGHT_MARGIN_PERCENT, classify, estimate_tokens,
    estimate_tokens_class, preflight_estimate,
};
pub use parse_cache::{ParseCache, ParseCacheStats, parse_cache_key};
pub use routing::{EscalationTrigger, Role, RoutingDecision, route};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CostOutcome {
    pub cost_usd: f64,
    /// False when tier pricing is zero/unconfigured: display "cost n/a".
    pub priced: bool,
    /// True when cached_tokens > input_tokens and clamping was applied.
    pub clamped: bool,
}

/// Cost per plan §9.1. Assumes provider input_tokens includes cached input.
pub fn compute_cost(
    pricing: &Pricing,
    tier: Tier,
    input_tokens: u64,
    output_tokens: u64,
    cached_tokens: u64,
) -> CostOutcome {
    let (input_price, output_price) = pricing.for_tier(tier);
    let priced = input_price > 0.0 || output_price > 0.0;
    let clamped = cached_tokens > input_tokens;
    let cached = cached_tokens.min(input_tokens);
    let uncached = input_tokens - cached;
    let cost = (uncached as f64 * input_price
        + cached as f64 * input_price * pricing.cached_input_multiplier
        + output_tokens as f64 * output_price)
        / 1_000_000.0;
    CostOutcome {
        cost_usd: if priced { cost } else { 0.0 },
        priced,
        clamped,
    }
}

pub fn estimate_messages_tokens<'a>(contents: impl Iterator<Item = &'a str>) -> u64 {
    // Small per-message overhead for role/framing.
    contents.map(|c| estimate_tokens(c) + 4).sum()
}

/// One usage record; serializes to schemas/usage-record.schema.json shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageRecord {
    pub schema_version: String,
    pub id: String,
    pub session_id: String,
    pub task_id: String,
    pub agent_id: String,
    pub provider: String,
    pub model: String,
    pub tier: String,
    pub phase: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub estimated_cost_usd: f64,
    pub estimated: bool,
    pub api_calls: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_reason: Option<String>,
    /// Pre-flight estimator figures (Phase 4, plan §11): present only
    /// when an estimate was made before the call, so estimator-vs-
    /// reported delta can be measured where both are known. Additive
    /// JSON fields; absent on pre-Phase-4 records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub est_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub est_output_tokens: Option<u64>,
    pub created_at: String,
}

pub struct RecordParams<'a> {
    pub session_id: &'a str,
    pub task_id: &'a str,
    pub provider: &'a str,
    pub model: &'a str,
    pub tier: Tier,
    /// Budget phase attribution: planning|analysis|validation|reporting.
    pub phase: &'a str,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub estimated: bool,
    pub latency_ms: Option<u64>,
    pub routing_reason: Option<String>,
    pub est_input_tokens: Option<u64>,
    pub est_output_tokens: Option<u64>,
    pub pricing: &'a Pricing,
}

/// Build a record; returns (record, cost outcome) so callers can warn on
/// clamping and render cost-n/a correctly.
pub fn build_record(p: RecordParams<'_>) -> (UsageRecord, CostOutcome) {
    let outcome = compute_cost(
        p.pricing,
        p.tier,
        p.input_tokens,
        p.output_tokens,
        p.cached_tokens,
    );
    let record = UsageRecord {
        schema_version: "usage-record/v1".to_string(),
        id: rustysec_core::new_id("usage"),
        session_id: p.session_id.to_string(),
        task_id: p.task_id.to_string(),
        agent_id: "main".to_string(),
        provider: p.provider.to_string(),
        model: p.model.to_string(),
        tier: p.tier.as_str().to_string(),
        phase: p.phase.to_string(),
        input_tokens: p.input_tokens,
        output_tokens: p.output_tokens,
        cached_tokens: p.cached_tokens,
        estimated_cost_usd: outcome.cost_usd,
        estimated: p.estimated,
        api_calls: 1,
        latency_ms: p.latency_ms,
        routing_reason: p.routing_reason,
        est_input_tokens: p.est_input_tokens,
        est_output_tokens: p.est_output_tokens,
        created_at: rustysec_core::now_rfc3339(),
    };
    (record, outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pricing() -> Pricing {
        Pricing {
            standard_input: 1.0,  // $1 / 1M
            standard_output: 2.0, // $2 / 1M
            cached_input_multiplier: 0.1,
            ..Default::default()
        }
    }

    #[test]
    fn cost_with_cached_tokens() {
        // 1834 in (1200 cached), 412 out:
        // (634*1 + 1200*0.1 + 412*2)/1e6 = (634+120+824)/1e6
        let o = compute_cost(&pricing(), Tier::Standard, 1834, 412, 1200);
        assert!(o.priced && !o.clamped);
        assert!((o.cost_usd - 0.001578).abs() < 1e-12, "{}", o.cost_usd);
    }

    #[test]
    fn zero_pricing_is_unpriced_not_free() {
        let o = compute_cost(&Pricing::default(), Tier::Standard, 1000, 1000, 0);
        assert!(!o.priced);
        assert_eq!(o.cost_usd, 0.0);
    }

    #[test]
    fn cached_over_input_clamps() {
        let o = compute_cost(&pricing(), Tier::Standard, 100, 0, 500);
        assert!(o.clamped);
        assert!(o.cost_usd >= 0.0);
        // cached clamped to 100: 100*1*0.1/1e6
        assert!((o.cost_usd - 0.00001).abs() < 1e-12);
    }

    #[test]
    fn estimation_and_record_shape() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        let p = pricing();
        let (rec, _) = build_record(RecordParams {
            session_id: "sess_ABC",
            task_id: "task_ABC",
            provider: "openai-compatible",
            model: "m",
            tier: Tier::Standard,
            phase: "planning",
            input_tokens: 10,
            output_tokens: 5,
            cached_tokens: 0,
            estimated: true,
            latency_ms: Some(42),
            routing_reason: Some("default-tier".into()),
            est_input_tokens: Some(12),
            est_output_tokens: None,
            pricing: &p,
        });
        let v = serde_json::to_value(&rec).unwrap();
        for key in [
            "schema_version",
            "session_id",
            "task_id",
            "provider",
            "model",
            "tier",
            "phase",
            "input_tokens",
            "output_tokens",
            "cached_tokens",
            "estimated_cost_usd",
            "estimated",
        ] {
            assert!(v.get(key).is_some(), "missing {key}");
        }
        assert_eq!(v["schema_version"], "usage-record/v1");
        assert_eq!(v["phase"], "planning");
        assert_eq!(v["est_input_tokens"], 12);
        assert!(
            v.get("est_output_tokens").is_none(),
            "additive field omitted when unknown"
        );
        assert!(rec.id.starts_with("usage_"));
    }
}
