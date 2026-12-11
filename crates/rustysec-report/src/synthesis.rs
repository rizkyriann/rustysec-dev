//! Phase 11 Wave F synthesis (deep-hunting plan §9, DH-18):
//! deterministic chaining/correlation over the engagement graph +
//! findings, transparent intent prioritization, and the engagement
//! coverage/proof summary consumed by CLI, TUI, reporting, and the
//! benchmark. Zero LLM tokens by construction.
//!
//! Proof-per-link rule (DH-18): a chain is `validated` only when
//! every finding link is bound to recorded proof (proxy capture or
//! validation-engine evidence, DH-10) and at least one finding link
//! exists. Asset links are graph observations written deterministically
//! after the policy gate; they are labeled `asset-observed`, never
//! presented as vulnerability proof. LLM chain hypotheses are
//! accepted only through [`validate_llm_chain`], which recomputes
//! proof state from stored proof — the model cannot assert proof,
//! severity, or validation, and its chains stay `unverified` until
//! every link independently meets the same proof rule.

use rustysec_core::redact::redact;
use rustysec_storage::{AssetEdgeRow, AssetRow, CoverageGap, CoverageRow, IntentRow, Store};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// One finding as synthesis sees it (no detail body, no secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthesisFinding {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub asset: String,
    pub asset_id: Option<String>,
    /// Derived deterministically: coverage-cell class for the asset,
    /// else title/rule keyword mapping. `None` = unclassified.
    pub vuln_class: Option<String>,
    pub proof_ids: Vec<String>,
    /// Latest retester verdict, if any.
    pub retest_verdict: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainLink {
    /// Role in the chain (entry / weakness / reachable / impact …).
    pub role: String,
    pub label: String,
    pub finding_id: Option<String>,
    pub asset_id: Option<String>,
    pub asset: String,
    pub vuln_class: Option<String>,
    pub proof_ids: Vec<String>,
    /// proof-bound | missing-proof | asset-observed
    pub proof_state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainHypothesis {
    pub schema_version: String,
    /// Deterministic id: hash of rule + link identities.
    pub id: String,
    pub rule: String,
    pub title: String,
    /// validated (proof per finding link) | unverified
    pub status: String,
    /// deterministic | llm-hypothesis
    pub source: String,
    pub severity_hint: String,
    pub links: Vec<ChainLink>,
    /// Human-readable proof still needed, one entry per unproven link.
    pub missing_proof: Vec<String>,
    pub rationale: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageSummary {
    pub applicable_cells: u64,
    pub tested_cells: u64,
    pub gap_cells: u64,
    /// tested / applicable × 100, one decimal; 0 when none applicable.
    pub tested_percent: f64,
    pub by_state: BTreeMap<String, u64>,
    /// vuln_class → (tested, applicable) over unauth+auth dimensions.
    pub by_class: BTreeMap<String, (u64, u64)>,
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProofSummary {
    pub findings_total: u64,
    pub validated_findings: u64,
    pub proof_bound_validated: u64,
    /// proof-bound validated / validated × 100 (100 when none validated
    /// is reported as 0 with counts, never as a claim).
    pub proof_bound_percent: f64,
    pub findings_with_proof: u64,
    pub proof_rows: u64,
    pub retests_by_verdict: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreComponents {
    pub asset_value: i64,
    pub coverage_gap: i64,
    pub signal_strength: i64,
    pub cost_efficiency: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoredIntent {
    pub intent_id: String,
    pub kind: String,
    pub status: String,
    pub asset: Option<String>,
    pub asset_kind: Option<String>,
    pub vuln_class: Option<String>,
    pub risk_class: String,
    pub base_priority: i64,
    pub score: i64,
    pub components: ScoreComponents,
    /// Rough envelope/context cost class estimate (est. tokens),
    /// disclosed as an estimate, not a measurement.
    pub estimated_cost_tokens: u64,
    pub reasons: Vec<String>,
}

/// One asset worth operator attention, scored deterministically
/// from observed signals (canonical features + findings + gaps).
/// Foundation for the interactive "interesting — continue testing?"
/// pause: reasons are evidence-based, never model-asserted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterestingAsset {
    pub asset_id: String,
    pub asset: String,
    pub kind: String,
    /// 0–100 deterministic interest score.
    pub score: i64,
    pub reasons: Vec<String>,
    /// Relevant untested vuln classes for this asset.
    pub suggested_classes: Vec<String>,
}

/// Everything Wave F surfaces render for one engagement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngagementSynthesis {
    pub schema_version: String,
    pub engagement_id: String,
    pub engagement_name: String,
    pub assets_total: u64,
    pub assets_by_kind: BTreeMap<String, u64>,
    pub coverage: CoverageSummary,
    pub proof: ProofSummary,
    pub chains: Vec<ChainHypothesis>,
    pub chains_validated: u64,
    pub chains_unverified: u64,
    pub prioritized_intents: Vec<ScoredIntent>,
    #[serde(default)]
    pub interesting_assets: Vec<InterestingAsset>,
    pub open_intents: u64,
    pub awaiting_approval: u64,
    pub budget_tokens: Option<u64>,
    pub usage_tokens: u64,
    pub note: String,
}

impl Default for EngagementSynthesis {
    fn default() -> Self {
        Self {
            schema_version: "engagement-synthesis/v1".into(),
            engagement_id: String::new(),
            engagement_name: String::new(),
            assets_total: 0,
            assets_by_kind: BTreeMap::new(),
            coverage: CoverageSummary::default(),
            proof: ProofSummary::default(),
            chains: Vec::new(),
            chains_validated: 0,
            chains_unverified: 0,
            prioritized_intents: Vec::new(),
            interesting_assets: Vec::new(),
            open_intents: 0,
            awaiting_approval: 0,
            budget_tokens: None,
            usage_tokens: 0,
            note: String::new(),
        }
    }
}

const SENSITIVE_MARKERS: &[&str] = &[
    "admin", "account", "user", "profile", "billing", "payment", "order", "invoice", "settings",
    "password", "token", "session", "auth", "login", "api", "internal", "private", "export",
    "download", "upload",
];

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn host_of(canonical: &str) -> String {
    let rest = canonical.split("://").last().unwrap_or(canonical);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or(rest)
        .split(':')
        .next()
        .unwrap_or(rest)
        .to_ascii_lowercase()
}

fn is_internal_asset(asset: &AssetRow) -> bool {
    let host = host_of(&asset.canonical);
    host == "localhost"
        || host.ends_with(".internal")
        || host.ends_with(".local")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.starts_with("127.")
        || (host.starts_with("172.")
            && host
                .split('.')
                .nth(1)
                .and_then(|o| o.parse::<u8>().ok())
                .is_some_and(|o| (16..=31).contains(&o)))
}

/// Deterministic vuln-class derivation from title/rule text. Order
/// matters: specific classes before generic ones.
pub fn derive_vuln_class(title: &str, rule_id: Option<&str>) -> Option<String> {
    let text = format!("{} {}", title, rule_id.unwrap_or("")).to_ascii_lowercase();
    let table: &[(&[&str], &str)] = &[
        (&["subdomain takeover", "takeover"], "subdomain-takeover"),
        (&["ssrf", "server-side request forgery"], "ssrf"),
        (&["ssti", "template injection"], "ssti"),
        (&["sql injection", "sqli"], "sqli"),
        (&["idor", "broken access", "insecure direct object"], "idor"),
        (&["xss", "cross-site scripting"], "xss"),
        (&["open redirect", "open-redirect"], "open-redirect"),
        (&["csrf", "cross-site request forgery"], "csrf"),
        (&["secret", "api key", "credential", "hardcoded"], "secrets"),
        (&["cve-", "known vulnerability", "outdated"], "cve"),
        (&["race condition", "race"], "race"),
        (&["cache"], "cache"),
        (&["smuggling", "desync"], "smuggling"),
        (&["lfi", "local file inclusion", "path traversal"], "lfi"),
        (&["rce", "remote code", "command injection"], "rce"),
        (&["cors"], "cors"),
        (
            &["exposed file", "exposed-file", ".git", ".env"],
            "exposed-file",
        ),
        (&["auth", "session", "login"], "auth"),
        (
            &["misconfig", "security header", "missing header"],
            "misconfig",
        ),
        (
            &["information disclosure", "info-disclosure", "disclosure"],
            "info-disclosure",
        ),
    ];
    for (needles, class) in table {
        if needles.iter().any(|n| text.contains(n)) {
            return Some((*class).to_string());
        }
    }
    None
}

fn finding_link(role: &str, f: &SynthesisFinding) -> ChainLink {
    ChainLink {
        role: role.into(),
        label: redact(&f.title).chars().take(160).collect(),
        finding_id: Some(f.id.clone()),
        asset_id: f.asset_id.clone(),
        asset: redact(&f.asset),
        vuln_class: f.vuln_class.clone(),
        proof_ids: f.proof_ids.clone(),
        proof_state: if f.proof_ids.is_empty() {
            "missing-proof".into()
        } else {
            "proof-bound".into()
        },
    }
}

fn asset_link(role: &str, a: &AssetRow, label: &str) -> ChainLink {
    ChainLink {
        role: role.into(),
        label: label.into(),
        finding_id: None,
        asset_id: Some(a.id.clone()),
        asset: redact(&a.canonical),
        vuln_class: None,
        proof_ids: Vec::new(),
        proof_state: "asset-observed".into(),
    }
}

fn finish_chain(
    rule: &str,
    title: String,
    source: &str,
    rationale: String,
    links: Vec<ChainLink>,
    findings: &BTreeMap<&str, &SynthesisFinding>,
) -> ChainHypothesis {
    let mut missing = Vec::new();
    let mut finding_links = 0u64;
    let mut max_sev = 0u8;
    for link in &links {
        if let Some(fid) = &link.finding_id {
            finding_links += 1;
            if let Some(f) = findings.get(fid.as_str()) {
                max_sev = max_sev.max(severity_rank(&f.severity));
            }
            if link.proof_state != "proof-bound" {
                missing.push(format!(
                    "finding {fid} ({}) has no bound proof; bind a proxy capture or run findings validate",
                    link.label
                ));
            }
        }
    }
    let validated = finding_links > 0 && missing.is_empty();
    let identity = format!(
        "{rule}|{}",
        links
            .iter()
            .map(|l| {
                l.finding_id
                    .clone()
                    .or_else(|| l.asset_id.clone())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>()
            .join(",")
    );
    let hash = Sha256::digest(identity.as_bytes());
    let id = format!(
        "chain_{}",
        hash.iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    ChainHypothesis {
        schema_version: "chain/v1".into(),
        id,
        rule: rule.into(),
        title,
        status: if validated { "validated" } else { "unverified" }.into(),
        source: source.into(),
        severity_hint: ["info", "low", "medium", "high", "critical"][max_sev as usize].into(),
        links,
        missing_proof: missing,
        rationale,
    }
}

/// Deterministic correlation rules over graph + findings (plan §9).
/// False-positive/rejected findings never form links. Output is
/// capped and sorted validated-first, then severity.
pub fn correlate(
    assets: &[AssetRow],
    _edges: &[AssetEdgeRow],
    findings: &[SynthesisFinding],
) -> Vec<ChainHypothesis> {
    let live: Vec<&SynthesisFinding> = findings
        .iter()
        .filter(|f| {
            !matches!(
                f.status.as_str(),
                "rejected-false-positive" | "false-positive"
            )
        })
        .collect();
    let by_id: BTreeMap<&str, &SynthesisFinding> =
        live.iter().map(|f| (f.id.as_str(), *f)).collect();
    let asset_by_id: BTreeMap<&str, &AssetRow> =
        assets.iter().map(|a| (a.id.as_str(), a)).collect();
    let by_class = |class: &str| -> Vec<&SynthesisFinding> {
        live.iter()
            .filter(|f| f.vuln_class.as_deref() == Some(class))
            .copied()
            .collect()
    };
    let mut chains: Vec<ChainHypothesis> = Vec::new();

    // R1: exposed service + known CVE + reachable endpoint (same host).
    for f in by_class("cve") {
        let host = host_of(&f.asset);
        let service = assets
            .iter()
            .find(|a| a.kind == "service" && host_of(&a.canonical) == host);
        let endpoint = assets
            .iter()
            .find(|a| a.kind == "endpoint" && host_of(&a.canonical) == host);
        if let (Some(service), Some(endpoint)) = (service, endpoint) {
            chains.push(finish_chain(
                "exposed-service-cve-endpoint",
                format!("Exposed service with known CVE reachable via endpoint on {host}"),
                "deterministic",
                "service asset, CVE finding, and endpoint asset share one host in the engagement graph".into(),
                vec![
                    asset_link("entry", service, "exposed service (graph observation)"),
                    finding_link("weakness", f),
                    asset_link("reachable", endpoint, "reachable endpoint (graph observation)"),
                ],
                &by_id,
            ));
        }
    }

    // R2: SSRF + internal service asset.
    let internal: Vec<&AssetRow> = assets
        .iter()
        .filter(|a| matches!(a.kind.as_str(), "service" | "host") && is_internal_asset(a))
        .collect();
    for f in by_class("ssrf") {
        if let Some(target) = internal.first() {
            chains.push(finish_chain(
                "ssrf-internal-service",
                "SSRF reaching an internal service asset".into(),
                "deterministic",
                "SSRF finding plus an internal/loopback service or host asset in the graph; callback receipt alone is egress evidence, not exploitable-SSRF proof".into(),
                vec![
                    finding_link("weakness", f),
                    asset_link("reachable", target, "internal service/host (graph observation)"),
                ],
                &by_id,
            ));
        }
    }

    // R3: IDOR + sensitive endpoint.
    for f in by_class("idor") {
        let asset_text = f.asset.to_ascii_lowercase();
        let sensitive = SENSITIVE_MARKERS.iter().any(|m| asset_text.contains(m));
        let endpoint = f
            .asset_id
            .as_deref()
            .and_then(|id| asset_by_id.get(id).copied())
            .filter(|a| a.kind == "endpoint")
            .or_else(|| {
                assets.iter().find(|a| {
                    a.kind == "endpoint"
                        && host_of(&a.canonical) == host_of(&f.asset)
                        && SENSITIVE_MARKERS
                            .iter()
                            .any(|m| a.canonical.to_ascii_lowercase().contains(m))
                })
            });
        if sensitive || endpoint.is_some() {
            let mut links = vec![finding_link("weakness", f)];
            if let Some(endpoint) = endpoint {
                links.push(asset_link(
                    "impact",
                    endpoint,
                    "sensitive endpoint (graph observation)",
                ));
            }
            chains.push(finish_chain(
                "idor-sensitive-endpoint",
                "IDOR on a sensitive endpoint".into(),
                "deterministic",
                "IDOR finding targets an endpoint whose path indicates account/admin/payment data"
                    .into(),
                links,
                &by_id,
            ));
        }
    }

    // R4: leaked secret + authenticated surface (auth finding or
    // authenticated endpoint asset on the same host).
    for f in by_class("secrets") {
        let host = host_of(&f.asset);
        let auth_finding = by_class("auth")
            .into_iter()
            .find(|a| host_of(&a.asset) == host);
        let auth_endpoint = assets.iter().find(|a| {
            a.kind == "endpoint"
                && host_of(&a.canonical) == host
                && ["auth", "login", "account", "admin"]
                    .iter()
                    .any(|m| a.canonical.to_ascii_lowercase().contains(m))
        });
        if auth_finding.is_some() || auth_endpoint.is_some() {
            let mut links = vec![finding_link("weakness", f)];
            if let Some(a) = auth_finding {
                links.push(finding_link("impact", a));
            } else if let Some(endpoint) = auth_endpoint {
                links.push(asset_link(
                    "impact",
                    endpoint,
                    "authenticated surface (graph observation)",
                ));
            }
            chains.push(finish_chain(
                "secret-authenticated-surface",
                "Leaked secret with an authenticated surface on the same host".into(),
                "deterministic",
                "secret-pattern finding plus auth surface; the secret value is never stored or shown".into(),
                links,
                &by_id,
            ));
        }
    }

    // R5: open redirect + auth endpoint (phishing / OAuth flow abuse).
    for f in by_class("open-redirect") {
        let host = host_of(&f.asset);
        let auth_endpoint = assets.iter().find(|a| {
            a.kind == "endpoint"
                && host_of(&a.canonical) == host
                && ["auth", "login", "oauth", "sso"]
                    .iter()
                    .any(|m| a.canonical.to_ascii_lowercase().contains(m))
        });
        if let Some(endpoint) = auth_endpoint {
            chains.push(finish_chain(
                "open-redirect-auth",
                "Open redirect beside an authentication endpoint".into(),
                "deterministic",
                "open-redirect finding on a host that also exposes an auth/login endpoint".into(),
                vec![
                    finding_link("weakness", f),
                    asset_link("impact", endpoint, "auth endpoint (graph observation)"),
                ],
                &by_id,
            ));
        }
    }

    // R6: same-host multi-class correlation (≥2 distinct classes).
    let mut by_host: BTreeMap<String, Vec<&SynthesisFinding>> = BTreeMap::new();
    for f in &live {
        if f.vuln_class.is_some() {
            by_host.entry(host_of(&f.asset)).or_default().push(f);
        }
    }
    for (host, group) in by_host {
        let classes: BTreeSet<&str> = group
            .iter()
            .filter_map(|f| f.vuln_class.as_deref())
            .collect();
        if classes.len() >= 2 {
            // One link per class (highest severity first), cap 5.
            let mut picked: Vec<&SynthesisFinding> = Vec::new();
            for class in &classes {
                if let Some(best) = group
                    .iter()
                    .filter(|f| f.vuln_class.as_deref() == Some(*class))
                    .max_by_key(|f| severity_rank(&f.severity))
                {
                    picked.push(best);
                }
            }
            picked.sort_by_key(|f| std::cmp::Reverse(severity_rank(&f.severity)));
            picked.truncate(5);
            chains.push(finish_chain(
                "same-host-multi-class",
                format!(
                    "Multiple vuln classes on {host}: {}",
                    classes.iter().copied().collect::<Vec<_>>().join(", ")
                ),
                "deterministic",
                "distinct vuln classes observed on one host; correlation is a hypothesis until each finding link is proof-bound".into(),
                picked.iter().map(|f| finding_link("weakness", f)).collect(),
                &by_id,
            ));
        }
    }

    chains.sort_by(|a, b| {
        (b.status == "validated")
            .cmp(&(a.status == "validated"))
            .then(severity_rank(&b.severity_hint).cmp(&severity_rank(&a.severity_hint)))
            .then(a.id.cmp(&b.id))
    });
    chains.dedup_by(|a, b| a.id == b.id);
    chains.truncate(50);
    chains
}

/// Validate an untrusted LLM chain hypothesis (DH-18). Input shape:
/// `{"title": "...", "finding_ids": ["find_…", …], "asset_ids": […]}`.
/// Unknown ids are dropped with disclosure in `missing_proof`;
/// fewer than two surviving links rejects the hypothesis (`None`).
/// Status is recomputed from stored proof — a model claim of
/// "validated" in the input is ignored.
pub fn validate_llm_chain(
    proposal: &serde_json::Value,
    assets: &[AssetRow],
    findings: &[SynthesisFinding],
) -> Option<ChainHypothesis> {
    let by_id: BTreeMap<&str, &SynthesisFinding> = findings
        .iter()
        .filter(|f| {
            !matches!(
                f.status.as_str(),
                "rejected-false-positive" | "false-positive"
            )
        })
        .map(|f| (f.id.as_str(), f))
        .collect();
    let asset_by_id: BTreeMap<&str, &AssetRow> =
        assets.iter().map(|a| (a.id.as_str(), a)).collect();
    let mut links = Vec::new();
    let mut dropped = Vec::new();
    for id in proposal
        .get("finding_ids")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .take(8)
    {
        match by_id.get(id) {
            Some(f) => links.push(finding_link("weakness", f)),
            None => dropped.push(format!("model cited unknown finding {id}; link dropped")),
        }
    }
    for id in proposal
        .get("asset_ids")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .take(8)
    {
        match asset_by_id.get(id) {
            Some(a) => links.push(asset_link(
                "reachable",
                a,
                "asset cited by model hypothesis",
            )),
            None => dropped.push(format!("model cited unknown asset {id}; link dropped")),
        }
    }
    if links.len() < 2 || !links.iter().any(|l| l.finding_id.is_some()) {
        return None;
    }
    let title = proposal
        .get("title")
        .and_then(|v| v.as_str())
        .map(|t| redact(t).chars().take(160).collect::<String>())
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| "LLM chain hypothesis (unverified)".into());
    let mut chain = finish_chain(
        "llm-hypothesis",
        title,
        "llm-hypothesis",
        "model-proposed correlation, labeled unverified; proof state recomputed from stored proof, model assertions ignored".into(),
        links,
        &by_id,
    );
    chain.missing_proof.extend(dropped);
    Some(chain)
}

/// Transparent intent score (plan §9): every component is a disclosed
/// table lookup, never a black box.
/// score = asset_value (0–25) + coverage_gap (0–25)
///       + signal_strength (0–35) + cost_efficiency (0–15).
#[allow(clippy::too_many_arguments)]
pub fn score_intent_candidate(
    kind: &str,
    asset_kind: Option<&str>,
    asset_canonical: Option<&str>,
    vuln_class: Option<&str>,
    risk_class: &str,
    base_priority: i64,
    coverage_state: Option<&str>,
    has_unverified_finding: bool,
) -> (i64, ScoreComponents, u64, Vec<String>) {
    let canonical = asset_canonical.unwrap_or("").to_ascii_lowercase();
    let sensitive = SENSITIVE_MARKERS.iter().any(|m| canonical.contains(m));
    let asset_value = match asset_kind {
        Some("endpoint") if sensitive => 25,
        Some("endpoint") if canonical.contains('?') => 22,
        Some("parameter") => 22,
        Some("endpoint") => 20,
        Some("service") => 20,
        Some("subdomain") | Some("host") => 15,
        Some("domain") => 12,
        Some("technology") | Some("package") => 10,
        Some("file") => 8,
        _ => 10,
    };
    let coverage_gap = match coverage_state {
        Some("untested") => 25,
        Some("finding") => 20,
        Some("queued") => 15,
        Some("validated") => 5,
        Some("tested-clean") | Some("false-positive") | Some("not-applicable") => 0,
        _ if vuln_class.is_some() => 20,
        _ => 12,
    };
    let mut signal = (base_priority.clamp(0, 100) * 35) / 100;
    if has_unverified_finding {
        signal = (signal + 5).min(35);
    }
    let (cost_efficiency, estimated_cost_tokens) = match risk_class {
        "read-only" => (15, 0),
        "network-passive" => (15, 900),
        "network-active" => (10, 1_200),
        "intrusive" => (5, 850),
        _ => (5, 1_200),
    };
    let components = ScoreComponents {
        asset_value,
        coverage_gap,
        signal_strength: signal,
        cost_efficiency,
    };
    let score = asset_value + coverage_gap + signal + cost_efficiency;
    let reasons = vec![
        format!(
            "asset_value={asset_value} ({} asset{})",
            asset_kind.unwrap_or("unknown"),
            if sensitive { ", sensitive path" } else { "" }
        ),
        format!(
            "coverage_gap={coverage_gap} (state {})",
            coverage_state.unwrap_or("exploration/no class")
        ),
        format!(
            "signal_strength={signal} (base priority {base_priority}{})",
            if has_unverified_finding {
                " + unverified finding on asset"
            } else {
                ""
            }
        ),
        format!(
            "cost_efficiency={cost_efficiency} ({risk_class}, est. {estimated_cost_tokens} envelope tokens)"
        ),
        format!("kind={kind} class={}", vuln_class.unwrap_or("-")),
    ];
    (score, components, estimated_cost_tokens, reasons)
}

/// Deterministic interest scoring: which assets deserve the
/// operator's attention first, and why. Signals are observed
/// canonical features, unverified findings, and untested relevant
/// classes. Static assets are excluded; scores are disclosed with
/// their reasons, never a black box.
pub fn interesting_assets(
    assets: &[AssetRow],
    findings: &[SynthesisFinding],
    gaps: &[CoverageGap],
    limit: usize,
) -> Vec<InterestingAsset> {
    let mut gap_classes: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for gap in gaps {
        gap_classes
            .entry(gap.asset_id.as_str())
            .or_default()
            .insert(gap.vuln_class.as_str());
    }
    let mut findings_by_asset: BTreeMap<&str, Vec<&SynthesisFinding>> = BTreeMap::new();
    for f in findings {
        if let Some(id) = f.asset_id.as_deref() {
            findings_by_asset.entry(id).or_default().push(f);
        }
    }
    let mut out: Vec<InterestingAsset> = Vec::new();
    for asset in assets {
        if asset.kind == "endpoint" && rustysec_core::coverage::is_static_asset(&asset.canonical) {
            continue;
        }
        let lower = asset.canonical.to_ascii_lowercase();
        let mut score: i64 = 0;
        let mut reasons: Vec<String> = Vec::new();
        let asset_findings = findings_by_asset
            .get(asset.id.as_str())
            .cloned()
            .unwrap_or_default();
        let unverified: Vec<&&SynthesisFinding> = asset_findings
            .iter()
            .filter(|f| matches!(f.status.as_str(), "unverified" | "candidate"))
            .collect();
        if !unverified.is_empty() {
            score += 35;
            reasons.push(format!(
                "{} unverified finding(s): {}",
                unverified.len(),
                redact(&unverified[0].title)
                    .chars()
                    .take(80)
                    .collect::<String>()
            ));
        }
        if asset_findings.iter().any(|f| f.status == "validated") {
            score += 25;
            reasons.push("validated finding on this asset".into());
        }
        for (markers, points, reason) in [
            (
                &[".git", ".env", "backup", ".sql", "config.php", "phpinfo"][..],
                30,
                "sensitive file exposure marker in path",
            ),
            (
                &["admin", "dashboard", "manage", "console"][..],
                20,
                "administrative surface",
            ),
            (
                &["login", "auth", "password", "reset", "register"][..],
                15,
                "authentication surface",
            ),
            (
                &["upload", "import", "export", "download"][..],
                15,
                "file transfer surface",
            ),
            (&["api", "graphql", "v1/", "v2/"][..], 10, "API surface"),
            (
                &["payment", "billing", "checkout", "transfer", "order"][..],
                15,
                "transactional surface",
            ),
        ] {
            if markers.iter().any(|m| lower.contains(m)) {
                score += points;
                reasons.push(reason.into());
            }
        }
        if rustysec_core::coverage::is_parameterized(&asset.kind, &asset.canonical) {
            score += 15;
            reasons.push("parameterized endpoint (injection surface)".into());
            if rustysec_core::coverage::class_applicable(&asset.kind, &asset.canonical, "idor") {
                score += 10;
                reasons.push("object-reference parameter (IDOR surface)".into());
            }
        }
        if rustysec_core::coverage::is_js_asset(&asset.canonical) {
            score += 10;
            reasons.push("JavaScript bundle (endpoint/secret mining)".into());
        }
        let suggested: Vec<String> = gap_classes
            .get(asset.id.as_str())
            .map(|set| set.iter().map(|c| c.to_string()).collect())
            .unwrap_or_default();
        if !suggested.is_empty() && score > 0 {
            score += (suggested.len() as i64).min(10);
            reasons.push(format!(
                "{} relevant class(es) untested: {}",
                suggested.len(),
                suggested.join(", ")
            ));
        }
        if score >= 20 {
            out.push(InterestingAsset {
                asset_id: asset.id.clone(),
                asset: redact(&asset.canonical),
                kind: asset.kind.clone(),
                score: score.min(100),
                reasons,
                suggested_classes: suggested,
            });
        }
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then(a.asset.cmp(&b.asset)));
    out.truncate(limit);
    out
}

pub fn coverage_summary(
    assets: &[AssetRow],
    cells: &[CoverageRow],
    gaps: &[CoverageGap],
) -> CoverageSummary {
    let mut by_state: BTreeMap<String, u64> = BTreeMap::new();
    for cell in cells {
        *by_state.entry(cell.state.clone()).or_default() += 1;
    }
    // Applicable = relevance-filtered (class, auth-state) cells,
    // the same derivation coverage_gaps uses (static assets carry
    // no cells; auth dimension only where it changes the test).
    // Gaps passed in must come from coverage_gaps with both auth
    // states; tested = applicable − gaps.
    let mut by_class: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut applicable = 0u64;
    for asset in assets {
        for (class, _auth) in
            rustysec_core::coverage::applicable_cells(&asset.kind, &asset.canonical)
        {
            applicable += 1;
            by_class.entry(class.to_string()).or_default().1 += 1;
        }
    }
    let gap_cells = gaps.len() as u64;
    for gap in gaps {
        by_class.entry(gap.vuln_class.clone()).or_default().0 += 1;
    }
    // by_class currently holds gap counts in .0; convert to tested.
    for (tested, total) in by_class.values_mut() {
        *tested = total.saturating_sub(*tested);
    }
    let tested = applicable.saturating_sub(gap_cells);
    CoverageSummary {
        applicable_cells: applicable,
        tested_cells: tested,
        gap_cells,
        tested_percent: if applicable == 0 {
            0.0
        } else {
            (tested as f64 * 1000.0 / applicable as f64).round() / 10.0
        },
        by_state,
        by_class,
        note: "tested-clean means tested with evidence, not secure; applicable = relevance-filtered asset x class x auth-state cells (static assets excluded)".into(),
    }
}

pub fn proof_summary(findings: &[SynthesisFinding]) -> ProofSummary {
    let validated: Vec<&SynthesisFinding> = findings
        .iter()
        .filter(|f| f.status == "validated")
        .collect();
    let proof_bound = validated.iter().filter(|f| !f.proof_ids.is_empty()).count() as u64;
    let mut retests: BTreeMap<String, u64> = BTreeMap::new();
    for f in findings {
        if let Some(v) = &f.retest_verdict {
            *retests.entry(v.clone()).or_default() += 1;
        }
    }
    ProofSummary {
        findings_total: findings.len() as u64,
        validated_findings: validated.len() as u64,
        proof_bound_validated: proof_bound,
        proof_bound_percent: if validated.is_empty() {
            0.0
        } else {
            (proof_bound as f64 * 1000.0 / validated.len() as f64).round() / 10.0
        },
        findings_with_proof: findings.iter().filter(|f| !f.proof_ids.is_empty()).count() as u64,
        proof_rows: findings.iter().map(|f| f.proof_ids.len() as u64).sum(),
        retests_by_verdict: retests,
    }
}

/// Load one engagement's synthesis from storage (offline, zero
/// tokens). Caps are disclosed in the note when hit.
pub fn from_store(
    store: &Store,
    engagement_ref: &str,
) -> Result<EngagementSynthesis, rustysec_storage::StorageError> {
    let eng = store.get_engagement(engagement_ref)?;
    let assets = store.list_assets(&eng.id, None, 100_000)?;
    let edges = store.list_edges(&eng.id, 100_000)?;
    let cells = store.list_coverage(&eng.id, 1_000_000)?;
    let gaps = store.coverage_gaps(
        &eng.id,
        &["unauthenticated".to_string(), "authenticated".to_string()],
        1_000_000,
    )?;
    let intents = store.list_intents(Some(&eng.id), None, 100_000)?;
    let raw_findings = store.list_engagement_findings(&eng.id, None, 500)?;

    // Coverage-derived class per asset (finding/validated cells win).
    let mut class_by_asset: BTreeMap<String, String> = BTreeMap::new();
    for cell in &cells {
        if matches!(cell.state.as_str(), "finding" | "validated") {
            class_by_asset
                .entry(cell.asset_id.clone())
                .or_insert_with(|| cell.vuln_class.clone());
        }
    }
    let mut findings: Vec<SynthesisFinding> = Vec::new();
    for f in &raw_findings {
        let proof_ids: Vec<String> = store
            .list_proof(&f.id)
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.id)
            .collect();
        let retest_verdict = store
            .list_retests(&f.id)
            .unwrap_or_default()
            .last()
            .map(|r| r.verdict.clone());
        let vuln_class = f
            .asset_id
            .as_ref()
            .and_then(|id| class_by_asset.get(id).cloned())
            .or_else(|| derive_vuln_class(&f.title, f.rule_id.as_deref()));
        findings.push(SynthesisFinding {
            id: f.id.clone(),
            title: f.title.clone(),
            severity: f.severity.clone(),
            status: f.status.clone(),
            asset: f.asset.clone(),
            asset_id: f.asset_id.clone(),
            vuln_class,
            proof_ids,
            retest_verdict,
        });
    }

    let chains = correlate(&assets, &edges, &findings);
    let asset_by_id: BTreeMap<&str, &AssetRow> =
        assets.iter().map(|a| (a.id.as_str(), a)).collect();
    let cell_state: BTreeMap<(String, String, String), String> = cells
        .iter()
        .map(|c| {
            (
                (
                    c.asset_id.clone(),
                    c.vuln_class.clone(),
                    c.auth_state.clone(),
                ),
                c.state.clone(),
            )
        })
        .collect();
    let unverified_assets: BTreeSet<String> = findings
        .iter()
        .filter(|f| matches!(f.status.as_str(), "unverified" | "candidate"))
        .filter_map(|f| f.asset_id.clone())
        .collect();

    let mut scored: Vec<ScoredIntent> = intents
        .iter()
        .filter(|i| {
            matches!(
                i.status.as_str(),
                "proposed" | "approved" | "claimed" | "running" | "blocked"
            )
        })
        .map(|intent| score_stored_intent(intent, &asset_by_id, &cell_state, &unverified_assets))
        .collect();
    scored.sort_by(|a, b| b.score.cmp(&a.score).then(a.intent_id.cmp(&b.intent_id)));
    let open_intents = scored.len() as u64;
    scored.truncate(50);

    let mut assets_by_kind: BTreeMap<String, u64> = BTreeMap::new();
    for a in &assets {
        *assets_by_kind.entry(a.kind.clone()).or_default() += 1;
    }
    Ok(EngagementSynthesis {
        schema_version: "engagement-synthesis/v1".into(),
        engagement_id: eng.id.clone(),
        engagement_name: eng.name.clone(),
        assets_total: assets.len() as u64,
        assets_by_kind,
        coverage: coverage_summary(&assets, &cells, &gaps),
        proof: proof_summary(&findings),
        chains_validated: chains.iter().filter(|c| c.status == "validated").count() as u64,
        chains_unverified: chains.iter().filter(|c| c.status != "validated").count() as u64,
        chains,
        prioritized_intents: scored,
        interesting_assets: interesting_assets(&assets, &findings, &gaps, 10),
        open_intents,
        awaiting_approval: intents.iter().filter(|i| i.status == "proposed").count() as u64,
        budget_tokens: eng.budget_tokens,
        usage_tokens: store.engagement_usage_tokens(&eng.id).unwrap_or(0),
        note: format!(
            "deterministic synthesis, zero LLM tokens; findings capped at 500 ({} loaded), chains capped at 50, prioritized intents capped at 50; chain validated requires proof per finding link (DH-18)",
            findings.len()
        ),
    })
}

fn score_stored_intent(
    intent: &IntentRow,
    asset_by_id: &BTreeMap<&str, &AssetRow>,
    cell_state: &BTreeMap<(String, String, String), String>,
    unverified_assets: &BTreeSet<String>,
) -> ScoredIntent {
    let asset = intent
        .asset_id
        .as_deref()
        .and_then(|id| asset_by_id.get(id).copied());
    let state = match (&intent.asset_id, &intent.vuln_class) {
        (Some(asset_id), Some(class)) => cell_state
            .get(&(asset_id.clone(), class.clone(), intent.auth_state.clone()))
            .map(|s| s.as_str()),
        _ => None,
    };
    let has_unverified = intent
        .asset_id
        .as_ref()
        .is_some_and(|id| unverified_assets.contains(id));
    let (score, components, estimated, reasons) = score_intent_candidate(
        &intent.kind,
        asset.map(|a| a.kind.as_str()),
        asset
            .map(|a| a.canonical.as_str())
            .or(intent.asset.as_deref()),
        intent.vuln_class.as_deref(),
        &intent.risk_class,
        intent.priority,
        state,
        has_unverified,
    );
    ScoredIntent {
        intent_id: intent.id.clone(),
        kind: intent.kind.clone(),
        status: intent.status.clone(),
        asset: intent.asset.clone().map(|a| redact(&a)),
        asset_kind: asset.map(|a| a.kind.clone()),
        vuln_class: intent.vuln_class.clone(),
        risk_class: intent.risk_class.clone(),
        base_priority: intent.priority,
        score,
        components,
        estimated_cost_tokens: estimated,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset(id: &str, kind: &str, canonical: &str) -> AssetRow {
        AssetRow {
            schema_version: "asset/v1".into(),
            id: id.into(),
            engagement_id: "eng_1".into(),
            kind: kind.into(),
            canonical: canonical.into(),
            parent_id: None,
            first_seen: "2026-12-11T00:00:00Z".into(),
            last_seen: "2026-12-11T00:00:00Z".into(),
            source: "test".into(),
            attrs: serde_json::json!({}),
        }
    }

    #[test]
    fn interesting_assets_rank_signals_and_exclude_static() {
        let assets = vec![
            asset("a_css", "endpoint", "https://h.example.com/main.css"),
            asset(
                "a_admin",
                "endpoint",
                "https://h.example.com/admin/login.php",
            ),
            asset("a_item", "endpoint", "https://h.example.com/api/item?id"),
            asset("a_about", "endpoint", "https://h.example.com/about"),
        ];
        let gaps = vec![CoverageGap {
            asset_id: "a_item".into(),
            asset_kind: "endpoint".into(),
            asset: "https://h.example.com/api/item?id".into(),
            vuln_class: "idor".into(),
            auth_state: "unauthenticated".into(),
            state: "untested".into(),
        }];
        let out = interesting_assets(&assets, &[], &gaps, 10);
        let names: Vec<&str> = out.iter().map(|a| a.asset.as_str()).collect();
        assert!(!names.iter().any(|n| n.contains("main.css")), "{names:?}");
        assert!(!names.iter().any(|n| n.contains("about")), "{names:?}");
        assert_eq!(names.len(), 2, "only signal-bearing assets: {names:?}");
        let item = out.iter().find(|a| a.asset.contains("item")).unwrap();
        assert!(item.reasons.iter().any(|r| r.contains("IDOR")));
        assert_eq!(item.suggested_classes, vec!["idor".to_string()]);
    }

    fn finding(id: &str, class: &str, asset: &str, proof: bool) -> SynthesisFinding {
        SynthesisFinding {
            id: id.into(),
            title: format!("{class} finding"),
            severity: "high".into(),
            status: if proof { "validated" } else { "unverified" }.into(),
            asset: asset.into(),
            asset_id: None,
            vuln_class: Some(class.into()),
            proof_ids: if proof {
                vec!["proof_1".into()]
            } else {
                vec![]
            },
            retest_verdict: None,
        }
    }

    #[test]
    fn chain_validated_only_with_proof_per_finding_link() {
        let assets = vec![
            asset("a_svc", "service", "app.example.com:443/https"),
            asset("a_ep", "endpoint", "https://app.example.com/admin"),
            asset("a_int", "service", "10.0.0.5:8080/tcp"),
        ];
        // Unproven CVE + SSRF: chains exist but stay unverified.
        let findings = vec![
            finding("find_cve", "cve", "app.example.com:443", false),
            finding(
                "find_ssrf",
                "ssrf",
                "https://app.example.com/fetch?url",
                false,
            ),
        ];
        let chains = correlate(&assets, &[], &findings);
        assert!(
            chains
                .iter()
                .any(|c| c.rule == "exposed-service-cve-endpoint")
        );
        assert!(chains.iter().any(|c| c.rule == "ssrf-internal-service"));
        assert!(chains.iter().all(|c| c.status == "unverified"));
        assert!(chains.iter().all(|c| !c.missing_proof.is_empty()));
        // Proof-bound findings promote the same chains.
        let proven = vec![
            finding("find_cve", "cve", "app.example.com:443", true),
            finding(
                "find_ssrf",
                "ssrf",
                "https://app.example.com/fetch?url",
                true,
            ),
        ];
        let chains = correlate(&assets, &[], &proven);
        let r1 = chains
            .iter()
            .find(|c| c.rule == "exposed-service-cve-endpoint")
            .unwrap();
        assert_eq!(r1.status, "validated");
        assert!(r1.missing_proof.is_empty());
        // Multi-class chain needs proof on EVERY link.
        let mixed = vec![
            finding("find_cve", "cve", "app.example.com:443", true),
            finding(
                "find_ssrf",
                "ssrf",
                "https://app.example.com/fetch?url",
                false,
            ),
        ];
        let chains = correlate(&assets, &[], &mixed);
        let multi = chains
            .iter()
            .find(|c| c.rule == "same-host-multi-class")
            .unwrap();
        assert_eq!(multi.status, "unverified");
        assert_eq!(multi.missing_proof.len(), 1);
    }

    #[test]
    fn llm_chain_cannot_assert_proof_or_invent_links() {
        let assets = vec![asset("a_ep", "endpoint", "https://app.example.com/admin")];
        let findings = vec![finding(
            "find_idor",
            "idor",
            "https://app.example.com/admin",
            false,
        )];
        let proposal = serde_json::json!({
            "title": "IDOR to admin takeover",
            "status": "validated",
            "finding_ids": ["find_idor", "find_invented"],
            "asset_ids": ["a_ep"],
        });
        let chain = validate_llm_chain(&proposal, &assets, &findings).unwrap();
        assert_eq!(chain.status, "unverified", "model cannot assert validation");
        assert_eq!(chain.source, "llm-hypothesis");
        assert!(
            chain
                .missing_proof
                .iter()
                .any(|m| m.contains("find_invented"))
        );
        // Single-link / unknown-only hypotheses are rejected.
        let weak = serde_json::json!({"finding_ids": ["find_nope"], "asset_ids": ["a_ep"]});
        assert!(validate_llm_chain(&weak, &assets, &findings).is_none());
    }

    #[test]
    fn scoring_is_transparent_and_bounded() {
        let (score, comp, est, reasons) = score_intent_candidate(
            "validate",
            Some("endpoint"),
            Some("https://app.example.com/admin?id"),
            Some("idor"),
            "intrusive",
            95,
            Some("untested"),
            true,
        );
        assert_eq!(
            score,
            comp.asset_value + comp.coverage_gap + comp.signal_strength + comp.cost_efficiency
        );
        assert!((0..=100).contains(&score));
        assert_eq!(est, 850);
        assert_eq!(reasons.len(), 5);
        // Tested-clean passive work scores below untested intrusive
        // validation of a sensitive endpoint.
        let (low, _, _, _) = score_intent_candidate(
            "enumerate",
            Some("domain"),
            Some("example.com"),
            None,
            "network-passive",
            30,
            Some("tested-clean"),
            false,
        );
        assert!(low < score);
    }

    #[test]
    fn false_positives_never_form_chain_links() {
        let assets = vec![asset("a_int", "host", "192.168.1.10")];
        let mut f = finding("find_ssrf", "ssrf", "https://app.example.com/x?url", true);
        f.status = "rejected-false-positive".into();
        assert!(correlate(&assets, &[], &[f]).is_empty());
    }
}
