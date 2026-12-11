//! Typed parser-observation contract (Phase 11 Wave A, deep-hunting
//! plan §4.1 + Appendix D): adapters emit pre-cap observations from
//! their full parsed record lists — before envelope list caps and
//! `cap_data` trimming — and the policy gate hands them to an
//! injected [`GraphSink`] deterministically in Rust, after evidence
//! storage and before the envelope reaches any LLM. No model
//! involvement in graph writes; observations are already
//! scope-post-filtered by the parsers (exclusions win) and carry
//! redacted fields only (secret values never enter an observation).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Hard bound on observations per execution handed to the graph
/// sink; parsers already cap records at 50k, this bounds fan-out
/// (endpoint + parameters + technologies) and truncation is
/// disclosed on the envelope by the gate.
pub const MAX_OBSERVATIONS: usize = 100_000;

/// Asset kinds (plan §4.1 plus `file`/`package` for the local
/// adapters gitleaks/semgrep/trivy, which have no network asset;
/// recorded in decision 0014).
pub const ASSET_KINDS: &[&str] = &[
    "domain",
    "subdomain",
    "host",
    "service",
    "endpoint",
    "parameter",
    "technology",
    "file",
    "package",
];

pub use rustysec_core::coverage::{KNOWN_VULN_CLASSES, applicable_vuln_classes};

/// Identity of one asset: kind + canonical form. Canonicalization
/// follows decision 0012 (lowercased host, default scheme port
/// dropped, port-aware) so equivalent spellings deduplicate.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AssetRef {
    pub kind: String,
    pub canonical: String,
}

impl AssetRef {
    pub fn new(kind: &str, canonical: impl Into<String>) -> Self {
        Self {
            kind: kind.to_string(),
            canonical: canonical.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedAsset {
    pub asset: AssetRef,
    /// Parent asset (subdomain→domain, service→host,
    /// endpoint→service/host, parameter→endpoint); the sink upserts
    /// the parent too and records a `child-of` edge.
    pub parent: Option<AssetRef>,
    /// Redacted, bounded attributes (status, title, version, …).
    pub attrs: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedEdge {
    pub src: AssetRef,
    pub dst: AssetRef,
    /// child-of | hosts | has-endpoint | has-parameter |
    /// runs-technology | links-to | contains
    pub kind: String,
}

/// Deterministic coverage signal: this execution actually tested
/// `vuln_class` against `asset` (precise tool→class mapping only,
/// e.g. dalfox→xss, gitleaks→secrets). `finding` distinguishes a
/// reported finding from a tested-clean completion. Coverage is
/// derived from these signals and intent completion, never asserted
/// by a model (plan §4.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageSignal {
    pub asset: AssetRef,
    pub vuln_class: String,
    pub finding: bool,
}

/// Everything one parser observed, pre-cap.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Observations {
    pub assets: Vec<ObservedAsset>,
    pub edges: Vec<ObservedEdge>,
    pub coverage: Vec<CoverageSignal>,
}

impl Observations {
    pub fn is_empty(&self) -> bool {
        self.assets.is_empty() && self.edges.is_empty() && self.coverage.is_empty()
    }
    pub fn len(&self) -> usize {
        self.assets.len() + self.edges.len() + self.coverage.len()
    }
    pub fn asset(&mut self, asset: AssetRef, parent: Option<AssetRef>, attrs: Value) {
        if let Some(p) = &parent {
            self.edges.push(ObservedEdge {
                src: asset.clone(),
                dst: p.clone(),
                kind: "child-of".into(),
            });
        }
        self.assets.push(ObservedAsset {
            asset,
            parent,
            attrs,
        });
    }
    pub fn edge(&mut self, src: AssetRef, dst: AssetRef, kind: &str) {
        self.edges.push(ObservedEdge {
            src,
            dst,
            kind: kind.to_string(),
        });
    }
}

/// One graph write: a single gated execution's observations plus
/// provenance. Constructed by the policy gate only.
#[derive(Debug, Clone)]
pub struct GraphWrite {
    pub tool: String,
    pub target: Option<String>,
    /// ok | error (blocked executions never reach the sink)
    pub status: String,
    pub evidence_id: Option<String>,
    pub execution_id: String,
    /// unauthenticated | authenticated[:<profile-label>]
    pub auth_state: String,
    pub intent_id: Option<String>,
    pub observations: Observations,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GraphWriteReport {
    pub assets_upserted: u64,
    pub assets_new: u64,
    pub edges_upserted: u64,
    pub coverage_cells_updated: u64,
    pub exploration_id: String,
}

/// Persistence seam for graph writes, injected by the CLI over
/// SQLite (like AuditSink/EvidenceSink). `None` in the gate = no
/// engagement bound; observations are dropped and nothing is
/// written (pre-Phase-11 behavior).
pub trait GraphSink: Send {
    fn ingest(&mut self, write: &GraphWrite) -> Result<GraphWriteReport, String>;
}

// ------------------------------------------------------- canonical forms

/// Classify a bare hostname/IP into domain|subdomain|host.
/// Heuristic (no public-suffix list dependency): IP or single
/// label → host, two labels → domain, more → subdomain. `co.uk`
/// style suffixes misclassify the apex as a subdomain; identity
/// (canonical) is unaffected, only the kind label.
pub fn host_asset(host: &str) -> Option<AssetRef> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains(|c: char| c.is_whitespace() || c == '/' || c == '@') {
        return None;
    }
    if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
        return Some(AssetRef::new("host", host));
    }
    let labels = host.split('.').filter(|l| !l.is_empty()).count();
    let kind = if labels <= 2 { "domain" } else { "subdomain" };
    Some(AssetRef::new(kind, host))
}

/// Parent domain of a subdomain (last two labels), when applicable.
pub fn parent_domain(asset: &AssetRef) -> Option<AssetRef> {
    if asset.kind != "subdomain" {
        return None;
    }
    let labels: Vec<&str> = asset.canonical.split('.').collect();
    if labels.len() <= 2 {
        return None;
    }
    Some(AssetRef::new(
        "domain",
        labels[labels.len() - 2..].join("."),
    ))
}

/// Service asset `host:port/proto` (IPv6 bracketed).
pub fn service_asset(host: &str, port: u16, proto: &str) -> AssetRef {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    AssetRef::new(
        "service",
        format!("{authority}:{port}/{}", proto.to_ascii_lowercase()),
    )
}

/// Endpoint asset from a URL: canonical target (0012) with query
/// *values* stripped and parameter *names* kept sorted, so
/// `?id=1` and `?id=2` are one endpoint with parameter `id`.
/// Returns (endpoint, parameter names). Fragments dropped.
pub fn endpoint_asset(url: &str) -> Option<(AssetRef, Vec<String>)> {
    let no_fragment = url.split('#').next().unwrap_or(url);
    let (base, query) = match no_fragment.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (no_fragment, None),
    };
    let canonical_base = crate::scope::normalize_target(base)?;
    let mut params: Vec<String> = Vec::new();
    if let Some(query) = query {
        for pair in query.split('&') {
            let name = pair.split('=').next().unwrap_or("").trim();
            if !name.is_empty()
                && name.len() <= 128
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']'))
                && !params.iter().any(|p| p == name)
            {
                params.push(name.to_string());
            }
        }
    }
    params.sort();
    let canonical = if params.is_empty() {
        canonical_base
    } else {
        format!("{canonical_base}?{}", params.join("&"))
    };
    Some((AssetRef::new("endpoint", canonical), params))
}

/// Parameter asset under an endpoint: `<endpoint>#<name>`.
pub fn parameter_asset(endpoint: &AssetRef, name: &str) -> AssetRef {
    AssetRef::new("parameter", format!("{}#{name}", endpoint.canonical))
}

/// Host/service parent for an endpoint URL: the service when a
/// non-default port or scheme is known, else the host asset.
pub fn endpoint_parent(url: &str) -> Option<AssetRef> {
    let host = crate::scope::target_host(url)?;
    let normalized = crate::scope::normalize_target(url)?;
    // Explicit port survives normalization only when non-default.
    let authority = normalized
        .split("://")
        .nth(1)
        .unwrap_or(&normalized)
        .split('/')
        .next()
        .unwrap_or("");
    let port = authority
        .rsplit(':')
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|_| authority.contains(':'));
    match port {
        Some(port) => Some(service_asset(&host, port, "tcp")),
        None => host_asset(&host),
    }
}

pub fn technology_asset(name: &str) -> Option<AssetRef> {
    let name = name.trim().to_ascii_lowercase();
    if name.is_empty() || name.len() > 120 {
        return None;
    }
    Some(AssetRef::new("technology", name))
}

pub fn file_asset(path: &str) -> Option<AssetRef> {
    let path = path.trim();
    if path.is_empty() || path.len() > 1024 {
        return None;
    }
    Some(AssetRef::new("file", path.to_string()))
}

pub fn package_asset(name: &str, version: &str) -> Option<AssetRef> {
    let name = name.trim();
    if name.is_empty() || name.len() > 200 {
        return None;
    }
    let version = version.trim();
    let canonical = if version.is_empty() {
        name.to_string()
    } else {
        format!("{name}@{version}")
    };
    Some(AssetRef::new("package", canonical))
}

/// Add endpoint + parameter assets (and edges) for one URL.
pub fn observe_endpoint(obs: &mut Observations, url: &str, attrs: Value) -> Option<AssetRef> {
    let (endpoint, params) = endpoint_asset(url)?;
    let parent = endpoint_parent(url);
    if let Some(p) = &parent {
        obs.assets.push(ObservedAsset {
            asset: p.clone(),
            parent: None,
            attrs: serde_json::json!({}),
        });
        obs.edge(p.clone(), endpoint.clone(), "has-endpoint");
    }
    obs.asset(endpoint.clone(), parent, attrs);
    for name in &params {
        let param = parameter_asset(&endpoint, name);
        obs.asset(
            param.clone(),
            Some(endpoint.clone()),
            serde_json::json!({"name": name}),
        );
        obs.edge(endpoint.clone(), param, "has-parameter");
    }
    Some(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_forms_deduplicate_equivalent_spellings() {
        assert_eq!(
            host_asset("API.Example.COM.").unwrap(),
            AssetRef::new("subdomain", "api.example.com")
        );
        assert_eq!(host_asset("example.com").unwrap().kind, "domain");
        assert_eq!(host_asset("127.0.0.1").unwrap().kind, "host");
        assert_eq!(
            parent_domain(&host_asset("a.b.example.com").unwrap())
                .unwrap()
                .canonical,
            "example.com"
        );
        let (ep1, p1) = endpoint_asset("HTTP://Example.COM:80/login?id=1&next=/x#frag").unwrap();
        let (ep2, p2) = endpoint_asset("http://example.com/login?next=/y&id=2").unwrap();
        assert_eq!(ep1, ep2);
        assert_eq!(ep1.canonical, "http://example.com/login?id&next");
        assert_eq!(p1, p2);
        // Port-aware (0012): non-default port is a different endpoint.
        let (ep3, _) = endpoint_asset("http://127.0.0.1:8080/login?id=1").unwrap();
        assert_eq!(ep3.canonical, "http://127.0.0.1:8080/login?id");
        assert_eq!(
            endpoint_parent("http://127.0.0.1:8080/login").unwrap(),
            service_asset("127.0.0.1", 8080, "tcp")
        );
        assert!(endpoint_asset("ftp://example.com/x").is_none());
    }

    fn test_scope() -> crate::scope::NetworkScope {
        crate::scope::NetworkScope::parse(
            "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\"]\nexclusions=[\"admin.example.com\"]\n",
        )
        .unwrap()
    }

    #[test]
    fn parser_observations_are_pre_cap_and_post_filter() {
        // subfinder: 150 in-scope hosts, envelope shows <=100, but
        // graph observations carry all 150 (pre-cap seam).
        let mut input = String::new();
        for i in 0..150 {
            input.push_str(&format!(
                "{{\"host\":\"h{i}.example.com\",\"source\":\"crtsh\"}}\n"
            ));
        }
        input.push_str("{\"host\":\"admin.example.com\",\"source\":\"crtsh\"}\n");
        input.push_str("{\"host\":\"evil.other.com\",\"source\":\"crtsh\"}\n");
        let out = crate::external::parse_subfinder(input.as_bytes(), &test_scope()).unwrap();
        assert_eq!(out.counts.total, 150);
        assert!(out.counts.shown <= 100);
        let observed: Vec<&str> = out
            .observations
            .assets
            .iter()
            .map(|a| a.asset.canonical.as_str())
            .collect();
        assert_eq!(observed.len(), 150, "pre-cap observations");
        assert!(!observed.contains(&"admin.example.com"), "exclusion wins");
        assert!(
            !observed.contains(&"evil.other.com"),
            "out of scope dropped"
        );

        // katana: endpoint + parameter assets, query values stripped.
        let katana = "{\"request\":{\"endpoint\":\"https://example.com/item?id=42&next=/home\",\"method\":\"GET\"},\"response\":{\"status_code\":200}}\n";
        let out = crate::wave_a::parse_katana(katana.as_bytes(), &test_scope()).unwrap();
        let kinds: Vec<&str> = out
            .observations
            .assets
            .iter()
            .map(|a| a.asset.kind.as_str())
            .collect();
        assert!(kinds.contains(&"endpoint"), "{kinds:?}");
        assert!(kinds.contains(&"parameter"), "{kinds:?}");
        assert!(
            out.observations
                .assets
                .iter()
                .all(|a| !a.asset.canonical.contains("42")),
            "query values never enter graph identity"
        );

        // dalfox finding -> xss coverage signal on the parameter.
        let dalfox = "{\"type\":\"V\",\"data\":\"https://example.com/search?q=payload\",\"param\":\"q\",\"method\":\"GET\"}\n";
        let out =
            crate::wave_c::parse_dalfox(dalfox.as_bytes(), &test_scope(), "reflected").unwrap();
        assert_eq!(out.observations.coverage.len(), 1);
        assert_eq!(out.observations.coverage[0].vuln_class, "xss");
        assert!(out.observations.coverage[0].finding);
        assert_eq!(out.observations.coverage[0].asset.kind, "parameter");

        // gitleaks -> file asset + secrets coverage, no secret value.
        let gitleaks = "[{\"RuleID\":\"generic-api-key\",\"File\":\"src/config.rs\",\"StartLine\":7,\"Secret\":\"synthetic-secret-value-9999\",\"Match\":\"synthetic-secret-value-9999\"}]";
        let out = crate::external::parse_gitleaks(gitleaks.as_bytes(), vec![]).unwrap();
        assert_eq!(out.observations.coverage.len(), 1);
        assert_eq!(out.observations.coverage[0].vuln_class, "secrets");
        let debug = format!("{:?}", out.observations);
        assert!(!debug.contains("synthetic-secret-value-9999"));
        assert!(endpoint_asset("http://user@example.com/x").is_none());
    }
}
