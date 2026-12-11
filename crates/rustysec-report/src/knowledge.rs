//! Phase 10 Wave D knowledge layer (expansion plan §8, DX-15):
//! deterministic CWE/CVE mapping, engagement prioritization, and
//! methodology coverage-gap disclosure over the findings store.
//! Everything here is a Rust data table / scoring function — no
//! authored skill catalog, no live CVE fetch, no model ranking.
//! Version/CVE data comes only from tool output already recorded
//! (trivy offline DB, nuclei templates, operator citations) and its
//! freshness is disclosed, never silently assumed current.

use crate::remediation::remediation_for;
use rustysec_core::redact::redact;
use rustysec_storage::FindingRow;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Deterministic knowledge mapping for one finding. Sits beside the
/// exact `finding/v1` object in reports (never inside it, so the
/// finding schema does not drift).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnowledgeMapping {
    /// Explicit ∪ mapped CWE ids, sorted, deduplicated.
    pub cwe_ids: Vec<String>,
    /// CVE ids from trivy/citations/title, sorted, deduplicated.
    pub cve_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    /// CVSS 3.1 vector *hint* for the primary CWE class. A hint is
    /// not a score: the operator's vector (finding `cvss`) wins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss_vector_hint: Option<String>,
    /// Where the mapping came from (explicit|validation-class|
    /// nuclei-tag|rule|trivy|title-keyword|none), for auditability.
    pub mapping_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation_pointer: Option<String>,
    /// Freshness/provenance note (e.g. trivy offline DB, no live
    /// fetch) when CVE/version data is involved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub freshness_note: Option<String>,
}

fn detail(row: &FindingRow) -> serde_json::Value {
    serde_json::from_str(&row.detail_json).unwrap_or_else(|_| serde_json::json!({}))
}

fn dstr(detail: &serde_json::Value, key: &str) -> Option<String> {
    detail
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| redact(s.trim()))
        .filter(|s| !s.is_empty())
}

fn darr(detail: &serde_json::Value, key: &str) -> Vec<String> {
    detail
        .get(key)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Normalize `79` / `cwe-79` / `CWE-79` to `CWE-79`; None otherwise.
pub fn normalize_cwe(raw: &str) -> Option<String> {
    let t = raw.trim().to_ascii_uppercase();
    let digits = t.strip_prefix("CWE-").unwrap_or(&t);
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        Some(format!("CWE-{digits}"))
    } else {
        None
    }
}

/// Extract CVE ids from free text (title/citation), deterministic.
pub fn extract_cves(text: &str) -> Vec<String> {
    let upper = text.to_ascii_uppercase();
    let mut out: Vec<String> = Vec::new();
    let mut rest = upper.as_str();
    while let Some(pos) = rest.find("CVE-") {
        let tail = &rest[pos + 4..];
        let token: String = tail
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect();
        let token = token.trim_end_matches('-');
        let parts: Vec<&str> = token.split('-').collect();
        if parts.len() == 2
            && parts[0].len() == 4
            && parts[1].len() >= 4
            && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit()))
        {
            let id = format!("CVE-{token}");
            if !out.contains(&id) {
                out.push(id);
            }
        }
        rest = &rest[pos + 4..];
    }
    out
}

/// Keyword → CWE table (title/rule/tag text). Order matters: first
/// match wins per source so specific classes beat generic exposure.
const KEYWORD_CWE: &[(&[&str], &str)] = &[
    (
        &["xss", "cross-site scripting", "cross site scripting"],
        "CWE-79",
    ),
    (&["sqli", "sql injection", "sql-injection"], "CWE-89"),
    (&["ssrf", "server-side request forgery"], "CWE-918"),
    (&["csrf", "cross-site request forgery"], "CWE-352"),
    (
        &[
            "path traversal",
            "directory traversal",
            "lfi",
            "local file inclusion",
        ],
        "CWE-22",
    ),
    (
        &[
            "command injection",
            "rce",
            "remote code execution",
            "code injection",
        ],
        "CWE-78",
    ),
    (
        &[
            "hardcoded",
            "hard-coded",
            "generic-api-key",
            "api-key",
            "secret",
            "credential",
        ],
        "CWE-798",
    ),
    (&["xxe", "xml external"], "CWE-611"),
    (&["deserialization", "unserialize"], "CWE-502"),
    (&["open redirect"], "CWE-601"),
    (
        &[
            "idor",
            "broken access",
            "authorization bypass",
            "auth bypass",
        ],
        "CWE-862",
    ),
    (
        &[
            "weak crypto",
            "weak cipher",
            "md5",
            "sha1",
            "des cipher",
            "tls",
            "ssl",
        ],
        "CWE-327",
    ),
    (
        &[
            "missing-security-header",
            "security header",
            "clickjacking",
            "x-frame",
        ],
        "CWE-693",
    ),
    (
        &[
            "exposure",
            "disclosure",
            "exposed",
            ".env",
            ".git",
            "phpinfo",
            "backup file",
        ],
        "CWE-200",
    ),
    (&["misconfig", "misconfiguration"], "CWE-16"),
];

fn keyword_cwe(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    for (needles, cwe) in KEYWORD_CWE {
        if needles.iter().any(|n| lower.contains(n)) {
            return Some(cwe);
        }
    }
    None
}

/// CVSS 3.1 vector hints per CWE class (labeled hints, not scores).
fn cvss_hint(cwe: &str) -> Option<&'static str> {
    Some(match cwe {
        "CWE-79" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "CWE-89" | "CWE-78" | "CWE-502" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CWE-918" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
        "CWE-798" | "CWE-259" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "CWE-22" | "CWE-611" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CWE-352" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
        "CWE-200" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CWE-862" => "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "CWE-601" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "CWE-327" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CWE-693" | "CWE-16" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "CWE-1395" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        _ => return None,
    })
}

/// Map one stored finding to CWE/CVE knowledge deterministically.
/// Sources in priority order: explicit `cwe_ids`, validation class
/// hint, nuclei tags, trivy class/CVE, rule id, title keywords.
pub fn map_finding(row: &FindingRow) -> KnowledgeMapping {
    map_finding_with_freshness(row, None)
}

/// As [`map_finding`], with an operator-probed trivy DB freshness
/// disclosure (from `trivy_db_status`) attached to CVE findings.
pub fn map_finding_with_freshness(
    row: &FindingRow,
    trivy_freshness: Option<&str>,
) -> KnowledgeMapping {
    let detail = detail(row);
    let mut cwes: BTreeSet<String> = BTreeSet::new();
    let mut sources: Vec<&str> = Vec::new();
    for raw in darr(&detail, "cwe_ids") {
        if let Some(cwe) = normalize_cwe(&raw) {
            cwes.insert(cwe);
        }
    }
    if !cwes.is_empty() {
        sources.push("explicit");
    }
    // Validation playbook class (Wave C hint).
    let validation_class = detail
        .get("validation")
        .and_then(|v| v.get("class"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let class_cwe = match validation_class {
        "xss-reflected" | "xss-stored" => Some("CWE-79"),
        "sqli" => Some("CWE-89"),
        "ssrf" => Some("CWE-918"),
        "exposed-file" => Some("CWE-200"),
        "header-tls" => Some("CWE-693"),
        _ => None,
    };
    if let Some(cwe) = class_cwe {
        if cwes.insert(cwe.to_string()) {
            sources.push("validation-class");
        }
    }
    // Nuclei tags / template id.
    let tags = darr(&detail, "tags");
    let template_id = dstr(&detail, "template_id").unwrap_or_default();
    if !tags.is_empty() || !template_id.is_empty() {
        let joined = format!("{} {}", tags.join(" "), template_id.replace('-', " "));
        if let Some(cwe) = keyword_cwe(&joined)
            && cwes.insert(cwe.to_string())
        {
            sources.push("nuclei-tag");
        }
    }
    // Trivy class + CVE/package/fixed.
    let class = dstr(&detail, "class").unwrap_or_default();
    let mut cves: BTreeSet<String> = BTreeSet::new();
    if let Some(cve) = dstr(&detail, "cve_id") {
        for id in extract_cves(&cve) {
            cves.insert(id);
        }
    }
    for id in extract_cves(&row.title) {
        cves.insert(id);
    }
    if let Some(citations) = detail.get("citations").and_then(|v| v.as_array()) {
        for citation in citations {
            if let Some(cve) = citation.get("cve").and_then(|v| v.as_str()) {
                for id in extract_cves(cve) {
                    cves.insert(id);
                }
            }
        }
    }
    let is_trivy = row.source_class == "trivy" || !class.is_empty() && !cves.is_empty();
    if is_trivy || row.source_class == "trivy" {
        let mapped = match class.as_str() {
            "secret" => Some("CWE-798"),
            "misconfig" => Some("CWE-16"),
            "license" => None, // obligation review, not a weakness
            _ if !cves.is_empty() => Some("CWE-1395"),
            _ => None,
        };
        if let Some(cwe) = mapped
            && cwes.insert(cwe.to_string())
        {
            sources.push("trivy");
        }
    }
    // Dalfox is reflected/stored XSS by construction.
    if row.source_class == "dalfox_xss" && cwes.insert("CWE-79".to_string()) {
        sources.push("dalfox");
    }
    // Rule id, then title keywords (only when nothing mapped yet, so
    // generic title words never override a structured source).
    if cwes.is_empty() {
        if let Some(rule) = &row.rule_id
            && let Some(cwe) = keyword_cwe(rule)
        {
            cwes.insert(cwe.to_string());
            sources.push("rule");
        }
        if cwes.is_empty()
            && let Some(cwe) = keyword_cwe(&row.title)
        {
            cwes.insert(cwe.to_string());
            sources.push("title-keyword");
        }
    }
    let cwe_ids: Vec<String> = cwes.into_iter().collect();
    let package = dstr(&detail, "package");
    let installed_version = dstr(&detail, "installed_version");
    let fixed_version = dstr(&detail, "fixed_version");
    let remediation_pointer = match (&package, &fixed_version) {
        (Some(pkg), Some(fixed)) if !fixed.is_empty() => {
            Some(format!("upgrade {pkg} to {fixed}, then re-run trivy_scan"))
        }
        _ => remediation_for(row.rule_id.as_deref(), &cwe_ids).map(|s| s.to_string()),
    };
    let freshness_note = if !cves.is_empty() {
        Some(match trivy_freshness {
            Some(note) => format!(
                "CVE data from operator-local sources only (no live fetch); {note}"
            ),
            None => "CVE data from operator-local sources only (trivy offline DB / nuclei templates / operator citations); no live fetch was performed and DB freshness was not probed for this report — run `rustysec tools doctor` for trivy DB age".to_string(),
        })
    } else if matches!(row.source_class.as_str(), "nmap" | "whatweb_fingerprint") {
        Some(
            "service/version banner only; version-to-CVE matching uses operator-local data only (no live fetch in v1) and was not asserted here"
                .to_string(),
        )
    } else {
        None
    };
    KnowledgeMapping {
        cvss_vector_hint: cwe_ids
            .first()
            .and_then(|c| cvss_hint(c))
            .map(|s| s.to_string()),
        cwe_ids,
        cve_ids: cves.into_iter().collect(),
        package,
        installed_version,
        fixed_version,
        mapping_source: if sources.is_empty() {
            "none".to_string()
        } else {
            sources.join("+")
        },
        remediation_pointer,
        freshness_note,
    }
}

// ------------------------------------------------------------ prioritization

/// One deterministically prioritized finding with its score reasons
/// and a labeled next-step suggestion. The LLM may explain this
/// list; it never ranks alone (plan §8.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrioritizedFinding {
    pub finding_id: String,
    pub title: String,
    pub asset: String,
    pub severity: String,
    pub status: String,
    pub score: i64,
    pub reasons: Vec<String>,
    pub next_step: String,
    /// Always this label: suggestions are deterministic, not model
    /// judgment and not an instruction to execute.
    pub label: String,
}

pub const PRIORITIZATION_LABEL: &str =
    "deterministic suggestion (Rust scoring; not model-ranked, approval still required)";

fn severity_points(severity: &str) -> i64 {
    match severity {
        "critical" => 50,
        "high" => 40,
        "medium" => 25,
        "low" => 10,
        _ => 2,
    }
}

fn next_step(row: &FindingRow, mapping: &KnowledgeMapping) -> String {
    let detail = detail(row);
    let class = detail
        .get("validation")
        .and_then(|v| v.get("class"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if mapping
        .cwe_ids
        .iter()
        .any(|c| c == "CWE-798" || c == "CWE-259")
    {
        return "rotate the exposed credential and remove it from source/history; never test secret validity against third parties".to_string();
    }
    if let (Some(pkg), Some(fixed)) = (&mapping.package, &mapping.fixed_version)
        && !fixed.is_empty()
    {
        return format!("upgrade {pkg} to {fixed}, then re-run trivy_scan to confirm");
    }
    match row.status.as_str() {
        "validated" => {
            "remediate, then include in the report with its validation evidence".to_string()
        }
        "reported" => "track remediation; re-validate after the fix lands".to_string(),
        "candidate" => format!(
            "triage: confirm asset/scope, then `rustysec findings validate {}` if a safe playbook applies",
            row.id
        ),
        _ => {
            if !class.is_empty()
                || mapping.cwe_ids.iter().any(|c| {
                    matches!(
                        c.as_str(),
                        "CWE-79" | "CWE-89" | "CWE-918" | "CWE-200" | "CWE-693"
                    )
                })
            {
                format!(
                    "validate with the safe re-probe: `rustysec findings validate {}` (intrusive, approve-each)",
                    row.id
                )
            } else if !mapping.cve_ids.is_empty() {
                "confirm the affected version against operator-local advisory data, then upgrade or record a citation".to_string()
            } else {
                "review manually; no safe deterministic playbook maps to this finding".to_string()
            }
        }
    }
}

/// Score and order open findings deterministically. Resolved and
/// rejected-false-positive findings are excluded (counted by the
/// coverage report). `memory_texts` are explicit operator memory
/// items: a mention of the asset/title adds a capped boost with the
/// reason disclosed. Output is capped at `limit`.
pub fn prioritize(
    findings: &[FindingRow],
    memory_texts: &[String],
    limit: usize,
) -> Vec<PrioritizedFinding> {
    let memory_lower: Vec<String> = memory_texts
        .iter()
        .map(|m| m.to_ascii_lowercase())
        .collect();
    let mut scored: Vec<PrioritizedFinding> = Vec::new();
    for row in findings {
        if matches!(row.status.as_str(), "resolved" | "rejected-false-positive") {
            continue;
        }
        let mapping = map_finding(row);
        let mut score = severity_points(&row.severity);
        let mut reasons = vec![format!("severity {} (+{})", row.severity, score)];
        let status_points = match row.status.as_str() {
            "validated" => 20,
            "reported" => 10,
            "unverified" => 8,
            "candidate" => 4,
            _ => 0,
        };
        if status_points != 0 {
            score += status_points;
            reasons.push(format!("status {} (+{status_points})", row.status));
        }
        if row.regressed_at.is_some() {
            score += 25;
            reasons.push("regressed after resolution (+25)".to_string());
        }
        let seen_points = (row.seen_count.min(10) as i64) * 2;
        if seen_points > 0 {
            score += seen_points;
            reasons.push(format!("seen x{} (+{seen_points})", row.seen_count));
        }
        let confidence_points = match row.confidence.as_str() {
            "high" => 5,
            "medium" => 2,
            _ => 0,
        };
        if confidence_points != 0 {
            score += confidence_points;
            reasons.push(format!(
                "confidence {} (+{confidence_points})",
                row.confidence
            ));
        }
        if let Some(cvss) = row.cvss_score {
            let points = (cvss * 2.0).round() as i64;
            score += points;
            reasons.push(format!("CVSS {cvss:.1} (+{points})"));
        }
        // Exposure: network-reachable URL assets outrank local paths;
        // loopback lab assets are disclosed, not hidden.
        let asset_lower = row.asset.to_ascii_lowercase();
        if asset_lower.starts_with("http://") || asset_lower.starts_with("https://") {
            if asset_lower.contains("127.0.0.1") || asset_lower.contains("localhost") {
                score += 2;
                reasons.push("loopback lab URL asset (+2)".to_string());
            } else {
                score += 8;
                reasons.push("network URL asset (+8)".to_string());
            }
        }
        // Operator memory mention (explicit memory only).
        let title_lower = row.title.to_ascii_lowercase();
        let asset_token = asset_lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
            .find(|t| t.len() >= 4)
            .unwrap_or("")
            .to_string();
        let memory_hit = memory_lower.iter().any(|m| {
            (!asset_token.is_empty() && m.contains(&asset_token))
                || title_lower
                    .split_whitespace()
                    .filter(|w| w.len() >= 5)
                    .any(|w| m.contains(w))
        });
        if memory_hit {
            score += 5;
            reasons.push("mentioned in explicit operator memory (+5)".to_string());
        }
        reasons.truncate(6);
        scored.push(PrioritizedFinding {
            finding_id: row.id.clone(),
            title: redact(&row.title).chars().take(120).collect(),
            asset: redact(&row.asset).chars().take(160).collect(),
            severity: row.severity.clone(),
            status: row.status.clone(),
            score,
            reasons,
            next_step: next_step(row, &mapping),
            label: PRIORITIZATION_LABEL.to_string(),
        });
    }
    scored.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(severity_points(&b.severity).cmp(&severity_points(&a.severity)))
            .then(a.finding_id.cmp(&b.finding_id))
    });
    scored.truncate(limit);
    scored
}

// ------------------------------------------------------------ coverage

/// Inputs for the methodology coverage check. All operator/store
/// facts; empty means "not recorded", disclosed as a gap rather
/// than assumed covered.
#[derive(Debug, Clone, Default)]
pub struct CoverageInputs {
    /// Tool names with recorded executions (or planned, for scan
    /// context disclosure — the caller labels which).
    pub executed_tools: Vec<String>,
    pub available_tools: Vec<String>,
    pub missing_tools: Vec<String>,
    /// Routed/pinned skill names, when known.
    pub routed_skills: Vec<String>,
    /// An auth profile was used (authenticated surface tested).
    pub auth_used: bool,
    /// A report was generated for this engagement.
    pub report_generated: bool,
    /// Trivy DB freshness disclosure, when probed.
    pub trivy_freshness: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PhaseCoverage {
    pub phase: String,
    pub covered: bool,
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gap: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageReport {
    pub phases: Vec<PhaseCoverage>,
    /// Human-readable gap disclosures, capped.
    pub gaps: Vec<String>,
    pub unverified_findings: u64,
    pub validated_findings: u64,
    /// Adapters known to be missing/unavailable.
    pub missing_adapters: Vec<String>,
    /// Tool classes with no RustySec adapter by design (non-goals /
    /// deferred), so absence is never mistaken for coverage.
    pub no_adapter: Vec<String>,
}

const PHASES: &[(&str, &[&str], &str)] = &[
    (
        "recon",
        &[
            "subfinder_enum",
            "nmap_scan",
            "archive_urls",
            "cert_mining",
            "dns_resolve",
        ],
        "no recon tool executed yet (subfinder_enum/nmap_scan/archive_urls/cert_mining/dns_resolve)",
    ),
    (
        "deep-recon",
        &[
            "archive_urls",
            "cert_mining",
            "dns_resolve",
            "js_analyze",
            "param_discover",
        ],
        "no deep recon executed yet (archive_urls/cert_mining/dns_resolve/js_analyze/param_discover); historical/JS/param surface may be undiscovered",
    ),
    (
        "fingerprint",
        &["httpx_probe", "whatweb_fingerprint"],
        "no fingerprinting executed yet (httpx_probe/whatweb_fingerprint)",
    ),
    (
        "crawl",
        &["katana_crawl", "js_analyze"],
        "no crawl executed yet (katana_crawl/js_analyze); parameterized surface may be undiscovered",
    ),
    (
        "discovery",
        &["ffuf_discover", "param_discover"],
        "no content discovery executed yet (ffuf_discover/param_discover)",
    ),
    (
        "vuln-scan",
        &["nuclei_scan", "dalfox_xss"],
        "no vulnerability scan executed yet (nuclei_scan/dalfox_xss)",
    ),
    (
        "active-validation",
        &[
            "ssrf_probe",
            "ssti_probe",
            "sqlmap_detect",
            "idor_probe",
            "race_probe",
            "cache_probe",
            "smuggling_probe",
        ],
        "no active validation executed yet (ssrf_probe/ssti_probe/sqlmap_detect/idor_probe/race_probe/cache_probe/smuggling_probe); intrusive approve-each, detection-only",
    ),
    (
        "local-audit",
        &["gitleaks_scan", "semgrep_scan", "trivy_scan"],
        "no local audit executed yet (gitleaks_scan/semgrep_scan/trivy_scan)",
    ),
];

/// Methodology coverage check (plan §8.4): executed tools + routed
/// skills + finding statuses against the phase checklist, with
/// gaps disclosed. Deterministic; absence of evidence is a gap,
/// never coverage.
pub fn coverage(findings: &[FindingRow], inputs: &CoverageInputs) -> CoverageReport {
    let executed: BTreeSet<&str> = inputs.executed_tools.iter().map(|s| s.as_str()).collect();
    // Finding source classes also evidence execution (e.g. a trivy
    // finding proves trivy ran even without session executions).
    let source_tools: BTreeSet<String> = findings
        .iter()
        .map(|f| match f.source_class.as_str() {
            "gitleaks" => "gitleaks_scan".to_string(),
            "semgrep" => "semgrep_scan".to_string(),
            "subfinder" => "subfinder_enum".to_string(),
            "httpx" => "httpx_probe".to_string(),
            "nuclei" => "nuclei_scan".to_string(),
            "nmap" => "nmap_scan".to_string(),
            "trivy" => "trivy_scan".to_string(),
            other => other.to_string(),
        })
        .collect();
    let mut phases: Vec<PhaseCoverage> = Vec::new();
    let mut gaps: Vec<String> = Vec::new();
    for (phase, tools, gap_text) in PHASES {
        let hit: Vec<&str> = tools
            .iter()
            .filter(|t| executed.contains(*t) || source_tools.contains(**t))
            .cloned()
            .collect();
        let covered = !hit.is_empty();
        if !covered {
            gaps.push((*gap_text).to_string());
        }
        phases.push(PhaseCoverage {
            phase: (*phase).to_string(),
            covered,
            evidence: if covered {
                format!("executed: {}", hit.join(", "))
            } else {
                "no recorded execution".to_string()
            },
            gap: (!covered).then(|| (*gap_text).to_string()),
        });
    }
    // Authenticated surface.
    let crawl_covered = phases.iter().any(|p| p.phase == "crawl" && p.covered);
    if !inputs.auth_used {
        let gap = if crawl_covered {
            "no authenticated crawl yet: crawl ran without an auth profile, so authenticated surface is unverified"
        } else {
            "no authenticated testing yet: no auth profile used, so authenticated surface is unverified"
        };
        gaps.push(gap.to_string());
        phases.push(PhaseCoverage {
            phase: "authenticated".to_string(),
            covered: false,
            evidence: "no auth profile recorded".to_string(),
            gap: Some(gap.to_string()),
        });
    } else {
        phases.push(PhaseCoverage {
            phase: "authenticated".to_string(),
            covered: true,
            evidence: "auth profile used (label only; values never recorded)".to_string(),
            gap: None,
        });
    }
    // Validation.
    let unverified = findings
        .iter()
        .filter(|f| matches!(f.status.as_str(), "candidate" | "unverified"))
        .count() as u64;
    let validated = findings
        .iter()
        .filter(|f| matches!(f.status.as_str(), "validated" | "reported"))
        .count() as u64;
    let validation_covered = validated > 0 || unverified == 0 && !findings.is_empty();
    if unverified > 0 {
        gaps.push(format!(
            "{unverified} finding(s) remain unverified/candidate; unverified areas are not confirmed results (validate with `rustysec findings validate <id>` where a safe playbook applies)"
        ));
    }
    phases.push(PhaseCoverage {
        phase: "validation".to_string(),
        covered: validation_covered,
        evidence: format!("{validated} validated/reported, {unverified} unverified/candidate"),
        gap: (unverified > 0)
            .then(|| format!("{unverified} unverified finding(s) not yet validated")),
    });
    // Report.
    phases.push(PhaseCoverage {
        phase: "report".to_string(),
        covered: inputs.report_generated,
        evidence: if inputs.report_generated {
            "this report".to_string()
        } else {
            "no report generated yet".to_string()
        },
        gap: (!inputs.report_generated)
            .then(|| "no report generated yet for this engagement".to_string()),
    });
    if !inputs.report_generated {
        gaps.push("no report generated yet for this engagement".to_string());
    }
    // Missing adapters + skill/tool mismatch disclosure.
    let mut missing_adapters: Vec<String> = inputs.missing_tools.clone();
    missing_adapters.sort();
    missing_adapters.dedup();
    if !missing_adapters.is_empty() {
        gaps.push(format!(
            "missing/unavailable adapters (not covered): {} — run `rustysec tools doctor` for install hints; RustySec never auto-installs",
            missing_adapters.join(", ")
        ));
    }
    if inputs.routed_skills.is_empty() {
        gaps.push(
            "no routed skills recorded for this scope; methodology coverage from skills is unverified"
                .to_string(),
        );
    }
    if let Some(note) = &inputs.trivy_freshness {
        gaps.push(format!("trivy DB freshness: {note}"));
    }
    gaps.truncate(20);
    CoverageReport {
        phases,
        gaps,
        unverified_findings: unverified,
        validated_findings: validated,
        missing_adapters,
        no_adapter: vec![
            "tplmap/SSTImap (exploitation-first; non-goal — ssti_probe is detection-only)"
                .to_string(),
            "burp (interactive GUI/proxy; non-goal)".to_string(),
            "interactsh/public OAST (egress breaks scope containment; non-goal)".to_string(),
            "amass (deferred)".to_string(),
        ],
    }
}

/// Compact coverage disclosure for scan/synthesis context (capped
/// lines; metadata only, no finding text).
pub fn coverage_context_line(report: &CoverageReport) -> String {
    let covered: Vec<&str> = report
        .phases
        .iter()
        .filter(|p| p.covered)
        .map(|p| p.phase.as_str())
        .collect();
    let uncovered: Vec<&str> = report
        .phases
        .iter()
        .filter(|p| !p.covered)
        .map(|p| p.phase.as_str())
        .collect();
    format!(
        "Coverage disclosure (deterministic): covered=[{}] not-covered=[{}]; {} unverified finding(s). Disclose gaps; do not claim coverage that did not run.",
        covered.join(","),
        uncovered.join(","),
        report.unverified_findings
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(source: &str, title: &str, detail: serde_json::Value) -> FindingRow {
        FindingRow {
            id: "find_test".into(),
            fingerprint: "fp".into(),
            fingerprint_version: "v1".into(),
            project_id: None,
            source_class: source.into(),
            rule_id: None,
            title: title.into(),
            severity: "high".into(),
            confidence: "medium".into(),
            status: "unverified".into(),
            asset: "http://127.0.0.1:8080/x".into(),
            cvss_vector: None,
            cvss_score: None,
            detail_json: detail.to_string(),
            first_seen_at: "2026-12-11T00:00:00Z".into(),
            last_seen_at: "2026-12-11T00:00:00Z".into(),
            seen_count: 1,
            regressed_at: None,
            created_at: "2026-12-11T00:00:00Z".into(),
            updated_at: "2026-12-11T00:00:00Z".into(),
            evidence_ids: vec![],
        }
    }

    #[test]
    fn mapping_trivy_cve_package_fixed() {
        let r = row(
            "trivy",
            "CVE-2021-44228 in log4j-core 2.14.1: RCE",
            serde_json::json!({"cve_id":"CVE-2021-44228","package":"log4j-core","installed_version":"2.14.1","fixed_version":"2.17.0","class":"os-pkgs"}),
        );
        let m = map_finding(&r);
        assert_eq!(m.cve_ids, vec!["CVE-2021-44228"]);
        assert!(
            m.cwe_ids.contains(&"CWE-1395".to_string()),
            "{:?}",
            m.cwe_ids
        );
        assert_eq!(m.package.as_deref(), Some("log4j-core"));
        assert!(m.remediation_pointer.unwrap().contains("2.17.0"));
        assert!(m.freshness_note.unwrap().contains("no live fetch"));
    }

    #[test]
    fn mapping_dalfox_nuclei_secret() {
        let d = row(
            "dalfox_xss",
            "Reflected XSS",
            serde_json::json!({"validation":{"class":"xss-reflected"}}),
        );
        assert!(map_finding(&d).cwe_ids.contains(&"CWE-79".to_string()));
        let n = row(
            "nuclei",
            "sqli-detect: SQL injection",
            serde_json::json!({"template_id":"sqli-detect","tags":["sqli"]}),
        );
        let m = map_finding(&n);
        assert!(m.cwe_ids.contains(&"CWE-89".to_string()), "{:?}", m.cwe_ids);
        assert!(m.cvss_vector_hint.is_some());
        let mut g = row(
            "gitleaks",
            "Hardcoded secret pattern: generic-api-key",
            serde_json::json!({}),
        );
        g.rule_id = Some("generic-api-key".into());
        assert!(map_finding(&g).cwe_ids.contains(&"CWE-798".to_string()));
        // Explicit CWE wins and is normalized.
        let e = row("manual", "thing", serde_json::json!({"cwe_ids":["79"]}));
        assert_eq!(map_finding(&e).cwe_ids, vec!["CWE-79"]);
        assert_eq!(map_finding(&e).mapping_source, "explicit");
    }

    #[test]
    fn prioritization_order_and_exclusions() {
        let mut crit = row("nuclei", "critical thing", serde_json::json!({}));
        crit.id = "find_crit".into();
        crit.severity = "critical".into();
        crit.status = "validated".into();
        let mut low = row("manual", "low thing", serde_json::json!({}));
        low.id = "find_low".into();
        low.severity = "low".into();
        low.asset = "src/main.rs".into();
        let mut done = row("manual", "done", serde_json::json!({}));
        done.id = "find_done".into();
        done.status = "resolved".into();
        let out = prioritize(&[low, done, crit], &[], 10);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].finding_id, "find_crit");
        assert!(out[0].label.contains("deterministic"));
        assert!(!out[0].reasons.is_empty());
    }

    #[test]
    fn coverage_gaps_disclosed() {
        let findings = vec![row("nuclei", "x", serde_json::json!({}))];
        let inputs = CoverageInputs {
            executed_tools: vec!["nuclei_scan".into(), "katana_crawl".into()],
            missing_tools: vec!["dalfox_xss".into()],
            ..Default::default()
        };
        let report = coverage(&findings, &inputs);
        assert!(
            report
                .gaps
                .iter()
                .any(|g| g.contains("authenticated crawl"))
        );
        assert!(report.gaps.iter().any(|g| g.contains("unverified")));
        assert!(report.gaps.iter().any(|g| g.contains("dalfox_xss")));
        assert!(report.no_adapter.iter().any(|n| n.contains("SSTImap")));
        assert!(coverage_context_line(&report).contains("not-covered"));
    }
}
