//! Markdown instruction loading + skills engine (PRD §12–§13, Phase 3).
//!
//! Discovers, indexes (metadata only), validates, routes, and dynamically
//! loads the operator's existing `SKILL.md` skills. No skill catalog is
//! authored or shipped here; synthetic fixtures under `tests/fixtures/`
//! are engine test data only. Markdown is not a security boundary: skill
//! text is priority-6 context and can never widen scope, approvals, or
//! tool advertisement (it can only narrow advertisement, D3-13). The
//! policy gate in `rustysec-tools` receives no skill input.

pub mod compat;
pub mod discovery;
pub mod frontmatter;
pub mod instructions;
pub mod references;
pub mod report;
pub mod routing;
pub mod validate;

use serde::Serialize;
use std::path::PathBuf;

pub use discovery::{SkillIndex, SkillRoot, Source, Trust, scan_roots};
pub use instructions::{InstructionSet, load_instructions};
pub use routing::{CandidateReport, RoutingDecision, RoutingInput, route};

/// One context segment with provenance and size accounting (PRD §13.4).
#[derive(Debug, Clone, Serialize)]
pub struct Segment {
    /// e.g. `instruction:security-policy`, `skill:hardcoded-secrets`,
    /// `reference:hardcoded-secrets/patterns.md#aws`, `mode-summary`.
    pub name: String,
    pub priority: u8,
    pub source: String,
    #[serde(skip_serializing)]
    pub text: String,
    pub est_tokens: u64,
    pub hash: String,
    pub droppable: bool,
}

impl Segment {
    pub fn new(name: String, priority: u8, source: String, text: String, droppable: bool) -> Self {
        let est_tokens = rustysec_token::estimate_tokens(&text);
        let hash = sha256_hex(text.as_bytes());
        Self {
            name,
            priority,
            source,
            text,
            est_tokens,
            hash,
            droppable,
        }
    }
    /// Delimited rendering for the system message (§5.2): the header names
    /// source + priority so instructions are attributable.
    pub fn render(&self) -> String {
        format!(
            "[{} priority={} source={}]\n{}",
            self.name, self.priority, self.source, self.text
        )
    }
    pub fn manifest_json(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name,
            "priority": self.priority,
            "source": self.source,
            "est_tokens": self.est_tokens,
            "hash": self.hash,
            "droppable": self.droppable,
        })
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Note,
}
impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warn",
            Severity::Note => "note",
        }
    }
}

/// One validation/lint finding. Always names the field; line when known.
#[derive(Debug, Clone, Serialize)]
pub struct Issue {
    pub severity: Severity,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}
impl Issue {
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            message: message.into(),
            field: None,
            line: None,
        }
    }
    pub fn warn(message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            message: message.into(),
            field: None,
            line: None,
        }
    }
    pub fn note(message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Note,
            message: message.into(),
            field: None,
            line: None,
        }
    }
    pub fn field(mut self, field: &str) -> Self {
        self.field = Some(field.to_string());
        self
    }
    pub fn line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }
    pub fn render(&self) -> String {
        let line = self
            .line
            .map(|l| format!(" (line {l})"))
            .unwrap_or_default();
        format!("{}: {}{}", self.severity.as_str(), self.message, line)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Safety {
    pub requires_scope: bool,
    pub approval: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safety_level: Option<String>,
}

/// Typed SKILL.md frontmatter mirroring schemas/skill-metadata.schema.json.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SkillMetadata {
    pub name: String,
    pub version: String,
    pub category: String,
    pub description: String,
    pub modes: Vec<String>,
    pub required_tools: Vec<String>,
    pub optional_tools: Vec<String>,
    pub dependencies: Vec<String>,
    pub risk_class: String,
    pub estimated_context_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_budget_hint: Option<u64>,
    /// Absence means all autonomy levels (disclosed as a note).
    pub autonomy: Vec<String>,
    pub safety: Safety,
    pub output_format: String,
    pub references: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Verdict {
    Valid,
    /// Foreign (Claude-style) skill loaded via the opt-in compat adapter
    /// with deterministically derived metadata (DC-10). Distinct from
    /// `Valid`: native strictness is unchanged.
    Compat,
    Invalid,
    Unavailable {
        missing_tools: Vec<String>,
    },
    Untrusted,
    Shadowed {
        by: PathBuf,
    },
}
impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Valid => "valid",
            Verdict::Compat => "compat",
            Verdict::Invalid => "invalid",
            Verdict::Unavailable { .. } => "unavailable",
            Verdict::Untrusted => "untrusted",
            Verdict::Shadowed { .. } => "shadowed",
        }
    }
}

/// One deterministically derived metadata field (compat adapter, DC-2):
/// disclosed in `skills show` so routing stays debuggable.
#[derive(Debug, Clone, Serialize)]
pub struct DerivedField {
    pub field: String,
    pub value: String,
    pub source: String,
}

/// Foreign frontmatter preserved as provenance (DC-8): shown in
/// `skills show`/JSON, never loaded into context.
#[derive(Debug, Clone, Serialize)]
pub struct ProvenanceField {
    pub key: String,
    pub value: String,
}

/// One body section in a compat skill's section index (DC-4).
#[derive(Debug, Clone, Serialize)]
pub struct SectionInfo {
    pub heading: String,
    pub slug: String,
    pub level: u8,
    pub est_tokens: u64,
    pub start_line: usize,
    /// Wave D knowledge index (metadata only, never context): capped
    /// keywords + CWE/CVE/tool mentions extracted deterministically.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cwe_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cve_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_mentions: Vec<String>,
}

/// One section of a skill `references/*.md` file in the Wave D
/// knowledge index. Metadata only: heading/slug/size/mentions, never
/// body text. Slices load on demand via `--reference`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ReferenceSection {
    pub heading: String,
    pub slug: String,
    pub level: u8,
    pub est_tokens: u64,
    pub keywords: Vec<String>,
    pub cwe_ids: Vec<String>,
    pub cve_ids: Vec<String>,
    pub tool_mentions: Vec<String>,
}

/// One indexed `references/*.md` file (native declared or compat
/// discovered). `declared` distinguishes frontmatter-declared files
/// from files merely present under `references/`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ReferenceInfo {
    pub file: String,
    pub declared: bool,
    pub size_bytes: u64,
    pub total_est_tokens: u64,
    /// Content hash prefix (provenance; full hash never needed).
    pub hash_prefix: String,
    /// True when the file exceeded the index read cap; section list
    /// may be incomplete and is disclosed as such.
    pub index_truncated: bool,
    pub sections: Vec<ReferenceSection>,
    /// Sections omitted from `sections` by the per-file cap.
    pub omitted_sections: u64,
}

/// Compat-adapter data attached to a foreign skill entry. Bodies are
/// never retained; this is metadata + section index + keyword index.
#[derive(Debug, Clone, Serialize)]
pub struct CompatInfo {
    pub derived: Vec<DerivedField>,
    pub provenance: Vec<ProvenanceField>,
    pub unmapped_tool_mentions: Vec<String>,
    /// Full-description keyword index (routing only, never context, DC-6).
    pub keyword_index: Vec<String>,
    pub sections: Vec<SectionInfo>,
    pub body_total_tokens: u64,
    pub slice_est_tokens: u64,
    /// "Related Skills & Chains" names before index resolution (capped
    /// into `metadata.dependencies` after discovery, cycle-safe).
    pub related_candidates: Vec<String>,
    /// Escalation phrases classified as payload examples (DC-5); slices
    /// containing them are data-labeled in context.
    pub escalation_example: bool,
}

/// One indexed skill: metadata + provenance + verdict. Bodies are never
/// stored in the index (FR-SKILL-1).
#[derive(Debug, Clone, Serialize)]
pub struct SkillEntry {
    /// Frontmatter name when parseable, else directory name.
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<SkillMetadata>,
    pub path: PathBuf,
    /// Path relative to its root, for reports.
    pub rel_path: String,
    pub source: Source,
    pub trust: Trust,
    pub verdict: Verdict,
    pub issues: Vec<Issue>,
    pub missing_tools: Vec<String>,
    /// Flat `<name>/SKILL.md` layout (compatibility, warning issued).
    pub flat_layout: bool,
    #[serde(skip_serializing)]
    pub mtime_secs: i64,
    pub size_bytes: u64,
    /// Body estimate from stat size minus frontmatter (index-time only;
    /// exact estimate is computed at validate/load time).
    pub body_est_tokens: u64,
    /// Present only for foreign skills derived by the compat adapter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compat: Option<CompatInfo>,
    /// Wave D reference index (metadata only). Empty for untrusted
    /// skills: untrusted reference text is never indexed or loaded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reference_index: Vec<ReferenceInfo>,
}

impl SkillEntry {
    pub fn is_routable(&self, allow_missing_tools: bool) -> bool {
        match &self.verdict {
            Verdict::Valid => true,
            // Compat skills whose derived required tools are missing are
            // unavailable in effect (DC-7), without losing the verdict.
            Verdict::Compat => self.missing_tools.is_empty() || allow_missing_tools,
            Verdict::Unavailable { .. } => allow_missing_tools,
            _ => false,
        }
    }
    pub fn category(&self) -> &str {
        self.metadata
            .as_ref()
            .map(|m| m.category.as_str())
            .unwrap_or("-")
    }
    pub fn version(&self) -> &str {
        self.metadata
            .as_ref()
            .map(|m| m.version.as_str())
            .unwrap_or("-")
    }
}
