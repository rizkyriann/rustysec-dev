//! RustySec deterministic reporting (Phase 8, FR-SEC-4/5/6):
//! `report/v1` model assembled in Rust from the findings store,
//! rendered offline with zero LLM calls by default (D8-2).
//! Optional narrative is grounded by a deterministic validator
//! (D8-8); redaction gate blocks secret leakage (D8-12, SEC-6/7).
//! Dependency direction: cli -> report -> (core, storage, token).
//! This crate is provider-free.

pub mod cvss;
pub mod knowledge;
pub mod model;
pub mod narrative;
pub mod remediation;
pub mod render;
pub mod synthesis;
pub mod template;
pub mod workflow;

pub use model::{
    Completeness, EvidenceMeta, Narrative, Provenance, Report, ReportData, ReportFinding,
    ReportFormat, ReportOptions, ReportType, ToolMethod, assemble, sanitize_finding, sha256_hex,
};
pub use render::{redaction_gate, render};
