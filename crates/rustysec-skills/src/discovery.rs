//! Skill discovery + metadata index + trust (FR-SKILL-1/5, D3-2/D3-3).
//! Scan reads frontmatter prefixes only; bodies are never read, hashed,
//! or retained at index time. Project skills are untrusted until explicit
//! trust; untrusted bodies are never loaded.

use crate::frontmatter::{parse_frontmatter, read_frontmatter_prefix};
use crate::validate::metadata_from;
use crate::{Issue, SkillEntry, Verdict};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Flag,
    Config,
    User,
    Project,
    Bundled,
}
impl Source {
    pub fn as_str(&self) -> &'static str {
        match self {
            Source::Flag => "flag",
            Source::Config => "config",
            Source::User => "user",
            Source::Project => "project",
            Source::Bundled => "bundled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    Trusted,
    Untrusted,
}
impl Trust {
    pub fn as_str(&self) -> &'static str {
        match self {
            Trust::Trusted => "trusted",
            Trust::Untrusted => "untrusted",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SkillRoot {
    pub path: PathBuf,
    pub source: Source,
    pub trusted: bool,
    /// Opt-in compat directory (DC-2): foreign Claude-style skills are
    /// derived; native files in the same dir stay strict.
    pub compat: bool,
    /// Explicitly configured roots error when missing; default roots are
    /// skipped silently when absent.
    pub explicit: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SkillIndex {
    pub entries: Vec<SkillEntry>,
    pub roots_scanned: Vec<(PathBuf, Source, Trust, bool)>,
    pub warnings: Vec<String>,
}

impl SkillIndex {
    pub fn get(&self, name: &str) -> Option<&SkillEntry> {
        self.entries
            .iter()
            .find(|e| e.name == name && !matches!(e.verdict, Verdict::Shadowed { .. }))
    }
    /// (valid, compat, unavailable, invalid, untrusted, shadowed)
    pub fn counts(&self) -> (usize, usize, usize, usize, usize, usize) {
        let mut valid = 0;
        let mut compat = 0;
        let mut unavailable = 0;
        let mut invalid = 0;
        let mut untrusted = 0;
        let mut shadowed = 0;
        for e in &self.entries {
            match e.verdict {
                Verdict::Valid => valid += 1,
                Verdict::Compat => compat += 1,
                Verdict::Unavailable { .. } => unavailable += 1,
                Verdict::Invalid => invalid += 1,
                Verdict::Untrusted => untrusted += 1,
                Verdict::Shadowed { .. } => shadowed += 1,
            }
        }
        (valid, compat, unavailable, invalid, untrusted, shadowed)
    }
    /// Stat-based freshness (D3-12): true when any indexed file changed
    /// mtime/size since scan; caller rescans and logs.
    pub fn is_stale(&self) -> bool {
        self.entries.iter().any(|e| {
            let Ok(meta) = std::fs::metadata(&e.path) else {
                return true;
            };
            meta.len() != e.size_bytes || mtime_secs(&meta) != e.mtime_secs
        })
    }
}

fn mtime_secs(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

struct Candidate {
    path: PathBuf,
    rel_path: String,
    dir_name: String,
    category_dir: Option<String>,
    flat: bool,
    escape_issue: Option<String>,
}

fn collect_candidates(root: &Path) -> Vec<Candidate> {
    let mut out = Vec::new();
    // Root itself is a single skill directory.
    if root.join("SKILL.md").is_file() {
        let dir_name = root
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        out.push(Candidate {
            path: root.join("SKILL.md"),
            rel_path: "SKILL.md".to_string(),
            dir_name,
            category_dir: None,
            flat: true,
            escape_issue: None,
        });
        return out;
    }
    let Ok(read) = std::fs::read_dir(root) else {
        return out;
    };
    let mut level1: Vec<PathBuf> = read.flatten().map(|e| e.path()).collect();
    level1.sort();
    for dir in level1 {
        let name = dir
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        if name.starts_with('.') || name == "_template" {
            continue;
        }
        if !dir.is_dir() {
            continue;
        }
        // Flat layout: <root>/<skill>/SKILL.md
        if dir.join("SKILL.md").is_file() {
            out.push(make_candidate(root, &dir, name.clone(), None, true));
            continue;
        }
        // Category layout: <root>/<category>/<skill>/SKILL.md
        if let Ok(read2) = std::fs::read_dir(&dir) {
            let mut level2: Vec<PathBuf> = read2.flatten().map(|e| e.path()).collect();
            level2.sort();
            for skill_dir in level2 {
                let skill_name = skill_dir
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                if skill_name.starts_with('.') || skill_name == "_template" {
                    continue;
                }
                if skill_dir.is_dir() && skill_dir.join("SKILL.md").is_file() {
                    out.push(make_candidate(
                        root,
                        &skill_dir,
                        skill_name,
                        Some(name.clone()),
                        false,
                    ));
                }
            }
        }
    }
    out
}

fn make_candidate(
    root: &Path,
    skill_dir: &Path,
    dir_name: String,
    category_dir: Option<String>,
    flat: bool,
) -> Candidate {
    let path = skill_dir.join("SKILL.md");
    let rel_path = path
        .strip_prefix(root)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| path.display().to_string());
    // Symlink confinement: resolved file must stay inside the root.
    let escape_issue = match (root.canonicalize(), path.canonicalize()) {
        (Ok(root_c), Ok(path_c)) if !path_c.starts_with(&root_c) => Some(format!(
            "skill file resolves outside its root ({}); rejected",
            path_c.display()
        )),
        _ => None,
    };
    Candidate {
        path,
        rel_path,
        dir_name,
        category_dir,
        flat,
        escape_issue,
    }
}

/// Scan roots in precedence order (highest first). `available_tools` is
/// the registry name set for required-tools availability (D3-6).
pub fn scan_roots(
    roots: &[SkillRoot],
    available_tools: &HashSet<String>,
) -> Result<SkillIndex, String> {
    let mut index = SkillIndex::default();
    let mut seen_names: HashMap<String, PathBuf> = HashMap::new();

    for root in roots {
        if !root.path.exists() {
            if root.explicit {
                return Err(format!(
                    "skills directory does not exist: {}",
                    root.path.display()
                ));
            }
            continue;
        }
        let trust = if root.trusted {
            Trust::Trusted
        } else {
            Trust::Untrusted
        };
        index
            .roots_scanned
            .push((root.path.clone(), root.source, trust, root.compat));
        let canonical_root = root
            .path
            .canonicalize()
            .unwrap_or_else(|_| root.path.clone());
        for cand in collect_candidates(&canonical_root) {
            let mut issues: Vec<Issue> = Vec::new();
            let meta = std::fs::metadata(&cand.path).ok();
            let size_bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let mtime = meta.as_ref().map(mtime_secs).unwrap_or(0);

            let (metadata, mut name, body_est, compat_info) = if let Some(escape) =
                &cand.escape_issue
            {
                issues.push(Issue::error(escape.clone()));
                (None, cand.dir_name.clone(), 0, None)
            } else {
                match read_frontmatter_prefix(&cand.path) {
                    Ok(prefix) => {
                        let (parsed, parse_issues) = parse_frontmatter(&prefix);
                        let parse_failed = parse_issues
                            .iter()
                            .any(|i| i.severity == crate::Severity::Error);
                        issues.extend(parse_issues);
                        match parsed {
                            Some(parsed)
                                if root.compat
                                    && !parse_failed
                                    && crate::compat::is_foreign_shaped(&parsed) =>
                            {
                                // Compat path (DC-2): derivation needs the
                                // body (section index, tool mentions,
                                // escalation scan). Bodies are not
                                // retained in the index.
                                if size_bytes > 4 * 1024 * 1024 {
                                    issues
                                        .push(Issue::error("compat skill file exceeds 4 MiB cap"));
                                    (None, cand.dir_name.clone(), 0, None)
                                } else {
                                    match std::fs::read_to_string(&cand.path) {
                                        Ok(text) => {
                                            let (full, _) = parse_frontmatter(&text);
                                            match full {
                                                Some(full) => {
                                                    let body =
                                                        &text[full.body_offset.min(text.len())..];
                                                    let body_start_line = text
                                                        [..full.body_offset.min(text.len())]
                                                        .matches('\n')
                                                        .count()
                                                        + 1;
                                                    let reference_files =
                                                        reference_files(&cand.path);
                                                    let derivation = crate::compat::derive_cached(
                                                        &text,
                                                        &full,
                                                        body,
                                                        body_start_line,
                                                        &cand.rel_path,
                                                        &cand.dir_name,
                                                        &reference_files,
                                                    );
                                                    issues.extend(derivation.issues);
                                                    let body_est = derivation
                                                        .compat
                                                        .as_ref()
                                                        .map(|c| c.body_total_tokens)
                                                        .unwrap_or(0);
                                                    (
                                                        derivation.metadata,
                                                        derivation.name,
                                                        body_est,
                                                        derivation.compat,
                                                    )
                                                }
                                                None => (None, cand.dir_name.clone(), 0, None),
                                            }
                                        }
                                        Err(e) => {
                                            issues.push(Issue::error(format!(
                                                "cannot read {}: {e}",
                                                cand.path.display()
                                            )));
                                            (None, cand.dir_name.clone(), 0, None)
                                        }
                                    }
                                }
                            }
                            Some(parsed) => {
                                // Native path, strict — including native
                                // files inside a compat directory and
                                // foreign files in a non-compat directory.
                                if cand.flat {
                                    issues.push(Issue::warn(
                                            "flat layout (<skill>/SKILL.md); category taken from frontmatter",
                                        ));
                                }
                                if root.compat && !crate::compat::is_native_shaped(&parsed) {
                                    issues.push(Issue::error(
                                            "unrecognized schema in compat directory: expected native fields or Claude-style name+description",
                                        ));
                                }
                                let fm_bytes = parsed.body_offset as u64;
                                let body_est = size_bytes.saturating_sub(fm_bytes) / 4;
                                let (meta, meta_issues) = metadata_from(&parsed);
                                issues.extend(meta_issues);
                                let name = meta
                                    .as_ref()
                                    .map(|m| m.name.clone())
                                    .unwrap_or_else(|| cand.dir_name.clone());
                                (meta, name, body_est, None)
                            }
                            None => (None, cand.dir_name.clone(), 0, None),
                        }
                    }
                    Err(e) => {
                        issues.push(Issue::error(e));
                        (None, cand.dir_name.clone(), 0, None)
                    }
                }
            };

            // Path identity checks (routing/trust rely on them). Compat
            // skills are exempt: their directory is a collection grouping
            // (core/playbooks/optional), not a native category, and name
            // mismatch is a derivation warning (plan §4).
            if compat_info.is_none()
                && let Some(meta) = &metadata
            {
                if meta.name != cand.dir_name {
                    issues.push(Issue::error(format!(
                        "name `{}` does not match directory `{}`",
                        meta.name, cand.dir_name
                    )));
                }
                if let Some(cat_dir) = &cand.category_dir {
                    if &meta.category != cat_dir {
                        issues.push(Issue::error(format!(
                            "category `{}` does not match directory `{cat_dir}`",
                            meta.category
                        )));
                    }
                }
                if body_est > crate::validate::BODY_HARD_CAP {
                    issues.push(Issue::error(format!(
                        "body ~{body_est} est. tokens exceeds {} hard cap; move detail to references/",
                        crate::validate::BODY_HARD_CAP
                    )));
                }
            }
            if name.is_empty() {
                name = cand.dir_name.clone();
            }

            let missing_tools: Vec<String> = metadata
                .as_ref()
                .map(|m| {
                    m.required_tools
                        .iter()
                        .filter(|t| !available_tools.contains(*t))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();

            let has_error = issues.iter().any(|i| i.severity == crate::Severity::Error);
            let verdict = if let Some(winner) = seen_names.get(&name) {
                Verdict::Shadowed { by: winner.clone() }
            } else if trust == Trust::Untrusted {
                Verdict::Untrusted
            } else if has_error || metadata.is_none() {
                Verdict::Invalid
            } else if compat_info.is_some() {
                Verdict::Compat
            } else if !missing_tools.is_empty() {
                Verdict::Unavailable {
                    missing_tools: missing_tools.clone(),
                }
            } else {
                Verdict::Valid
            };
            if !matches!(verdict, Verdict::Shadowed { .. }) {
                seen_names.insert(name.clone(), cand.path.clone());
            }

            // Wave D reference index (metadata only); untrusted
            // skills are never indexed (their text is never loaded).
            let reference_index = if trust == Trust::Trusted {
                let declared = metadata
                    .as_ref()
                    .map(|m| m.references.clone())
                    .unwrap_or_default();
                crate::references::build_reference_index(&cand.path, &declared)
            } else {
                Vec::new()
            };
            index.entries.push(SkillEntry {
                name,
                metadata,
                path: cand.path,
                rel_path: cand.rel_path,
                source: root.source,
                trust,
                verdict,
                issues,
                missing_tools,
                flat_layout: cand.flat,
                mtime_secs: mtime,
                size_bytes,
                body_est_tokens: body_est,
                compat: compat_info,
                reference_index,
            });
        }
    }

    resolve_compat_dependencies(&mut index);
    resolve_dependencies(&mut index);
    Ok(index)
}

/// A skill's own `references/*.md` filenames (sorted, capped). Sibling
/// files elsewhere in a compat collection (its AGENTS.md/SOUL.md/README)
/// are never indexed or loaded as instructions (plan §7).
pub fn reference_files(skill_path: &Path) -> Vec<String> {
    let Some(dir) = skill_path.parent() else {
        return Vec::new();
    };
    let refs = dir.join("references");
    let Ok(read) = std::fs::read_dir(&refs) else {
        return Vec::new();
    };
    let mut out: Vec<String> = read
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            (name.ends_with(".md") && !name.starts_with('.')).then_some(name)
        })
        .collect();
    out.sort();
    out.truncate(16);
    out
}

/// Compat dependency resolution (plan §5): "Related Skills & Chains"
/// candidates that resolve to routable entries become dependencies,
/// capped at 2, with cycle-creating edges dropped deterministically
/// (relatedness is mutual in foreign collections; a cycle must not
/// invalidate both skills). `bb-methodology` gets none: it cannot
/// pull the catalog (plan §9).
fn resolve_compat_dependencies(index: &mut SkillIndex) {
    let routable: HashSet<String> = index
        .entries
        .iter()
        .filter(|e| {
            matches!(e.verdict, Verdict::Valid | Verdict::Compat) && e.missing_tools.is_empty()
        })
        .map(|e| e.name.clone())
        .collect();
    // Existing dependency graph (native + already-accepted compat edges).
    let mut graph: HashMap<String, Vec<String>> = index
        .entries
        .iter()
        .filter_map(|e| {
            e.metadata
                .as_ref()
                .map(|m| (e.name.clone(), m.dependencies.clone()))
        })
        .collect();
    fn reaches(graph: &HashMap<String, Vec<String>>, from: &str, target: &str) -> bool {
        let mut stack = vec![from.to_string()];
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(node) = stack.pop() {
            if node == target {
                return true;
            }
            if seen.insert(node.clone()) {
                if let Some(deps) = graph.get(&node) {
                    stack.extend(deps.iter().cloned());
                }
            }
        }
        false
    }
    for entry in index.entries.iter_mut() {
        if entry.verdict != Verdict::Compat || entry.name == "bb-methodology" {
            continue;
        }
        let Some(compat) = &entry.compat else {
            continue;
        };
        let mut deps: Vec<String> = Vec::new();
        for cand in &compat.related_candidates {
            if deps.len() >= 2 {
                break;
            }
            if cand == &entry.name || !routable.contains(cand) || deps.contains(cand) {
                continue;
            }
            if reaches(&graph, cand, &entry.name) {
                continue; // would create a cycle
            }
            deps.push(cand.clone());
        }
        if let Some(meta) = &mut entry.metadata {
            meta.dependencies = deps.clone();
        }
        graph.insert(entry.name.clone(), deps.clone());
        if let Some(compat) = &mut entry.compat {
            compat.derived.push(crate::DerivedField {
                field: "dependencies".to_string(),
                value: if deps.is_empty() {
                    "(none resolved)".to_string()
                } else {
                    deps.join(", ")
                },
                source: "Related Skills & Chains section, resolved in index, capped 2, cycle-safe"
                    .to_string(),
            });
        }
    }
}

/// Dependency existence/cycle/availability resolution (D3-11). Mutates
/// verdicts: cycle → invalid; missing/invalid/unavailable dependency →
/// dependent unavailable with the chain named.
fn resolve_dependencies(index: &mut SkillIndex) {
    // Cycle detection over non-shadowed entries with metadata.
    let names: HashSet<String> = index
        .entries
        .iter()
        .filter(|e| !matches!(e.verdict, Verdict::Shadowed { .. }))
        .map(|e| e.name.clone())
        .collect();
    let deps_of: HashMap<String, Vec<String>> = index
        .entries
        .iter()
        .filter(|e| !matches!(e.verdict, Verdict::Shadowed { .. }))
        .filter_map(|e| {
            e.metadata
                .as_ref()
                .map(|m| (e.name.clone(), m.dependencies.clone()))
        })
        .collect();

    fn find_cycle(
        node: &str,
        deps_of: &HashMap<String, Vec<String>>,
        stack: &mut Vec<String>,
        done: &mut HashSet<String>,
    ) -> Option<Vec<String>> {
        if done.contains(node) {
            return None;
        }
        if let Some(pos) = stack.iter().position(|n| n == node) {
            let mut cycle = stack[pos..].to_vec();
            cycle.push(node.to_string());
            return Some(cycle);
        }
        stack.push(node.to_string());
        if let Some(deps) = deps_of.get(node) {
            for dep in deps {
                if let Some(cycle) = find_cycle(dep, deps_of, stack, done) {
                    return Some(cycle);
                }
            }
        }
        stack.pop();
        done.insert(node.to_string());
        None
    }

    let mut cyclic: HashSet<String> = HashSet::new();
    let mut done: HashSet<String> = HashSet::new();
    for name in deps_of.keys() {
        let mut stack = Vec::new();
        if let Some(cycle) = find_cycle(name, &deps_of, &mut stack, &mut done) {
            for member in &cycle {
                cyclic.insert(member.clone());
            }
            for entry in index.entries.iter_mut() {
                if cycle.contains(&entry.name)
                    && !matches!(entry.verdict, Verdict::Shadowed { .. } | Verdict::Untrusted)
                {
                    entry.issues.push(Issue::error(format!(
                        "dependency cycle: {}",
                        cycle.join(" -> ")
                    )));
                }
            }
        }
    }

    // Verdict snapshot for dependency status checks.
    let verdicts: HashMap<String, Verdict> = index
        .entries
        .iter()
        .filter(|e| !matches!(e.verdict, Verdict::Shadowed { .. }))
        .map(|e| (e.name.clone(), e.verdict.clone()))
        .collect();

    for entry in index.entries.iter_mut() {
        if matches!(entry.verdict, Verdict::Shadowed { .. } | Verdict::Untrusted) {
            continue;
        }
        if cyclic.contains(&entry.name) {
            entry.verdict = Verdict::Invalid;
            continue;
        }
        let Some(meta) = &entry.metadata else {
            continue;
        };
        let mut unavailable_reasons: Vec<String> = Vec::new();
        for dep in &meta.dependencies {
            if !names.contains(dep) {
                unavailable_reasons.push(format!("dependency `{dep}` not found"));
            } else {
                match verdicts.get(dep) {
                    Some(Verdict::Valid) | Some(Verdict::Compat) => {}
                    Some(Verdict::Unavailable { .. }) => {
                        unavailable_reasons.push(format!("dependency `{dep}` is unavailable"))
                    }
                    Some(Verdict::Untrusted) => {
                        unavailable_reasons.push(format!("dependency `{dep}` is untrusted"))
                    }
                    _ => unavailable_reasons.push(format!("dependency `{dep}` is invalid")),
                }
            }
        }
        if !unavailable_reasons.is_empty()
            && matches!(
                entry.verdict,
                Verdict::Valid | Verdict::Compat | Verdict::Unavailable { .. }
            )
        {
            for reason in &unavailable_reasons {
                entry.issues.push(Issue::warn(reason.clone()));
            }
            if matches!(entry.verdict, Verdict::Valid) {
                entry.verdict = Verdict::Unavailable {
                    missing_tools: entry.missing_tools.clone(),
                };
            }
        }
    }
}

/// Full body validation for one entry (validate/lint commands + load-time
/// re-validation). Reads the whole file; discovery never calls this.
pub fn full_validate(entry: &SkillEntry) -> Vec<Issue> {
    let mut issues = entry.issues.clone();
    let Ok(text) = std::fs::read_to_string(&entry.path) else {
        issues.push(Issue::error(format!(
            "cannot read {}",
            entry.path.display()
        )));
        return issues;
    };
    let (parsed, parse_issues) = parse_frontmatter(&text);
    // Avoid duplicating parse issues already recorded at index time.
    for issue in parse_issues {
        if !issues.iter().any(|i| i.message == issue.message) {
            issues.push(issue);
        }
    }
    if let Some(parsed) = parsed {
        let body = &text[parsed.body_offset.min(text.len())..];
        let body_start_line = text[..parsed.body_offset.min(text.len())]
            .matches('\n')
            .count()
            + 1;
        // Compat entries re-derive instead of native body lint: the body
        // cap is enforced by slicing, escalation by classification (DC-5).
        let body_issues = if entry.compat.is_some() {
            let dir_name = entry
                .path
                .parent()
                .and_then(|d| d.file_name())
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            crate::compat::derive_cached(
                &text,
                &parsed,
                body,
                body_start_line,
                &entry.rel_path,
                &dir_name,
                &reference_files(&entry.path),
            )
            .issues
        } else {
            crate::validate::validate_body(body, entry.metadata.as_ref(), body_start_line)
        };
        for issue in body_issues {
            if !issues.iter().any(|i| i.message == issue.message) {
                issues.push(issue);
            }
        }
        // Declared references must exist under references/.
        if let Some(meta) = &entry.metadata {
            if let Some(dir) = entry.path.parent() {
                for reference in &meta.references {
                    let ref_path = dir.join("references").join(reference);
                    if !ref_path.is_file() {
                        issues.push(
                            Issue::error(format!(
                                "declared reference `{reference}` not found under references/"
                            ))
                            .field("references"),
                        );
                    }
                }
            }
        }
    }
    issues
}

/// Load a routed skill body as a priority-6 segment: full re-validation,
/// hash, redaction. Fails with issues when the skill became invalid.
pub fn load_skill_body(entry: &SkillEntry) -> Result<crate::Segment, Vec<Issue>> {
    load_skill_body_for(entry, "")
}

/// Like `load_skill_body`, with the task prompt so compat slicing can
/// prioritize keyword-matching sections (DC-4). Native bodies ignore it.
pub fn load_skill_body_for(entry: &SkillEntry, prompt: &str) -> Result<crate::Segment, Vec<Issue>> {
    let text = std::fs::read_to_string(&entry.path).map_err(|e| {
        vec![Issue::error(format!(
            "cannot read {}: {e}",
            entry.path.display()
        ))]
    })?;
    let (parsed, mut issues) = parse_frontmatter(&text);
    let Some(parsed) = parsed else {
        return Err(issues);
    };
    let body = &text[parsed.body_offset.min(text.len())..];
    let body_start_line = text[..parsed.body_offset.min(text.len())]
        .matches('\n')
        .count()
        + 1;
    if entry.compat.is_some() {
        // Compat load: re-derive from the current file (a file that
        // became imperative-escalation since indexing fails here), then
        // slice under the cap with prompt-keyword priority.
        if issues.iter().any(|i| i.severity == crate::Severity::Error) {
            return Err(issues);
        }
        let dir_name = entry
            .path
            .parent()
            .and_then(|d| d.file_name())
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let derivation = crate::compat::derive(
            &parsed,
            body,
            body_start_line,
            &entry.rel_path,
            &dir_name,
            &reference_files(&entry.path),
        );
        issues.extend(derivation.issues);
        if issues.iter().any(|i| i.severity == crate::Severity::Error)
            || derivation.metadata.is_none()
        {
            return Err(issues);
        }
        let meta = derivation.metadata.unwrap();
        let escalation_example = derivation
            .compat
            .as_ref()
            .map(|c| c.escalation_example)
            .unwrap_or(false);
        let keywords = crate::routing::keywords(prompt);
        let slice = crate::compat::slice_body(
            body,
            body_start_line,
            &meta.name,
            &meta.version,
            &keywords,
            escalation_example,
        );
        return Ok(crate::Segment::new(
            format!("skill:{}@{}", meta.name, meta.version),
            6,
            entry.source.as_str().to_string(),
            slice.text,
            false,
        ));
    }
    let (meta, meta_issues) = metadata_from(&parsed);
    issues.extend(meta_issues);
    issues.extend(crate::validate::validate_body(
        body,
        meta.as_ref(),
        body_start_line,
    ));
    if issues.iter().any(|i| i.severity == crate::Severity::Error) || meta.is_none() {
        return Err(issues);
    }
    let meta = meta.unwrap();
    let clean = crate::instructions::strip_html_comments(body);
    let redacted = rustysec_core::redact::redact(&clean);
    Ok(crate::Segment::new(
        format!("skill:{}@{}", meta.name, meta.version),
        6,
        entry.source.as_str().to_string(),
        redacted,
        false,
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn write_skill(root: &Path, category: &str, name: &str, frontmatter: &str, body: &str) {
        let dir = root.join(category).join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            format!("---\n{frontmatter}---\n{body}"),
        )
        .unwrap();
    }

    pub const GOOD_FM: &str = "name: hardcoded-secrets\nversion: 0.1.0\ncategory: source-code-security\ndescription: Find hardcoded secrets in source code using pattern search.\nmodes: [audit]\nrequired_tools: [fs_search, fs_read]\nrisk_class: read-only\nestimated_context_tokens: 100\nsafety:\n  requires_scope: false\n  approval: assisted-auto\noutput_format: findings-v1\n";

    fn tools() -> HashSet<String> {
        ["fs_search", "fs_read", "fs_list"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn discovery_trust_shadowing_availability() {
        let user = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        write_skill(
            user.path(),
            "source-code-security",
            "hardcoded-secrets",
            GOOD_FM,
            "CANARY-BODY-TEXT procedure",
        );
        write_skill(
            project.path(),
            "source-code-security",
            "hardcoded-secrets",
            GOOD_FM,
            "shadow body",
        );
        // Unavailable: required tool not in registry.
        write_skill(
            user.path(),
            "reconnaissance",
            "subdomain-enumeration",
            &GOOD_FM
                .replace("hardcoded-secrets", "subdomain-enumeration")
                .replace("source-code-security", "reconnaissance")
                .replace("[fs_search, fs_read]", "[subfinder]"),
            "body",
        );
        let roots = vec![
            SkillRoot {
                path: user.path().to_path_buf(),
                source: Source::User,
                trusted: true,
                explicit: true,
                compat: false,
            },
            SkillRoot {
                path: project.path().to_path_buf(),
                source: Source::Project,
                trusted: false,
                explicit: false,
                compat: false,
            },
        ];
        let index = scan_roots(&roots, &tools()).unwrap();
        let (valid, _compat, unavailable, _invalid, _untrusted, shadowed) = index.counts();
        assert_eq!(
            valid,
            1,
            "{:?}",
            index
                .entries
                .iter()
                .map(|e| (&e.name, e.verdict.as_str()))
                .collect::<Vec<_>>()
        );
        assert_eq!(unavailable, 1);
        assert_eq!(shadowed, 1);
        // Body canary never retained in the index.
        let dump = format!("{:?}", index.entries);
        assert!(!dump.contains("CANARY-BODY-TEXT"));
        let entry = index.get("hardcoded-secrets").unwrap();
        assert_eq!(entry.verdict, Verdict::Valid);
        let seg = load_skill_body(entry).unwrap();
        assert!(seg.text.contains("CANARY-BODY-TEXT"));
        assert_eq!(seg.priority, 6);
    }

    #[test]
    fn untrusted_project_not_routable() {
        let project = tempfile::tempdir().unwrap();
        write_skill(
            project.path(),
            "source-code-security",
            "hardcoded-secrets",
            GOOD_FM,
            "body",
        );
        let roots = vec![SkillRoot {
            path: project.path().to_path_buf(),
            source: Source::Project,
            trusted: false,
            explicit: false,
            compat: false,
        }];
        let index = scan_roots(&roots, &tools()).unwrap();
        assert_eq!(index.entries[0].verdict, Verdict::Untrusted);
        assert!(!index.entries[0].is_routable(true));
    }

    #[test]
    fn dependency_cycle_invalid() {
        let user = tempfile::tempdir().unwrap();
        write_skill(
            user.path(),
            "learning",
            "skill-a",
            &GOOD_FM
                .replace("hardcoded-secrets", "skill-a")
                .replace("source-code-security", "learning")
                .replace("output_format:", "dependencies: [skill-b]\noutput_format:"),
            "body",
        );
        write_skill(
            user.path(),
            "learning",
            "skill-b",
            &GOOD_FM
                .replace("hardcoded-secrets", "skill-b")
                .replace("source-code-security", "learning")
                .replace("output_format:", "dependencies: [skill-a]\noutput_format:"),
            "body",
        );
        let roots = vec![SkillRoot {
            path: user.path().to_path_buf(),
            source: Source::User,
            trusted: true,
            explicit: true,
            compat: false,
        }];
        let index = scan_roots(&roots, &tools()).unwrap();
        assert!(
            index.entries.iter().all(|e| e.verdict == Verdict::Invalid),
            "{:?}",
            index
                .entries
                .iter()
                .map(|e| e.verdict.as_str())
                .collect::<Vec<_>>()
        );
    }
}
