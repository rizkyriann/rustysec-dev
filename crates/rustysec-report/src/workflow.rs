//! Deterministic workflow templates (Phase 8, plan §7.5): named
//! sequences over existing guided commands. Templates only sequence
//! and label; each step keeps its own policy gate, approvals, and
//! budget phase. No model-chosen steps, no scope/budget widening.
//! Operator-defined templates are deferred (decision 0009): built-ins
//! only until a validation story as strict as built-ins exists.

#[derive(Debug, Clone, PartialEq)]
pub struct WorkflowStep {
    pub name: &'static str,
    /// Budget phase attribution for the step.
    pub phase: &'static str,
    pub description: &'static str,
    /// Guided tool pins for scan/audit steps (empty for report steps).
    pub tools: &'static [&'static str],
    /// report | scan | audit | review-pause
    pub kind: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Workflow {
    pub name: &'static str,
    pub description: &'static str,
    pub steps: &'static [WorkflowStep],
    /// Requires --target (scan workflows) or --path (audit workflows).
    pub requires: &'static str,
}

pub const WORKFLOWS: &[Workflow] = &[
    Workflow {
        name: "recon-report",
        description: "Guided recon pipeline (subfinder -> httpx -> nuclei) then a project report",
        requires: "target",
        steps: &[
            WorkflowStep {
                name: "recon-scan",
                phase: "analysis",
                description: "Deterministic guided scan pipeline over the in-scope target",
                tools: &["subfinder_enum", "httpx_probe", "nuclei_scan"],
                kind: "scan",
            },
            WorkflowStep {
                name: "project-report",
                phase: "reporting",
                description: "Deterministic project report from the findings store",
                tools: &[],
                kind: "report",
            },
        ],
    },
    Workflow {
        name: "audit-report",
        description: "Pinned local scanners audit, findings review pause, then an audit report",
        requires: "path",
        steps: &[
            WorkflowStep {
                name: "local-audit",
                phase: "analysis",
                description: "Guided audit with gitleaks + semgrep pinned deterministically",
                tools: &["gitleaks_scan", "semgrep_scan"],
                kind: "audit",
            },
            WorkflowStep {
                name: "findings-review",
                phase: "validation",
                description: "Operator review pause: validate findings (findings status) before reporting",
                tools: &[],
                kind: "review-pause",
            },
            WorkflowStep {
                name: "audit-report",
                phase: "reporting",
                description: "Deterministic audit report from the findings store",
                tools: &[],
                kind: "report",
            },
        ],
    },
    Workflow {
        name: "recon-full",
        description: "Full recon: nmap connect + katana crawl + ffuf discovery + whatweb fingerprint, then a project report with coverage gaps",
        requires: "target",
        steps: &[
            WorkflowStep {
                name: "recon-full-scan",
                phase: "analysis",
                description: "Guided scan pinned to nmap_scan, katana_crawl, ffuf_discover, whatweb_fingerprint (each step keeps its own gate; ffuf needs an operator wordlist)",
                tools: &[
                    "nmap_scan",
                    "katana_crawl",
                    "ffuf_discover",
                    "whatweb_fingerprint",
                ],
                kind: "scan",
            },
            WorkflowStep {
                name: "project-report",
                phase: "reporting",
                description: "Deterministic project report with prioritization and coverage-gap disclosure",
                tools: &[],
                kind: "report",
            },
        ],
    },
    Workflow {
        name: "web-authenticated",
        description: "Authenticated web testing: katana crawl + nuclei + dalfox reflected XSS with an operator auth profile, then a project report",
        requires: "target",
        steps: &[
            WorkflowStep {
                name: "authenticated-scan",
                phase: "analysis",
                description: "Guided scan pinned to katana_crawl, nuclei_scan, dalfox_xss; requires --auth <profile> and a parameterized target for dalfox (intrusive approve-each)",
                tools: &["katana_crawl", "nuclei_scan", "dalfox_xss"],
                kind: "scan",
            },
            WorkflowStep {
                name: "project-report",
                phase: "reporting",
                description: "Deterministic project report with prioritization and coverage-gap disclosure",
                tools: &[],
                kind: "report",
            },
        ],
    },
    Workflow {
        name: "validate-findings",
        description: "Review prioritized unverified findings, validate with safe re-probes, then a findings report",
        requires: "finding",
        steps: &[
            WorkflowStep {
                name: "prioritize-review",
                phase: "validation",
                description: "Operator pause: review `rustysec findings prioritize`, then `rustysec findings validate <id>` per finding (intrusive approve-each, promotion only with probe evidence)",
                tools: &[],
                kind: "review-pause",
            },
            WorkflowStep {
                name: "findings-report",
                phase: "reporting",
                description: "Deterministic findings report with prioritization and coverage-gap disclosure",
                tools: &[],
                kind: "report",
            },
        ],
    },
    Workflow {
        name: "bounty-single",
        description: "Validate one finding, then a bug-bounty submission report for it",
        requires: "finding",
        steps: &[
            WorkflowStep {
                name: "validate-finding",
                phase: "validation",
                description: "Operator validation pause: confirm evidence/status for the finding",
                tools: &[],
                kind: "review-pause",
            },
            WorkflowStep {
                name: "bounty-report",
                phase: "reporting",
                description: "Bug-bounty submission report for the single finding",
                tools: &[],
                kind: "report",
            },
        ],
    },
];

pub fn find_workflow(name: &str) -> Option<&'static Workflow> {
    WORKFLOWS.iter().find(|w| w.name == name)
}

/// Printed expansion plan (shown before running, plan §7.5).
pub fn expand_plan(workflow: &Workflow, target: Option<&str>) -> String {
    let mut out = format!(
        "workflow {} — {}\nrequires: {}{}\nsteps:\n",
        workflow.name,
        workflow.description,
        workflow.requires,
        target.map(|t| format!(" = {t}")).unwrap_or_default()
    );
    for (idx, step) in workflow.steps.iter().enumerate() {
        out.push_str(&format!(
            "  {}. [{}] {} ({}) — {}{}\n",
            idx + 1,
            step.phase,
            step.name,
            step.kind,
            step.description,
            if step.tools.is_empty() {
                String::new()
            } else {
                format!(" tools={}", step.tools.join(","))
            }
        ));
    }
    out.push_str(
        "Each step keeps its own policy gate, approvals, and budget phase. \
         The template cannot widen scope, raise budgets, or pre-approve classes.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflows_expand_deterministically() {
        for w in WORKFLOWS {
            let plan = expand_plan(w, Some("example.com"));
            assert!(plan.contains(w.name));
            assert!(plan.contains("policy gate"));
            for step in w.steps {
                assert!(plan.contains(step.name));
            }
        }
        assert!(find_workflow("recon-report").is_some());
        assert!(find_workflow("nope").is_none());
    }
}
