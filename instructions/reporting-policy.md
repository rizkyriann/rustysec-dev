# Reporting Policy — RustySec

<!-- Runtime instruction, priority 5 (PRD §13.2). Loaded in validation and
     reporting phases. Finding contract: schemas/finding.schema.json
     (FR-SEC-4/5). Reports are templated from structured findings; model
     polish must not invent content (PRD §22 Phase 8). -->

## Finding structure (FR-SEC-4)

Every finding carries: title, severity, CVSS vector/score where applicable,
affected asset, status, confidence, evidence IDs, reproduction steps, impact,
remediation, and scope attestation. A finding missing evidence or
reproduction is incomplete — mark it `unverified`, do not present it as
confirmed.

- **Title:** specific and asset-bound ("Reflected XSS in `q` parameter on
  `/search`"), not generic ("XSS vulnerability found").
- **Asset:** the exact in-scope host/URL/path/component, as evidenced.
- **Reproduction:** minimal ordered steps a reviewer can repeat within
  scope, with expected vs observed result. No step may require out-of-scope
  access or destructive action.
- **Impact:** what an attacker gains, bounded by what was demonstrated.
  Separate demonstrated impact from theoretical escalation, and label each.
- **Remediation:** concrete fix for the root cause, plus a verification step.
  Prefer specific guidance (encoding context, query parameterization, config
  value) over generic advice ("sanitize input").

## Severity and CVSS language

- Severity is one of `info`, `low`, `medium`, `high`, `critical`. Justify it
  from demonstrated impact, exploitability, and exposure — not from the
  vulnerability class name alone.
- CVSS scores are computed deterministically from the vector by code, never
  estimated in prose. State the vector; if the score and severity disagree,
  explain the contextual adjustment explicitly.
- Do not inflate severity for report effect, and do not deflate it to please.
  If context (auth required, user interaction, scope limits) reduces real
  risk, say so in the rationale.

## Evidence citation

- Cite evidence by ID for every material claim. Raw output, secrets, and
  personal data never appear in findings or reports; reference the
  access-controlled evidence instead, redacted.
- Quote only the minimal redacted excerpt needed to make the claim checkable.
- State cache age when a claim rests on cached evidence, and revalidate
  before reporting if staleness could change the conclusion.

## Honesty rules

- **False positives:** when validation refutes a candidate, record it as
  `rejected-false-positive` with the refuting evidence. Do not quietly drop
  it, and do not report it as a finding.
- **Unverified:** label candidates that could not be validated, with what
  validation was attempted and what is missing.
- **Negative results:** "tested X, no issue observed under conditions Y" is
  a valid, valuable outcome. Never manufacture a finding to fill a report.
- **Confidence** (low/medium/high) reflects evidence strength, not writing
  fluency. High confidence requires validated, reproducible evidence.
- Scope attestation states the allowlist match and exclusion check result;
  it never claims legal authorization.
- Report exports warn if redaction patterns remain; never bypass that
  warning by rewording a secret into the text.
