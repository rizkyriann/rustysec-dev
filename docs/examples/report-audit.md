# Example Audit Report \(fixture data\)

- Report ID: `rpt_fa0f4068850f5291` · Type: audit · Generated: 2026-12-10T10:17:01.116914031Z (UTC)
- Generator: RustySec 0.1.0 (deterministic)
- Author: RustySec examples

> Scope attestation states configured-scope status only; it is not a claim of legal authorization.
> Contains target data — review before sharing. Unverified findings are marked UNVERIFIED and are not confirmed results.

## Executive summary

2 finding(s) matched (critical: 0, high: 1, medium: 0, low: 1, info: 0); 2 asset(s); 2 unverified; 0 rejected false positive(s); 0 regressed.

## Scope and methodology

- Mode: unspecified
- Sessions: (none recorded)
- Period: 2026-12-10T10:17:01.09451322Z to 2026-12-10T10:17:01.105919854Z
- Tools: (no tool executions recorded for this scope)

## Findings summary

| Severity | Count |
|---|---|
| critical | 0 |
| high | 1 |
| medium | 0 |
| low | 1 |
| info | 0 |

Observations total: 2 (durable findings: 2).

## Findings

No confirmed findings in this report.

## Appendix — UNVERIFIED findings

These findings are NOT confirmed. Each requires validation before submission.

### find_01M9FQ9MD6J908F6XYMQ2Q4TZT — Hardcoded secret in config (UNVERIFIED)

- Severity: high · Confidence: medium · Status: candidate
- Asset: src/config.rs:10
- Scope attestation: operator-created finding; configured-scope status not asserted
- Reproduction:
  1. operator-created; validate manually before reporting
- Impact: unassessed \(operator-created, candidate\)
- Remediation: Remediation not yet assessed. (source: none)
- Evidence IDs: (none — unverified)
- Provenance: source=manual · seen x1 (first 2026-12-10T10:17:01.09451322Z, last 2026-12-10T10:17:01.09451322Z)

### find_01M9FQ9MDJX2XB2M328ZK5P6ZF — Missing security header (UNVERIFIED)

- Severity: low · Confidence: medium · Status: candidate
- Asset: https://app.example.com
- Scope attestation: operator-created finding; configured-scope status not asserted
- Reproduction:
  1. operator-created; validate manually before reporting
- Impact: unassessed \(operator-created, candidate\)
- Remediation: Remediation not yet assessed. (source: none)
- Evidence IDs: (none — unverified)
- Provenance: source=manual · seen x1 (first 2026-12-10T10:17:01.105919854Z, last 2026-12-10T10:17:01.105919854Z)

## Timeline

- 2026-12-10T10:17:01.09451322Z [finding] Finding find\_01M9FQ9MD6J908F6XYMQ2Q4TZT first observed: Hardcoded secret in config
- 2026-12-10T10:17:01.105919854Z [finding] Finding find\_01M9FQ9MDJX2XB2M328ZK5P6ZF first observed: Missing security header

## Limitations

- 2 finding\(s\) are unverified/candidate and listed only in the appendix; they are not confirmed results.

Completeness warnings:
- find\_01M9FQ9MD6J908F6XYMQ2Q4TZT: remediation not yet assessed
- find\_01M9FQ9MDJX2XB2M328ZK5P6ZF: remediation not yet assessed
- 2 unverified finding\(s\) in appendix; not presented as confirmed

## Token and cost usage

- Calls: 0 · Input: 0 · Output: 0 · Cached: 0 · Estimated cost: $0.0000 (estimate)
