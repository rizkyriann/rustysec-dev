# Decision 0012 — Routing precision, port targets, chat grounding

Date: 2026-12-10. Trigger: live DVWA lab test with the operator's
compat skill collection.

## Findings

- `scan 127.0.0.1` httpx reported 0 alive: DVWA listens on 8080 and
  a bare host probes default ports. Scope entries could not express
  a port (`127.0.0.1:8080` was an invalid scope entry), and URL
  entries silently ignored ports.
- Guided scan synthesis auto-routed `recon-scope-triage` +
  `m365-entra-attack`; SSRF plan chat routed `recon-scope-triage` +
  `payload-ssrf` instead of `hunt-ssrf` (recon-scope classification,
  category bonus, negated "payload" keyword, IP-octet keywords).
- Chat invented placeholder evidence IDs, echoed the scope file
  path, and proposed interactsh OOB despite OAST-off policy.

## Decisions

- Scope entries and targets are port-aware: `host:port`,
  `[ipv6]:port`, `*.domain:port`, CIDR:port, and URL ports. An entry
  without a port matches any port (back-compatible); a port-scoped
  entry matches only that effective port (scheme defaults count).
  Invalid ports, userinfo, flag-like targets, and non-http(s)
  schemes fail closed. Targets canonicalize (`normalize_target`) so
  equivalent spellings share cache keys; httpx/nuclei target files
  carry host:port/URL lines verbatim.
- Classification: a named vulnerability class is `vuln-hunt`, not
  recon-scope. Routing: triage/orchestrator skills load only for
  triage/methodology-shaped prompts or pins; payload skills only on
  explicit payload request or pins; hunt playbooks are primary for
  hunt/test prompts; category match without a topic match does not
  qualify; harness vocabulary and numeric tokens never match.
  Guided synthesis auto-routes nothing — pinned skills only.
- Grounding: mode summary forbids invented/placeholder evidence
  IDs, scope-path mention, and OAST/interactsh proposals; the scope
  summary no longer contains the file path; a deterministic
  post-check appends a grounding warning when final text cites
  unknown `ev_*` IDs or proposes OAST.
