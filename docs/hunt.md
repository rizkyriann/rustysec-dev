# Planner–worker hunt loop (Phase 11 Waves B + F)

Plan: `docs/deep-hunting-plan.md` §5. Decision:
`docs/decisions/0014-phase-11-deep-hunting.md` (Wave B section).
State model: `docs/graph.md` (Wave A).

```sh
# Deterministic planner (default): zero LLM tokens, no API key needed
rustysec hunt --scope scope.toml --engagement example \
  --approve-class network-passive --approve-class network-active
rustysec hunt --scope scope.toml --engagement example --plan-only
rustysec hunt resume example --scope scope.toml
# Opt-in LLM planner (budgeted; proposals validated by Rust)
rustysec hunt --scope scope.toml --engagement example --planner llm \
  --planning-budget-tokens 4000 --skills-compat ~/bug-bounty-skill
rustysec hunt --scope scope.toml --engagement example --auth alice --auth-b bob
rustysec intent list --engagement example --status proposed   # awaiting approval
rustysec intent approve <intent-id>                            # intrusive, approve-each
rustysec graph chains --engagement example       # Wave F correlation, proof-per-link
rustysec graph prioritize --engagement example   # transparent intent scores
```

## How it works

Each round: planner reads graph + coverage gaps + unverified
findings and proposes typed intents → Rust validates/dedups them
(storage) → workers (≤3) claim approved intents atomically and
execute exactly one typed adapter per intent through the full
policy gate (scope re-checked at execution, approvals, rate limit,
audit, evidence, graph write, findings upsert) → deterministic
summary (`hunt-summary/v1` with `--json`) and a resumable state.

- **Deterministic planner (DH-3, default).** Priority order:
  unverified findings → validation; untested surface →
  enumerate (passive) / fingerprint / crawl; Wave D deep recon
  adds archive + certs on domains (passive), dns
  (subdomain-takeover) on subdomains/hosts, js (secrets) on JS
  endpoints, and GET params on other endpoints (intent kinds
  `archive|certs|dns|js|params`, see `docs/deep-recon.md`); Wave E
  active-validation gaps (ssrf/ssti/sqli/idor/race/cache/
  smuggling, see `docs/active-validation.md`) become intrusive
  `validate` intents (idor only with `--auth-b`; sqli maps to
  sqlmap when installed, else nuclei `sqli` tags); adapter-backed
  coverage gaps → vuln-class intents (skill-routed `hunt-*` when
  present in `--skills-compat`, names only, files never modified);
  stale assets → re-enumeration. Routine next-step decisions cost
  **0 provider tokens** and need no API key.
- **LLM planner (opt-in).** `--planner llm` sends a compact graph
  digest (≤2,500 est. tokens, DH-20) and accepts only strict-JSON
  intent proposals. Proposals are untrusted: asset must be in the
  graph, kind/class enums, risk class must equal the Rust-mapped
  execution risk, scope re-checked, and any tool/command/target
  field rejects the proposal — the model cannot name tools or
  arguments. Spend is capped by `--planning-budget-tokens`
  (pre-flight estimate + reserve; refused before any provider
  call) and recorded as `planning` usage. Nothing valid proposed
  → deterministic fallback, disclosed.
- **Workers (DH-4/DH-5).** Typed adapters only; the intent→tool
  mapping and all arguments are built in Rust. An intent whose
  mapped risk exceeds its declared risk class is blocked
  (under-classified proposals never execute). `chain` intents have
  no executor until Wave F; `report` intents are deterministic
  summaries. Coverage is marked tested-clean by completion only
  for class-precise adapters (dalfox→xss, gitleaks/js_analyze→
  secrets, dns_resolve→subdomain-takeover, Wave E probes→their
  class); a nuclei default-profile run never marks a class tested
  (sqli/ssti tag profiles mark via parser signals), and gap
  classes without an adapter (csrf/rce/lfi/…) are disclosed,
  never fake-tested.
- **Noise governor.** Shared token buckets (global + per-host) at
  the effective rate: ceiling 10 req/s, scope/config may only
  lower; adapter-internal rate flags are divided across workers.
  429/5xx/WAF envelope signals pause the host (30s doubling to
  300s) and block the intent with disclosure.
- **Approvals (DH-7).** Non-intrusive planner intents auto-approve
  as queue state in assisted/autonomous mode; the policy gate
  still prompts per risk class unless `--approve-class` covers it.
  Intrusive intents stay `proposed` until `intent approve`, then
  still approve-each at the gate in assisted mode; in autonomous
  mode intrusive intents wait unclaimed. Prompts are serialized
  through one approval queue — concurrent workers never interleave
  prompts. Manual mode auto-approves nothing.
- **Budgets (DH-6).** Per-intent caps (tokens/tools/seconds;
  planner default 2,500/1/900, clamped to the engagement cap) and
  the engagement cap (`--budget-tokens`, stored on the
  engagement). Counted spend = cumulative provider tokens across
  engagement sessions + this run's envelope context estimate;
  budget hard stop exits 4 with the summary. `--max-intents`,
  `--max-seconds`, and `--coverage-target` are additional stop
  conditions; Ctrl-C stops between intents.
- **Resume.** `hunt resume` re-validates the scope hash (mismatch
  exits 3, zero provider calls), requeues claimed/running/blocked intents
  from a dead run (blocked intrusive returns to proposed;
  a transient tool-unavailable block must not stall the
  engagement), and builds a fresh gate — approvals are never
  carried. Done and finally-failed intents coalesce within the
  24h freshness TTL, so
  resume does not re-execute finished work. Failed intents retry
  at most twice (attempt cap, disclosed).
- **Auth.** `--auth <profile>` binds the vault profile; intents
  carry `authenticated:<label>` and a run/intent auth-state
  mismatch blocks instead of mislabeling coverage.

- **Wave F prioritization + chaining.** Stored intent priority is
  a transparent score (asset value + coverage gap + signal +
  cost efficiency; `docs/synthesis.md`), recomputed by Rust for
  deterministic and LLM proposals alike — model priority is only
  the signal input. With ≥2 unverified findings the planner
  proposes a read-only `chain` intent; the LLM planner may also
  propose `chain` (read-only only). Chain execution is
  deterministic correlation over graph+findings+proof (zero
  tokens, no tool call, no coverage assertion); a chain is
  validated only with proof per finding link (DH-18). The hunt
  summary (text and `--json` graph.synthesis) reports coverage %,
  chains validated/unverified, proof-bound validated counts, and
  top scored intents.

Exit codes: 0 normal stop (including `awaiting_approval` /
`no_valid_intents` / coverage target), 2 usage, 3 scope/engagement
block, 4 budget exhausted, 5 provider construction error.
