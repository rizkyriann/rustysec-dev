# Decision 0011 — Skills compatibility adapter (DC-1..DC-14)

Date: 2026-12-10. Implements `docs/skills-compat-plan.md` with the
approved defaults DC-1..DC-14. Rizky's collection is loaded as-is;
his files are never rewritten (corpus test asserts SHA-256 hashes
before/after). Zero new dependencies (DC-13).

## What was built

- Opt-in per directory: `--skills-compat <dir>` (repeatable) on
  `chat`/`scan`/`audit`/`tui`/`session resume` and all `skills`
  subcommands, plus `[skills] compat_dirs`. Plain `--skills-dir` on
  the same collection stays strict (184 invalid, exit 2). Native
  files inside a compat directory take the strict native path;
  foreign files there derive. Verdict `compat` is distinct from
  `valid` (DC-10); `skills validate` exits 0 iff nothing is
  `invalid`, `--strict` also fails compat warnings/missing derived
  tools.
- Deterministic derivation (`crates/rustysec-skills/src/compat.rs`),
  every field disclosed in `skills show` as
  `derived: <field>=<value> (from <source>)`: category (explicit →
  `core/` table → name-keyword overrides → path default; never
  `learning`), modes `bug-bounty`+`lab` (reporting also `audit`),
  conservative risk (name signals, then heading signals, unclear ⇒
  `network-active`), safety level/approval/requires-scope from risk,
  `output_format: markdown-v1`, version `0.0.0-compat` unless a
  usable version is present, `estimated_context_tokens` = measured
  default slice. Provenance (`sources`, `report_count`, `license`,
  `triggers`, `tags`, unknowns) is preserved for show/JSON, never
  context (DC-8).
- `required_tools` only from registry tools (gitleaks/semgrep/
  subfinder/httpx/nuclei adapters) mentioned in a tools/commands
  context (code fence, tools/install/usage heading, command shape,
  frontmatter `tools` list); max 2 required, rest optional.
  Unmapped mentions (burp, ffuf, sqlmap, interactsh, …) are
  provenance only and never make a skill unavailable (DC-7);
  interactsh mentions carry the standing OAST-off note. Missing
  derived tools keep the `compat` verdict but exclude from routing
  unless pinned with `--allow-missing-tools`.
- Description summary ≤200 chars, extractive, trigger clause
  (`Use when…`) preferred over `Hunting skill for…`, report/payout
  noise sentences stripped; full description is a local keyword
  index only (DC-6).
- Body section index + whole-section slicing ≤1,200 est. tokens
  (DC-4): safety banner > keyword-matching sections > canonical
  value order (methodology > validation > payload > targets >
  bypass > output > anti-patterns); paragraph sub-slicing only when
  one section alone exceeds the budget. The segment header lists
  included/omitted sections with `--reference <skill>:<slug>`
  addresses; omitted sections load through the existing reference
  mechanism (priority 7, 600-token cap). Slices are redacted and
  HTML-comment-stripped; escalation-example slices are data-labeled.
- Escalation classification (DC-5): quoted/backticked/fenced or
  payload/injection/example context ⇒ warning
  `escalation-example`; imperative instruction-to-agent or
  ambiguous ⇒ `invalid`, same strictness as native. Negations are
  not flagged (existing rule).
- Routing: existing scoring plus name-token weighting by document
  frequency (rare class tokens `idor`/`ssrf` = 40, common `api` =
  10), corpus-generic stoplist, plural normalization, `hunt-*`
  playbook tiebreak, full-description keyword index. A strong name
  token qualifies a skill. Cheap-model fallback sends top-K=12
  eligible candidates' metadata only. `bb-methodology` auto-routes
  only for methodology-shaped prompts (or pin) and has no derived
  dependencies — it cannot pull the catalog. Related-skills
  dependencies are capped at 2, cycle-safe (mutual relatedness
  becomes one directed edge), and compat dependency expansion
  truncates to the skill cap instead of erroring.
- Trust unchanged (DC-9): project compat dirs are untrusted until
  `--trust-project-skills`; only `**/SKILL.md` is indexed, the
  collection's `AGENTS.md`/`SOUL.md`/`README.md` are never loaded
  (stated in `skills list` output). Policy gate receives no skill
  input, as before.
- `skills export-native <name> --out <dir>` (DC-12): writes a new
  native copy (`<category>/<name>/SKILL.md`, sliced body, omitted
  sections + provenance under `references/`), refuses inside the
  source collection and refuses overwrite; exported copy passes
  strict native validate (escalation-example phrases hyphenated in
  the copy, disclosed in its provenance file).

## Measured on the real corpus (184 skills, read-only)

- Verdicts: **184 compat, 0 invalid** (`skills validate
  --skills-compat`, exit 0). Strict `--skills-dir` on the same
  collection: 184 invalid, exit 2 (native behavior unchanged).
- Slices: median 1,066, p90 1,175, max 1,200 est. tokens (body
  median ~1,629). Every routed compat skill ≤ the native cap.
- Derived categories: web-security 101, vulnerability-research 45,
  reconnaissance 19, network-security 10, reporting 6,
  source-code-security 2, windows-ad 1. Risk: intrusive 131,
  network-active 30, network-passive 13, read-only 10
  (conservative by design). 35 skills derive required tools
  (nuclei_scan 27, httpx_probe 11, subfinder_enum 5, semgrep_scan
  3, gitleaks_scan 2); the rest are knowledge-only. 52 skills have
  resolved related dependencies; 3 escalation-example warnings
  (the plan's 3 flags), 0 imperative.
- Routing examples (bug-bounty, scope configured):
  `hunt SSRF on a cloud target` → hunt-ssrf, vuln-ssrf;
  `test IDOR in the API` → hunt-idor, api-security-testing;
  `enumerate subdomains for recon` → recon-subdomain, pentest-recon;
  `write the report with CVSS scoring` → report-writing,
  pentest-report; `what should I do next on a new program` →
  bb-methodology.
- Discovery: ~354 ms cold / ~18 ms cached (release, this VM) for
  184 skills. The plan's <200 ms cold target is **not met**;
  cached meets <20 ms. Derivation reads and scans every body
  (section index, tool mentions, escalation scan); the cache makes
  repeat scans in a run cheap. Recorded as a measured miss, not
  hidden.

## Deviations from the plan text

1. **DC-14 cache**: derivation is cached in the Phase 4 in-memory
   parse cache keyed by content hash + relative path, not SQLite.
   Offline `skills` commands must not create a database just to
   list skills, and the file must be read+hashed either way; the
   in-process cache covers REPL/TUI rescans (18 ms). A persistent
   cache remains possible later behind the same key.
2. `output_format` derives as `markdown-v1`, not `markdown`: the
   native format rule requires a `-v<N>` suffix, and export-native
   output must pass strict validation. Disclosed in derivation.
3. Dependency cycles among compat related-skills drop the
   cycle-creating edge instead of invalidating both skills
   (relatedness is mutual in foreign collections). Native
   dependency cycles remain invalid.
4. Name-token routing weight is document-frequency based rather
   than flat, and a name-token match qualifies a skill; both were
   needed for correct top-1 routing over 184 skills (measured
   above) and apply to native skills too (scores only; pin/mode/
   trust semantics unchanged).

## Tests

Synthetic foreign fixtures (derivation, slicing, escalation
example/imperative/ambiguous, mixed native+compat, project trust,
routing examples, fallback top-12, reference sections,
export-native refusal + strict re-validate, CLI exit codes and
config `compat_dirs`) plus the gated corpus test
(`RUSTYSEC_SKILL_CORPUS=~/workspace/bug-bounty-skill cargo test
-p rustysec-skills --test compat_integration corpus_compat`),
which asserts ≥180 compat, all slices ≤1,200, routing examples,
and unchanged file hashes. Live DVWA pin test remains a documented
procedure only (needs a fresh key via env); not run here.
