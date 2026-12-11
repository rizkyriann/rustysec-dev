# 0003 — Phase 3 decisions (Markdown Instruction + Skills Engine)

Date: 2026-12-10. Status: implemented. Plan: `docs/phase-3-plan.md`
(decisions D3-1…D3-15 approved as recommended). This record covers the
implementation choices and deviations; the plan remains authoritative
for D3-1…D3-15 wording.

## Implemented as planned

- One new crate `rustysec-skills`; no `rustysec-context` crate; no DB
  migration (skill events fit `audit_events`: `skill_indexed`,
  `skill_routed`, `skill_loaded`, `instruction_manifest`).
- No skill authoring/catalog. `skills/` contains only `README.md` +
  `_template/SKILL.md` (contract). Synthetic fixtures live under
  `crates/rustysec-skills/tests/fixtures/` and are never discovered by
  default paths.
- Instruction loader: six files, D3-10 selection matrix, priorities
  (security/scope 2, system 3, mode-summary 4, token/tool/reporting 5,
  skill 6, reference 7, working-memory 8), HTML comments stripped,
  per-file cap 1,500 est. tokens, missing file = clear error, symlink
  escape refused, security/scope non-droppable.
- Discovery precedence D3-2, trust D3-3, verdicts
  valid/unavailable/invalid/untrusted/shadowed, metadata-only index
  (frontmatter prefix reads; bodies never retained), stat freshness +
  REPL `/skills reload` (D3-12), flat layout tolerated with warning.
- Validation D3-4/D3-8: strict unknown-field rejection with typo
  suggestions, optional-field defaults disclosed as notes, body
  500–900 target / >900 warn / 1,200 hard cap, declared estimate ±20%
  warning, policy-escalation phrase scan (EN+ID, negation-aware) =
  error, secret-pattern text warning + redaction before context.
- Routing D3-5/D3-6/D3-7/D3-11/D3-13: deterministic-first, pin wins,
  max 2 including dependencies, dependency cycles invalid, missing
  `required_tools` = unavailable (pin needs `--allow-missing-tools`),
  capped cheap-model fallback over metadata only charged to `planning`,
  advertised tools narrow to routed required+optional (knowledge-only
  skill ⇒ none advertised). Policy gate receives no skill input.
- References D3-9: heading slices, 600 est.-token cap, `--reference
  <skill>:<file>` forcing, confinement to the skill's `references/`,
  redacted, priority 7.
- CLI D3-14/D3-15: `skills list|show|validate|lint|explain` offline
  with the plan exit-code matrix; chat/audit `--skill`, `--no-skills`,
  `--skills-dir`, `--trust-project-skills`, `--allow-missing-tools`,
  `--reference`; REPL `/skills`, `/skills reload`, `/skill`,
  `/no-skills`; `--json` `context_assembled` manifest (no body text).
- Config `[skills]`: `enabled`, `dirs`, `trust_project`, `routing`,
  `reference_cap_tokens`, validated (`routing` enum, cap 1..=10000,
  `max_skills_per_task` 1..=8).

## Implementation choices

1. **Frontmatter parser: restricted hand-rolled, no YAML dependency.**
   `serde_yaml` is deprecated/archived (final 0.9.34+deprecated,
   verified by web search 2026-12-10). The template contract needs only
   scalars, flow/block string lists, and one nested map (`safety`), so
   `frontmatter.rs` parses exactly that subset with a 16 KiB cap and
   rejects anchors/aliases/tags/block scalars/nulls/tabs/duplicate
   keys with line-aware errors. This removes a supply-chain dependency
   and the entire YAML expansion attack surface. Cost: skills using
   richer YAML get a named validation error, not silent misparsing.
2. **Body validation timing.** Discovery is metadata-only, so exact
   body checks (size, escalation scan) run in `validate`/`lint` and
   again at load time; a skill can list as `valid` yet be `invalid`
   under full validation and is then rejected at load with the reason
   recorded in the routing decision. Index-time body estimate comes
   from file size minus frontmatter prefix.
3. **Second-skill threshold.** Beyond the first selection, a non-pin,
   non-dependency skill needs ≥2 keyword matches or a name mention;
   category match alone does not earn a second body (token discipline).
4. **Instructions resolution.** Explicit `paths.instructions_dir` must
   exist. The default searches `./instructions`, executable-relative
   ancestors, then `~/.config/rustysec/instructions`; failure lists the
   searched paths. No embedded fallback prompt.
5. **Plain `--no-tools` chat** also loads instructions and routes
   skills deterministically (no cheap-model fallback there); the
   Phase 1 JSON shape gains an additive `context` manifest.
6. **Pin errors are usage errors.** Chat/audit validate pins before
   the API-key check and exit 2 naming the verdict; the agent loop
   also fails closed if a routing error reaches it.
7. **Bundled root** (`paths.skills_dir`, default `skills`) is scanned
   when present; `_template` and hidden dirs are excluded, so the
   shipped contract files produce no entries. Explicit flag/config/user
   dirs error when missing; default roots skip silently when absent.

## Deviations / not yet done

- Live smoke (step 3.10, combined Phase 2+3) pending a fresh Groq key
  via env only; the exposed Phase 1 key must not be reused. Script and
  procedure: `scripts/live-smoke-phase-3.sh`,
  `docs/live-smoke-phase-3.md` (verified to refuse without a key).
- No adapter/import helper for divergent collections yet (D3-1): the
  compatibility report is the deliverable; revisit after a real report
  on the owner's collection (`docs/skills-compatibility.md`).
- `cargo audit` still not run (tool unavailable on the VM); run before
  any public release. No new external dependencies were added in
  Phase 3 (only workspace-internal `rustysec-skills` edges).
- Repo remains uncommitted: no git identity configured on the VM.
