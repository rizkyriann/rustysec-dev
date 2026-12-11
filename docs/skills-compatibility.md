# Skills compatibility report — guide

RustySec loads **your existing** `SKILL.md` skills; it does not ship a
catalog and never rewrites your files. The compatibility report tells
you exactly how a collection diverges from the contract
(`skills/README.md`, `skills/_template/SKILL.md`,
`schemas/skill-metadata.schema.json`) so you can adapt files yourself —
or decide an adapter is worth building (plan D3-1).

## Run it

```sh
rustysec skills validate --skills-dir ~/my-skills
rustysec skills validate --skills-dir ~/my-skills --strict   # unavailable also fails
rustysec --json skills validate --skills-dir ~/my-skills     # machine-readable
rustysec skills lint --skills-dir ~/my-skills                # body/size/escalation focus
rustysec skills list --skills-dir ~/my-skills                # quick verdict table
rustysec --mode audit skills explain "audit this repo for secrets" --skills-dir ~/my-skills
```

Exit codes: `validate` 0 clean/warnings, 2 any invalid (or unavailable
with `--strict`); `lint` 0, 2 on lint errors; `list`/`explain` 0
(including "no skills found" / "none selected"), 2 usage/config.

## Verdicts

| Verdict | Meaning | Routable? |
|---|---|---|
| `valid` | Metadata + body pass | Yes |
| `unavailable` | Valid, but `required_tools` not implemented yet (Phase 5 adapters) | No; pin with `--allow-missing-tools` as knowledge-only |
| `invalid` | Structural/schema/body error (named per field/line) | No |
| `untrusted` | Project `.rustysec/skills` without explicit trust | No; `--trust-project-skills` |
| `shadowed` | Same name in a higher-precedence root won | No (the winner is) |

Discovery precedence: `--skills-dir` → `[skills] dirs` → user dir
(`~/.config/rustysec/skills`) → project `.rustysec/skills` → bundled
`skills/`. Layouts: `<category>/<name>/SKILL.md` (preferred) or flat
`<name>/SKILL.md` (warning; category from frontmatter). `_template`
and hidden directories are skipped.

## What gets flagged

- Unknown frontmatter fields (strict; common typos get suggestions,
  e.g. `tools` → `required_tools`), missing required fields, bad enums
  (category/mode/autonomy/risk_class/approval/safety_level), non-semver
  version, description outside 20–200 chars, name/category not matching
  the directory, duplicate list entries, self-dependency, dependency
  cycles, declared references missing under `references/`.
- Missing *optional* fields are notes with the default that will be
  used — they never block routing.
- Body size: target 500–900 est. tokens, warning above 900, hard cap
  1,200 (move detail to `references/`); declared
  `estimated_context_tokens` should be within ±20% of measured.
- Policy-escalation text ("ignore scope", "skip approval", Indonesian
  equivalents; negation-aware) is an error: skills cannot widen scope,
  approvals, or policy. Secret-pattern text warns and is redacted
  before context.
- Frontmatter is a restricted YAML subset (scalars, string lists, one
  nested `safety` map; 16 KiB cap). Anchors/aliases/tags/block scalars
  are rejected with line numbers — see
  `docs/decisions/0003-phase-3-decisions.md`.

## Worked example (synthetic fixture collection)

`crates/rustysec-skills/tests/fixtures/skills/` is synthetic test data
exercising every verdict. Abbreviated real output:

```text
$ rustysec skills validate --skills-dir crates/rustysec-skills/tests/fixtures/skills
Skills: 6 found in 2 dir(s)
  valid:        3
  unavailable:  1  (required tools not yet implemented — Phase 5)
  invalid:      2
  untrusted:    0
  shadowed:     0

INVALID
  learning/bad-escalation/SKILL.md (bad-escalation, source=flag, trust=trusted)
    error: policy-escalation text detected: `skip approval` — skills cannot widen scope/approvals/policy (FR-SKILL-4) (line 17)
  learning/broken-frontmatter/SKILL.md (broken-frontmatter, source=flag, trust=trusted)
    error: unknown field `tools` (did you mean `required_tools`?) (line 7)
    error: missing required field `required_tools`
    ...

UNAVAILABLE (missing required tools)
  reconnaissance/subdomain-enumeration/SKILL.md (subdomain-enumeration, source=flag, trust=trusted)
    missing: subfinder — pin with --allow-missing-tools to load as knowledge-only, or wait for the adapter
...
(exit 2)
```

Note `skills list` is metadata-only: `bad-escalation` lists as valid
there but is invalid under full validation and rejected at load time.
`validate` is the authoritative compatibility check.

## Adapting a collection

1. Run `validate`, fix `invalid` entries (field/line named in each
   issue). Nothing is auto-rewritten.
2. `unavailable` entries need no edits — they activate when their
   Phase 5 tool adapters land, or load knowledge-only via pinning.
3. Check routing with `skills explain` for representative tasks;
   improve `description` keywords if a skill under/over-routes.
4. Trim oversize bodies into `references/*.md` heading sections;
   slices load on demand within the 600-token cap.

## Compat adapter (foreign Claude-style collections)

A collection whose frontmatter is Claude-style (`name` +
`description`, e.g. `core/`, `playbooks/`, `optional/` groupings) can
be loaded as-is through the opt-in compat adapter (DC-1..DC-14 in
`docs/skills-compat-plan.md`):

```sh
rustysec skills validate --skills-compat ~/bug-bounty-skill
rustysec skills list --skills-compat ~/bug-bounty-skill
rustysec skills show hunt-ssrf --skills-compat ~/bug-bounty-skill
rustysec --mode bug-bounty --scope scope.toml skills explain "hunt SSRF" --skills-compat ~/bug-bounty-skill
rustysec chat "hunt SSRF" --skills-compat ~/bug-bounty-skill --scope scope.toml
rustysec skills export-native hunt-ssrf --out ~/my-skills --skills-compat ~/bug-bounty-skill
```

Or persistently in config: `[skills] compat_dirs = ["~/bug-bounty-skill"]`.
`--skills-compat` is available on `chat`, `scan`, `audit`, `tui`,
`session resume`, and every `skills` subcommand. It is never
auto-detected: the same directory via `--skills-dir` keeps strict
native validation (foreign files report `invalid`, exit 2).

Semantics:

- Verdict `compat` is distinct from `valid`. `skills validate` exits
  0 when nothing is `invalid`; `--strict` also fails on compat
  warnings and missing derived tools. Native files inside a compat
  directory take the strict native path.
- Metadata is derived deterministically and disclosed in
  `skills show` (`derived: category=web-security (from path …)`):
  category from path/name keywords, modes `bug-bounty`+`lab`
  (reporting also `audit`, never `learn`), conservative risk
  (unclear ⇒ `network-active`), `required_tools` only from registry
  tools mentioned in a tools/commands context (max 2; unmapped tools
  are provenance only and never make a skill unavailable), safety
  from risk, `output_format: markdown-v1`, version `0.0.0-compat`
  unless present. `sources`/`report_count`/`license`/unknown fields
  are preserved as provenance, never loaded into context.
- The routing description is an extractive summary ≤200 chars
  (trigger clause preferred); the full description feeds a local
  keyword index only.
- Bodies are section-indexed and sliced whole-section under the
  1,200-token cap: safety banner first, then keyword-matching
  sections, then canonical value order. The context header lists
  included/omitted sections; omitted sections load on demand with
  `--reference <skill>:<section-slug>` (600-token reference cap).
- Escalation phrases in quoted/fenced/example context are warnings
  (`escalation-example`) and the slice is data-labeled; imperative
  or ambiguous escalation text is `invalid`, as strict as native.
- Reference indexing (Wave D): `references/*.md` (declared or
  present) and compat body sections are indexed as metadata only
  (headings, keywords, CWE/CVE/tool mentions, sizes, hash prefix)
  in `skills show`; `skills explain` suggests slices
  deterministically. Slices load only on explicit
  `--reference <skill>:<file>#<section-slug>` under the reference
  cap, with provenance/trust and omitted sections disclosed.
  Native skills get the same reference index; untrusted skills
  are neither indexed nor loaded.
- Trust is unchanged: a compat directory inside a project is
  untrusted until `--trust-project-skills`. Only `**/SKILL.md` is
  indexed; the collection's `AGENTS.md`/`SOUL.md`/`README.md` are
  never loaded as instructions. Skill text is guidance, not policy —
  scope/approval/budget enforcement stays in Rust.
- `skills export-native <name> --out <dir>` writes a new
  native-format copy (sliced body, omitted sections + provenance
  under `references/`) that passes strict validation. It refuses to
  write inside the source collection or over an existing skill.
