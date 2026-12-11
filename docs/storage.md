# RustySec storage — what is stored, retention, deletion, backup

Phase 6 (plan `docs/phase-6-plan.md`, decisions
`docs/decisions/0008-phase-6-decisions.md`). This document is the
honest inventory: a feature that cannot say exactly what it stores,
where, for how long, and how to delete it does not ship.

## Where

- Database: `~/.local/share/rustysec/rustysec.db` (XDG;
  `storage.data_dir` overrides), directory `0700`, file `0600`,
  SQLite WAL (`-wal`/`-shm` sidecars inherit `0600`).
- Evidence: `<data_dir>/evidence/<session>/<evidence-id>.txt`,
  `0700`/`0600`, SHA-256 + size + secret-pattern flag in SQLite.
- Config: `~/.config/rustysec/config.toml` (`0600`). API keys are
  never stored; they come from the environment only.

## What is stored

| Data | Default | Notes |
|---|---|---|
| Sessions/tasks metadata | mode, autonomy, status (`active`/`idle`/`archived`), title, project link, scope **hash** (never scope contents), transcript mode | Process exit → `idle`; resume reactivates |
| Per-task prompt / final answer | **summary mode (default):** redacted, capped 2,000 chars each | `--store-transcript` = full redacted text; `--no-transcript` / `transcript_mode="off"` = no prompt/answer text (metadata + working memory only). Mode is disclosed in the status line |
| Task summaries | termination, exit code, usage, finding/evidence IDs, capped summary | Written on every termination incl. budget/provider/interrupt |
| Working-memory snapshot | `working-memory/v1` structured buckets, per-bucket caps (scope/exclusions/evidence never collapse) | Resume rehydration; unknown versions fail loudly |
| Findings | `finding/v1` detail (redacted) + provenance columns (source class, rule ID, fingerprint, seen count), observations, evidence links | Dedup by fingerprint; status workflow is operator-only |
| Long-term memory | explicit operator writes only (`memory add`, REPL `/remember`), trust-labeled, project-scoped or global | Secret-pattern bodies are **rejected**; tool/model output never writes memory |
| Usage / approvals / tool executions / audit | as before, plus hash-chained audit events | Audit detail is redacted; IDs/counts only for deletions |
| Evidence files | raw (or parser-sanitized) tool output | Never sent to the provider; slices only |
| Cache | redacted compact envelopes with TTL classes | `data cache list|clear` |
| Engagements + graph (Phase 11 Wave A, schema v5) | engagement name/scope **hash**, canonical assets + edges, exploration rows (tool/outcome/evidence id/auth-state label), coverage cells, intents, proof links | Written deterministically from pre-cap parser observations; redacted attrs; auth material never stored (profile label only). See `docs/graph.md` |
| Proxy captures + retests (Phase 11 Wave C, schema v6) | redacted request/response evidence (0600), capture metadata (method, redacted URL, status, outcome), proof quotes, retest verdicts/diffs | Credential headers/query/form fields masked before persistence; binary bodies as length+SHA-256; CA key never stored in DB (0600 file, operator dir). See `docs/proxy.md` |

Target identifiers (hostnames, paths) **are** stored — findings are
useless without them. That is exactly why deletion commands exist
next to this disclosure. Unredacted text is never stored in any
transcript mode; redaction runs before persist on every text write.

## Retention

Config `[storage]` values are enforced by `data prune` (dry-run by
default, `--apply` executes, audit-logged):

- evidence: `evidence_retention_days = 90`
- audit events: `audit_retention_days = 365` (chain re-anchored with
  an `audit_pruned` event carrying the last pruned hash)
- sessions: `session_retention_days = 0` = keep forever; when set,
  only `idle`/`archived` sessions prune
- cache: TTL classes + LRU as before; expired entries prune
- backups (`.db.bak-*`): newest 3 kept
- archived engagements: pruned with graph rows when
  `session_retention_days > 0` (findings/sessions kept, links nulled)
- **findings and memory are never auto-pruned** — operator delete only

`0` means keep-forever for that class, never delete-everything.
Soft size warnings: `storage.warn_db_mb` / `warn_evidence_mb`
(warned in `data status`, never truncated).

## Deletion

| Command | Removes | Keeps |
|---|---|---|
| `session delete <id> [--with-findings] [--yes]` | session/task/usage/tool/approval rows, WM snapshot, summaries, evidence files+rows | findings (links nulled, disclosed) unless `--with-findings`; audit events incl. the chained deletion record; memory (provenance nulled) |
| `findings delete <id> [--yes]` | finding + observations + links | evidence files, audit record |
| `memory forget <id>` / `--project <id> [--yes]` | memory item(s), hard delete | audit record (id + kind only, never body) |
| `data prune --apply` | retention-expired cache/evidence/audit/sessions/backups | findings, memory |
| `data wipe --all --yes --confirm WIPE` | entire data directory contents | config, skills, instructions |

Destructive commands confirm interactively; non-interactive without
`--yes` fails closed (exit 2). Wipe requires the typed phrase
`WIPE` (interactive) or `--yes --confirm WIPE`.

**No secure-erase claim is made.** SQLite freelist/WAL and
filesystem journaling may retain bytes after deletion. `data vacuum`
reclaims freelist space (size before/after printed) but is not a
secure-erase guarantee. Use OS disk encryption for that threat.

## Backup / restore / export / import

- `data backup [--out file] [--with-evidence]`: consistent copy via
  `VACUUM INTO`, `0600`, prints schema version + SHA-256. Evidence
  files are **not** in the DB backup; the command prints the
  evidence path/size and the copy guidance, or `--with-evidence`
  writes a sibling `<backup>-evidence/` copy. No silent partial
  backups.
- `data restore <file> [--force]`: validates `quick_check` + schema
  version ≤ supported, refuses over an existing DB without
  `--force` (`--force` first moves the current DB aside as
  `.pre-restore-*`), swaps atomically.
- `session export <id> [--out] [--with-evidence]`: `session-bundle/v1`
  JSON (metadata, tasks, summaries, WM snapshot, findings
  `finding/v1` + provenance, usage totals, evidence manifest,
  `contains_target_data: true`, warning). Evidence bytes are not
  included by default; `--with-evidence` embeds redacted evidence
  text. Export warns if secret patterns remain and is audit-logged.
  Bundles are redacted, **not encrypted** — handle as sensitive.
- `session import <file>`: validates schema version + redaction
  (secret-pattern bundles refused), creates a **new** session ID,
  provenance `imported`, findings dedup by fingerprint, usage totals
  are informational (not re-imported as rows). An imported scope
  hash grants no network access: resume re-validates scope (D6-3).

## Audit hash chain — honest scope

Each audit event stores `prev_hash`/`event_hash` =
SHA-256(prev | id | session | task | type | detail | created).
`data audit-verify` recomputes the chain and reports the first
break or OK + counts + the pre-0004 unchained boundary.

This is **tamper-evidence** against casual/accidental modification
and against a compromised tool/skill writing rows. It is **not**
proof against the machine owner, who can rewrite the whole chain.
No stronger claim is made anywhere.

## Encryption at rest — evaluated, deferred (D6-14)

Phase 6 does not add application-level encryption. Posture:
`0700`/`0600` permissions + redaction-before-persist + deletion UX +
**OS full-disk/home encryption (recommended)**. SQLCipher or
encrypted export bundles (age-style) are Later work needing their
own key-management decision; hand-rolled crypto is never acceptable.
Rationale: the threat model is malicious target content, model
error, user error, and credential leakage — not a forensic adversary
with the unlocked disk, against whom a same-machine key adds little.

## Corruption / concurrency

- WAL journal + `busy_timeout`; a second writer gets a typed
  storage-busy error, never a partial write. Multi-row writes are
  single transactions.
- `data check` reports integrity, FK violations, orphan evidence
  files, dangling evidence rows, permission drift, and audit-chain
  state. RustySec never auto-repairs or auto-deletes a corrupt DB;
  recovery is restore-a-backup → export what is readable → fresh DB.
- Migrations are forward-only with a pre-migration backup
  (`.db.bak-<version>`, `0600`); a newer-schema DB is refused with an
  upgrade error.
