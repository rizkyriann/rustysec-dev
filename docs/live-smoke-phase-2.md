# Phase 2 live smoke test (step 2.10) — ready to run

Status: **pending a fresh API key.** The Groq key used for the Phase 1
smoke test was pasted in chat and must be treated as exposed/revoked —
never reuse it. Create a fresh key in the Groq console and supply it only
through the environment.

## Prerequisites

- Fresh Groq API key, exported in your shell only:
  `export RUSTYSEC_API_KEY="<fresh key>"` (never paste it into chat,
  config files, or this repo).
- Config at `~/.config/rustysec/config.toml` pointing at Groq:
  `base_url = "https://api.groq.com/openai/v1"`, cheap/standard
  `openai/gpt-oss-20b`, strong `openai/gpt-oss-120b`, pricing filled in
  for usage verification (verify current model names/prices in Groq's
  official docs before running).
- Release binary built: `cargo build --release -j 2`.

## Run

```sh
scripts/live-smoke-phase-2.sh
```

The script creates a throwaway fixture directory (a small git repo with a
synthetic secret-pattern file), runs an assisted `rustysec audit` against
it, then prints `rustysec usage`. It is read-only against the fixture and
makes real provider calls (small token cost).

During the run, approve the `shell_template` (git_status) prompt with `y`
when asked. Read-only filesystem tools auto-run in assisted mode.

## Expected

- Scope summary line printed (fixture root, no network scope file).
- Classification line (`audit`, tools on).
- `fs_list`/`fs_read`/`fs_search` tool results on stderr with evidence IDs;
  the synthetic secret value is **redacted** everywhere on the terminal —
  only a secret-pattern observation is reported.
- One approval prompt for `git_status`; after `y`, the tool result shows.
- Final summary citing evidence IDs; task summary line with steps/tool
  calls.
- `rustysec usage` shows the new calls with an estimated cost; usage
  records carry `analysis` phase (and `planning` only if classification
  fell back to the cheap model).

## Verify in the database (optional)

```sh
sqlite3 ~/.local/share/rustysec/rustysec.db \
  "select tool,status,scope_verdict from tool_executions order by created_at desc limit 10;"
sqlite3 ~/.local/share/rustysec/rustysec.db \
  "select tool,decision from approvals order by decided_at desc limit 5;"
sqlite3 ~/.local/share/rustysec/rustysec.db \
  "select event_type from audit_events order by created_at desc limit 10;"
```

No secret value should appear in any row (`args_redacted_json`,
`detail_redacted_json` are redacted; raw evidence files under
`~/.local/share/rustysec/evidence/` are 0600 and flagged
`contains_secret_patterns`).

## If tool calling misbehaves on gpt-oss-20b

Retry with the strong tier and record the quirk in the decision record:

```sh
RUSTYSEC_API_KEY=... ./target/release/rustysec --tier strong audit <fixture>
```

A typed `tool calling unsupported` error (exit 5) with `--no-tools`
guidance is also a valid outcome to record — it must never silently fall
back to parsing free text as tool calls.
