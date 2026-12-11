# Live verification — Phase 10 Wave A (auth vault, nmap, katana)

Status: **pending operator-installed nmap/katana + fresh provider
key**. Wave A verification so far is mock/fake-binary only. This
procedure is opt-in and is the only live check. Never paste a provider
key or session cookie into chat, argv, or config; never reuse a
previously exposed provider key.

## Safety boundaries

- Targets: **localhost lab only** for project verification. DVWA, if
  used, stays bound to `127.0.0.1:8080` and is never network-exposed.
- Scope file must allow only the lab target (for example
  `127.0.0.1:8080`); exclusions win and ambiguity fails closed.
- Tools are installed by the operator. RustySec never installs,
  downloads, updates, or bundles nmap, katana, Chrome, templates, or
  wordlists.
- Fresh provider key via environment only:
  `export RUSTYSEC_API_KEY=...` in the shell that runs the check.
- Auth material enters only through `auth add` stdin or
  `--from-file`. Do not put a cookie/header value in a command-line
  argument, shell history, transcript, issue, or commit.

## Prerequisites

- Release binary built with bounded parallelism, for example:
  `TMPDIR=~/workspace/.tmp cargo build --release -j 2`
- Operator-installed `nmap` ≥7.0.0 and `katana` ≥1.0.0 on PATH, or
  configured via `tools.nmap_path` / `tools.katana_path`.
- System Chrome/Chromium only if the optional katana headless check is
  run (`tools.chrome_path` or PATH). Do not run headless as root.
- A localhost lab service. For the authenticated check, DVWA on
  `127.0.0.1:8080` with an operator-controlled lab account/session.

Example lab scope (`lab-scope.toml`):

```toml
name = "dvwa-lab"
allowlist = ["127.0.0.1:8080"]
```

## Step 0 — verify flag spellings and output shapes first

Before any scan, record exact versions and check installed `--help`
against the unverified list in
`docs/decisions/0013-phase-10-expansion.md`:

- nmap: `-sT`, `-sV`, `--version-light`, `-n`, `--max-rate`,
  `--host-timeout`, `--max-retries`, `--top-ports`, `--exclude`,
  `-oX`, and the XML attributes emitted by the installed version.
- katana: `-list`, `-jsonl`, `-omit-raw`, `-omit-body`,
  `-field-scope fqdn`, `-depth`, `-crawl-duration`, `-rate-limit`,
  `-concurrency`, `-timeout`, `-retry`, `-max-response-size`,
  `-silent`, `-disable-update-check`, `-crawl-out-scope`, `-H`
  header-file semantics, and JSONL nesting/source/tag/attribute
  shapes. Check opt-ins separately: `-js-crawl`, `-known-files`,
  `-form-extraction`, `-xhr`, `-headless`, `-system-chrome`.
- httpx: whether `-H` accepts a header file path (nuclei file support
  was verified from installed help during Wave A; re-check the
  installed version anyway).

If any spelling, unit, or shape differs, stop, fix code/fixtures, and
rerun offline gates before proceeding. Do not improvise flags live.

## Run

```sh
./target/release/rustysec tools doctor

# nmap connect profile against the localhost lab only.
./target/release/rustysec --scope lab-scope.toml scan 127.0.0.1:8080 \
  --tool nmap_scan --approve-class network-active

# Add the DVWA lab session from stdin. Paste the cookie at the prompt
# or pipe it from a 0600 file; never put the value in argv.
./target/release/rustysec --scope lab-scope.toml auth add dvwa-lab
./target/release/rustysec auth list
./target/release/rustysec auth show dvwa-lab

# Authenticated crawl of the localhost DVWA lab.
./target/release/rustysec --scope lab-scope.toml scan 127.0.0.1:8080 \
  --tool katana_crawl --auth dvwa-lab --approve-class network-active

# Repeat the same crawl to check cache disclosure.
./target/release/rustysec --scope lab-scope.toml scan 127.0.0.1:8080 \
  --tool katana_crawl --auth dvwa-lab --approve-class network-active

./target/release/rustysec usage
./target/release/rustysec auth forget dvwa-lab
```

Optional checks, each separately approved and localhost-only:

- httpx/nuclei with `--auth dvwa-lab` to verify header-file injection
  and session-lost disclosure against the lab.
- Expired or deliberately misbound profile: confirm the run blocks
  before approval/provider call and never downgrades to
  unauthenticated.
- Logged-out session: confirm httpx/katana disclose heuristic
  session-lost instead of presenting a clean result.
- Katana headless opt-in with system Chrome only, non-root, after
  verifying the installed katana will not download a browser.

## Pass criteria

- `tools doctor` reports real nmap/katana versions/paths and auth
  profiles by label/kind/expiry only.
- Nmap envelope shows only in-scope lab hosts/ports/services, within
  the 1,200 est.-token cap; raw XML and `nmaprun@args` never appear
  in transcript, envelope, findings, reports, or logs.
- Authenticated katana envelope discloses profile label/kind/hash
  prefix/expiry and endpoint classes/parameter names only; cookie and
  header names/values, query values, response bodies, and raw output
  never appear in transcript, envelope, evidence, findings, reports,
  audit records, or argv.
- Repeat crawl discloses cache hit + age; changing the auth profile
  changes the cache key.
- Session-lost, expired, misbound, missing-tool, and missing-Chrome
  cases fail or disclose as typed outcomes with hints; none silently
  proceeds unauthenticated or downloads anything.
- Record date, tool versions, provider/model, token totals, envelope
  sizes, cache behavior, and every deviation in decision 0013. Only
  then may live numbers sit beside the mock benchmark — labeled live.
