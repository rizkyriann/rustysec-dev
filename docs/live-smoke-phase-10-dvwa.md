# Live verification — Phase 10 consolidated (Waves A–D, DVWA authenticated)

Status: **pending operator run**. Phase 10 was implemented and
verified with mock providers, fake tool binaries, fake loopback
HTTP servers, and unit/integration tests only. This procedure is
the opt-in live check for the whole expansion (auth vault, nmap,
katana, ffuf, whatweb, trivy, dalfox, validation engine, and the
Wave D knowledge layer). It has **not** been run by the build
agents. Per-wave detail remains in
`docs/live-smoke-phase-10-wave-a.md`, `-wave-b.md`, and
`-wave-c.md`; this document consolidates them into one
authenticated DVWA pass.

## Safety boundaries (non-negotiable)

- DVWA stays bound to `127.0.0.1:8080`, localhost only, never
  network-exposed. The scope file allows only `127.0.0.1:8080`
  (see `docs/examples/lab-scope.toml` shape); exclusions win,
  ambiguity fails closed.
- Fresh provider key via environment only
  (`export RUSTYSEC_API_KEY=...` in your shell), only for guided
  synthesis steps. Never paste a key or session cookie into chat,
  argv, or config; never reuse a previously exposed key.
  `auth add` material enters via stdin or `--from-file` only.
- RustySec never installs/downloads tools, templates, wordlists,
  browsers, or the trivy DB. All binaries, your ffuf wordlist,
  nuclei templates, and the trivy offline DB are
  operator-provisioned beforehand.
- Intrusive steps (dalfox, validation probes, stored-XSS profile,
  nmap intrusive profiles, ffuf param fuzzing, whatweb `-a 3`)
  approve each run individually; `--approve-class` never covers
  them. Stored-XSS payloads may persist in the DVWA database —
  run that step only with explicit intent and reset the database
  afterwards.
- ffuf/dalfox receive auth via argv (no header-file channel):
  disclosed in the approval prompt, redacted from
  audit/evidence/model context, visible in the local process list
  while running. Do not run authenticated ffuf/dalfox on a shared
  host.
- No public OAST/interactsh, no blind SSRF callback, no secret
  validity testing against third parties, no live CVE fetch.

## Prerequisites

```sh
export PATH="$HOME/.cargo/bin:$PATH"
TMPDIR=~/workspace/.tmp cargo build --release -j 2
rustysec tools doctor   # 11 adapters; dalfox v3; trivy DB age line
```

Confirm doctor shows the tools you installed (nmap, katana, ffuf
+ wordlist configured, whatweb, trivy + offline DB, dalfox v3)
and that missing tools are disclosed, not downloaded. Note the
trivy DB freshness line — Wave D reports must repeat it.

## Procedure

1. **Auth vault (Wave A).** Log into DVWA in your browser, copy
   the session cookie, then:
   `printf 'PHPSESSID=...; security=low\n' | rustysec --scope lab-scope.toml auth add dvwa-lab`
   Verify `auth list` shows label/kind/hosts/expiry only, and no
   output anywhere contains the cookie value.

2. **Recon/fingerprint (Waves A/B).**
   `scan 127.0.0.1:8080 --tool nmap_scan --approve-class network-active`,
   then `--tool httpx_probe`, `--tool whatweb_fingerprint`.
   Verify port/service and fingerprint envelopes are compact,
   banners disclose "version-to-CVE not asserted", and findings
   land unverified.

3. **Authenticated crawl + discovery (Waves A/B).**
   `scan 127.0.0.1:8080 --tool katana_crawl --auth dvwa-lab --approve-class network-active`,
   then `--tool ffuf_discover --auth dvwa-lab` (volume estimate
   in the approval prompt). Verify endpoint inventory carries
   parameter names, never values; an expired session surfaces as
   session-lost, never as "nothing found".

4. **Local SCA (Wave B).** `audit <dvwa-source-or-fixture> --tool trivy_scan`.
   Verify offline-DB profile (no network), CVE/package/installed/
   fixed-version findings, and DB age disclosure. If the DB is
   absent, expect a typed error with the provisioning hint, not
   a download.

5. **Dalfox reflected (Wave C).**
   `scan "http://127.0.0.1:8080/vulnerabilities/xss_r/?name=test" --tool dalfox_xss --auth dvwa-lab`
   Approve the single intrusive run. Verify reflected-only
   profile, pinned params, no blind/OOB argv, findings
   `unverified`, and no cache on re-run (re-approval required).

6. **Validation (Wave C).** Pick an unverified XSS finding:
   `findings validate <id> --auth dvwa-lab --dry-run` (plan only),
   then `--yes`. Verify 1–4 benign requests, promotion only on
   positive marker evidence, zero LLM calls, and a negative probe
   staying `unverified` (never auto-false-positive).

7. **Knowledge layer (Wave D, offline, zero tokens).**
   `findings prioritize` and `findings coverage`: verify
   deterministic label + reasons, authenticated phase covered
   after steps 3/5, remaining gaps named (e.g. no-adapter
   sqlmap/burp/interactsh), and trivy freshness repeated.
   `skills show <skill>` with your collection: verify the
   reference index is metadata-only; then one chat with an
   explicit `--reference <skill>:<file>#<section>` slice and
   confirm omitted sections + provenance are disclosed and the
   skill files are byte-identical afterwards (hash check).

8. **Report + workflows (Wave D).**
   `report --type audit --out audit.md`, plus
   `workflow run recon-full --target 127.0.0.1:8080 --yes` and
   `workflow run web-authenticated --target <parameterized-url> --auth dvwa-lab --yes`
   (each intrusive step still approves individually). Verify
   CWE/CVE mapping, prioritized next steps, coverage gaps,
   UNVERIFIED appendix discipline, and the redaction gate.

9. **TUI parity (Wave D).** `rustysec tui`: Dashboard shows
   coverage/prioritized steps; guided scan form offers all scan
   tools + auth label; audit form offers trivy; Findings `v`
   opens the validation confirm (Enter/paste cannot confirm);
   Auth screen (8) lists labels only and `D` forgets after
   confirm. Finish with `auth forget dvwa-lab`.

10. **Usage check.** `rustysec usage`: record calls/tokens/cost
    per guided step and compare with the mock envelope table in
    decision 0013. Live numbers supersede mock hypotheses; record
    deviations in the decision record, not from memory.

## Failure handling

Any scope escape, secret in model context/logs/report, silent
unauthenticated downgrade, auto-download, or approval bypass is
a stop-and-fix defect: halt the procedure, keep the lab local,
and record the exact command/output (redacted) in decision 0013
before re-running.
