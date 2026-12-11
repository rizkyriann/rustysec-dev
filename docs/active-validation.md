# Active validation (Phase 11 Wave E)

Plan: `docs/deep-hunting-plan.md` §8. Decision:
`docs/decisions/0014-phase-11-deep-hunting.md` (Wave E section).
State model: `docs/graph.md`, planner: `docs/hunt.md`, proof:
`docs/proxy.md`.

```sh
rustysec tools doctor                 # sqlmap availability + callback mode
rustysec --scope scope.toml scan "http://127.0.0.1:8080/vuln/ssrf/?url=test" \
  --tool ssrf_probe --auth dvwa-lab   # intrusive: approve each run
rustysec --scope scope.toml scan "http://127.0.0.1:8080/vuln/ssti/?q=test" \
  --tool ssti_probe
rustysec --scope scope.toml scan "http://127.0.0.1:8080/vuln/sqli/?id=1" \
  --tool sqlmap_detect --auth dvwa-lab
rustysec --scope scope.toml scan "http://127.0.0.1:8080/account?id=1" \
  --tool idor_probe --auth alice --auth-b bob
rustysec hunt --scope scope.toml --engagement example \
  --auth alice --auth-b bob           # planner proposes Wave E intents
```

## Rules that apply to every probe

- **Intrusive approve-each.** Every probe run prompts (or needs an
  explicit single-run approval in assisted mode); intrusive can
  never be pre-approved with `--approve-class`, never session-
  approved, and never carried across resume. In hunt autonomous
  mode Wave E intents wait unclaimed until `intent approve`, then
  still approve-each at the gate.
- **Single target/parameter, scope-gated, rate ≤10 req/s** (scope
  may lower; the race burst is the one bounded exception, ≤8
  concurrent, disclosed in the approval prompt). No cache: every
  run re-executes and re-approves.
- **Detection only.** No data extraction, persistence, credential
  attacks, cache poisoning of shared caches, or smuggling desync
  payloads. Credential-naming parameters/fields are never probed.
- **Proof binding required for `validated` (DH-10).** Findings land
  `unverified` with a proof candidate (differential quote). Bind
  recorded proof (`proof bind` over a proxy capture) or run
  `findings validate` (ssrf/sqli/ssti playbooks) before promotion;
  model opinion never promotes.
- **Coverage is derived.** A conclusive run (finding or
  tested-clean) marks exactly its vuln class on the endpoint/
  parameter asset; inconclusive runs mark nothing. Tested-clean
  means tested with evidence, not secure.

## Probes

| Tool | Class | Profile |
|---|---|---|
| `ssrf_probe` | ssrf | baseline + 1 callback probe to operator-owned listener |
| `ssti_probe` | ssti | arithmetic-canary differential, 5 template families |
| `nuclei_scan` profile `sqli`/`ssti` | sqli/ssti | tier-1 tag profiles, intrusive, OAST/blind/time-based excluded |
| `sqlmap_detect` | sqli | tier-2 sqlmap subprocess, flag allowlist, detection only |
| `idor_probe` | idor | two-account read-only A/B/unauthenticated comparison |
| `race_probe` | race | 2 sequential + 1 bounded parallel burst (≤8) |
| `cache_probe` | cache | unique cache-busters + unkeyed-header canary |
| `smuggling_probe` | smuggling | parser differential only, no desync payloads |

- **SSRF (DH-14).** Callback destination is operator
  infrastructure only, never a model argument: the native
  loopback listener (127.0.0.1, ephemeral port, unique token;
  lab targets that can route to this host) or
  `tools.ssrf_callback_url` pointing at your own listener (https,
  or http loopback). Known public OAST/collaborator hosts are
  denied at config validation and re-checked at prepare time;
  nuclei interactsh stays off (`-ni`) in every profile. Callback
  receipt is egress evidence, not exploitable-SSRF proof.
  DNS-only confirmation is not in the native listener v1.
- **SSTI (DH-15).** Deterministic arithmetic canaries
  (`{{a*b}}`-class per family); detection requires the rendered
  product absent from baseline with the literal expression absent.
  No code-execution, file, or shell payloads. tplmap/SSTImap are
  not adapters (unmaintained / exploitation-first).
- **SQLi (DH-15).** Tier 1: nuclei `sqli` tags (blind/time-based/
  OAST templates excluded). Tier 2 (separate approval):
  `sqlmap_detect` runs user-installed sqlmap (GPL-2.0 subprocess
  only, never bundled) with a hard flag allowlist —
  `--level=1 --risk=1 --threads=1 --delay>=1 --technique=BE
  --batch --ignore-redirects`, single parameter, request file
  0600 (auth headers never in argv), output confined to a temp
  dir. Enumeration/dump/OS/file/stacked flags are never
  constructed. The text-parse verdict is lower-confidence and
  payload lines are dropped, never stored.
- **IDOR (DH-16).** Two distinct operator profiles (`--auth` +
  `--auth-b`, both gate-validated for scope/host/expiry), GET-only
  comparison of ≤3 object ids as A, B, and unauthenticated.
  Proof is the differential (status/length/body-hash/owner
  marker); bodies are hashed, never stored; no bulk enumeration.
  State-changing comparisons are not constructed in v1.
- **Race/cache/smuggling (DH-17).** Race: duplicate success
  markers on a POST burst are the finding criterion; a bare
  differential is inconclusive. Cache: every request carries a
  unique cache-buster and the canary is an inert `.invalid` host
  token, so shared caches are never poisoned. Smuggling:
  absolute-form/header-shape parser differentials with
  `Connection: close` and no body ambiguity; consistency does not
  rule out desync.

## Hunt planner integration

Coverage gaps and unverified findings for
ssrf/ssti/sqli/idor/race/cache/smuggling on parameterized
endpoints (endpoint for idor/race/cache/smuggling) become
intrusive `validate` intents, skill-routed `hunt-*`/`vuln-*` when
present. SQLi maps to `sqlmap_detect` when installed, else the
nuclei `sqli` profile. IDOR intents are proposed only when
`--auth-b` binds a second profile. The LLM planner may propose
the same intents under the same Rust validation (risk must equal
the mapped intrusive class).

## Config

```toml
[tools]
sqlmap_path = "/usr/local/bin/sqlmap"          # optional; PATH otherwise
ssrf_callback_url = "https://callback.example.com/rsx"  # operator-owned only
```

Install sqlmap yourself from its official distribution and verify
checksums; RustySec never downloads tools. Blind XSS via the
operator callback and nuclei OAST templates under a self-hosted
interactsh remain deferred (disclosed, not faked).
