# Deep recon adapters (Phase 11 Wave D)

Plan: `docs/deep-hunting-plan.md` §7 + Appendix A. Decision:
`docs/decisions/0014-phase-11-deep-hunting.md` (Wave D section).
State model: `docs/graph.md` (Wave A), planner: `docs/hunt.md`
(Wave B).

```sh
rustysec tools doctor                 # gau/dnsx/jsluice availability
rustysec --scope scope.toml scan example.com --tool archive_urls --yes
rustysec --scope scope.toml scan example.com --tool cert_mining --yes
rustysec --scope scope.toml scan www.example.com --tool dns_resolve --yes
rustysec --scope scope.toml scan https://www.example.com/app.js --tool js_analyze --yes
rustysec --scope scope.toml scan https://www.example.com/search --tool param_discover --yes
rustysec hunt --scope scope.toml --engagement example \
  --approve-class network-passive --approve-class network-active
```

## Adapters

| Tool | Risk | Source | Envelope cap |
|---|---|---|---|
| `archive_urls` | network-passive | gau (user-installed) | 1,200 tok |
| `cert_mining` | network-passive | crt.sh native typed query | 1,000 tok |
| `dns_resolve` | network-passive | dnsx (user-installed) | 1,200 tok |
| `js_analyze` | network-active | typed fetch + Rust extractor (+ optional offline jsluice) | 1,200 tok |
| `param_discover` | network-active GET / intrusive POST | typed differential probe | 850 tok |
| `ffuf_discover` mode `vhost` | intrusive | existing ffuf adapter | 850 tok |
| `katana_crawl` arg `jsluice` | intrusive opt-in | katana `-jsluice` | 1,200 tok |

All run through the full policy gate (scope → approval → rate →
audit → evidence → graph). Results are scope post-filtered with
exclusions winning; graph observations are pre-cap; cache classes
are passive-network (24 h) for archive/cert/dns and active-network
(2 h) for js/param. Missing gau/dnsx is a typed unavailable, never
an auto-install.

- **archive_urls (DH-11).** Providers allowlisted:
  `wayback`+`commoncrawl` default, `otx`/`urlscan` opt-in and
  disclosed in the approval prompt (extra third parties learn the
  domain). Archived bodies are never fetched. Query values are
  stripped everywhere, including evidence. gau 2.2.4 has no rate
  flag (verified); `--threads 1` is the pacing control. A
  controlled empty `--config` suppresses `~/.gau.toml`.
- **cert_mining.** One query per domain to hardcoded
  `https://crt.sh` (`deduplicate=Y&exclude=expired`), 24 h cache,
  same-host redirects only, DNS-rebinding guard, no auth material
  ever sent. SANs are candidates only; wildcards are disclosed,
  never expanded.
- **dns_resolve.** dnsx with `-duc`, explicit `-rl` (≤10) / `-t 5`,
  `-auto-wildcard` filtering, record-type allowlist
  (a/aaaa/cname/mx/txt/ns; axfr/any/trace/bruteforce unreachable).
  Dangling-CNAME takeover candidates come from a deterministic
  provider fingerprint table (CNAME into provider suffix + no
  address answer) and land as unverified findings with
  `subdomain-takeover` coverage signals; resolved hosts earn
  tested-clean, unresolved hosts stay inconclusive. Claiming is a
  non-goal.
- **js_analyze (DH-12).** Fetches in-scope JS (≤32 files, 2 MiB
  each, rate-paced, redirects not followed, rebinding guard,
  optional vault auth) and analyzes locally: endpoints, routes,
  parameter names, sourcemap discovery (not fetched), and secret
  patterns. Secret values are hashed (SHA-256 prefix) before
  persistence — never stored or shown; findings are unverified
  with `secrets` coverage signals. If jsluice is installed
  (`tools.jsluice_path` or PATH) it runs **offline** on the fetched
  file (`urls` + `secrets` modes; its secret records are reduced
  to kind/severity/hash). jsluice never fetches URLs itself.
  `katana_crawl` gains the `jsluice: true` opt-in (`-jsluice`,
  intrusive like `js_crawl`) for AST endpoints during crawls.
- **param_discover (DH-13).** Typed differential probe instead of
  Arjun/x8 (Appendix C Q3): baseline + random-name control
  calibration (soft-404/catch-all, dynamic-page widening), batches
  of 16 candidate names with canary values, bisect isolation,
  fresh-marker confirmation, reflected-marker flag. Volume
  estimate is in the approval prompt; hard cap 250 requests,
  rate ≤10/s. Built-in candidate table or operator
  `tools.param_wordlist` (local file, never downloaded);
  credential-naming candidates are never probed. GET is
  network-active; POST is the intrusive approve-each profile.
- **ffuf vhost (plan §7.6).** `mode: "vhost"` + `vhost_domain`:
  `Host: FUZZ.<domain>` against an in-scope service, operator
  wordlist entries must be single DNS labels, redirects off,
  wildcard-baseline clustering in Rust (no `-ac` probes),
  candidates scope post-filtered. Intrusive, approve-each. Via
  chat/tool call (guided-scan pin has no vhost-domain input).

## Hunt planner integration

New intent kinds `archive|certs|dns|js|params` (distinct so dedup
does not coalesce them with enumerate/crawl). Deterministic
planner: domain → passive trio (enumerate/archive/certs);
subdomain/host → dns (takeover) + fingerprint; JS endpoint → js
analysis; other endpoints → crawl + GET param discovery.
Coverage gaps for `subdomain-takeover` and JS `secrets` map to the
precise adapters; completion marks those classes tested-clean
only for `dns_resolve`/`js_analyze` respectively. The LLM planner
may propose the new kinds; Rust still maps kinds to tools and
validates risk/scope/budget.

## Config

```toml
[tools]
gau_path = "~/.local/bin/gau"        # optional; PATH otherwise
dnsx_path = "~/.local/bin/dnsx"      # optional
jsluice_path = "~/.local/bin/jsluice" # optional, offline only
param_wordlist = "~/wordlists/params.txt" # optional local file
disabled_tools = ["archive_urls"]    # any adapter name
```

Install gau/dnsx yourself from their official releases and verify
checksums; RustySec never downloads tools or wordlists.
