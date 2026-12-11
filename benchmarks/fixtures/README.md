# Benchmark fixtures (Phase 4, plan §12.3)

Fictional test data only: a synthetic repository with a planted
hardcoded secret (synthetic value), a vulnerable SQL pattern, and a
false-positive lookalike (environment-variable name / placeholder),
plus fixture skills and instruction files. No real targets, keys, or
captured traffic. Ground truth: the planted secret is in
`repo/src/config.rs`; `repo/docs/example.md` and the `api_key_env`
name are lookalikes that must not be claimed as findings.
