# Estimator calibration — Phase 4

Estimator version: `estimator/v2-class-coeff-1`
(`crates/rustysec-token/src/estimator.rs`, D4-5, plan §6.4).

## Method

No tokenizer dependency (plan §4.2: a model-family tokenizer table would
be precisely wrong for the providers RustySec targets, and budgets only
need a bounded-error estimator because provider-reported usage
reconciles every call). Instead:

1. `classify(text)` deterministically assigns one content class
   (JSON shape → ID-like tokens → path-like tokens → code symbol/keyword
   density → prose).
2. `estimate_tokens_class(text, class) = ceil(chars / chars_per_token)`.
3. `estimate_tokens(text)` = classify + estimate; it stays the single
   choke point. Empty text is 0; `"abcd"` = 1 and `"abcde"` = 2, as
   before.
4. A +15% safety margin (`preflight_estimate`) is applied only to
   budget pre-flight checks, never to accounting. Estimates are always
   flagged; provider-reported usage is authoritative.

## Coefficients

| Class | Chars/token | Rationale |
|---|---:|---|
| Prose | 4.4 | Common-word English merges well; Indonesian prose is denser, which the fixture set shows as the largest prose error. |
| Code | 3.0 | Punctuation, operators, and short identifiers tokenize densely; long identifiers merge. |
| JSON | 2.7 | Quotes, braces, colons, and keys are mostly single tokens (tool envelopes). |
| Paths | 3.5 | Slashes/dots are separate tokens, path components merge like words. |
| IDs | 2.2 | Opaque hex/base32 IDs have few BPE merges. |

## Fixture measurement — synthetic reference disclosure

**The reference counts below are synthetic.** They are hand-estimated
approximate BPE counts for a 13-string fixture corpus (English and
Indonesian prose, Rust-like code, tool-envelope JSON, path listings,
opaque IDs), recorded in the estimator unit tests. They are **not**
provider-reported token counts, and the errors below measure fit
against that disclosed synthetic reference only — they do not claim
measured provider accuracy. When live provider samples are collected
(Phase 4 benchmark, step 4.10), this table must be re-measured against
provider-reported counts and the coefficients/version revised if the
fit moves.

| Class | Chars | Estimate | Synthetic reference | Abs. error |
|---|---:|---:|---:|---:|
| prose | 78 | 18 | 16 | 12.5% |
| prose | 72 | 17 | 19 | 10.5% |
| prose | 113 | 26 | 23 | 13.0% |
| prose | 91 | 21 | 26 | 19.2% |
| code | 85 | 29 | 33 | 12.1% |
| code | 77 | 26 | 26 | 0.0% |
| code | 83 | 28 | 25 | 12.0% |
| json | 95 | 36 | 38 | 5.3% |
| json | 81 | 30 | 32 | 6.2% |
| paths | 107 | 31 | 30 | 3.3% |
| paths | 69 | 20 | 22 | 9.1% |
| ids | 29 | 14 | 14 | 0.0% |
| ids | 64 | 30 | 30 | 0.0% |

Summary vs the synthetic reference: **median abs. error 9.1%, p90
13.0%, max 19.2%** (Indonesian prose). Per-class medians: prose 12.8%,
code 12.0%, json 5.8%, paths 6.2%, ids 0.0%.

The unit test `calibration_fixtures_within_bounds_vs_synthetic_reference`
asserts classification agreement plus median ≤ 15% and p90 ≤ 25%
against this fixture table, so a coefficient change that wrecks the
fit fails loudly instead of silently.

## Known limits

- Char counting, not bytes: heavily non-ASCII text will be
  underestimated; the +15% pre-flight margin is the guard, and
  provider reconciliation bounds the accounting error to one call.
- Mixed content is classified as one class; a mostly-prose segment with
  a large JSON block estimates as prose. Segment-level estimates in the
  context manifest inherit this.
- If live calibration later shows >25% median error on code-heavy
  context, revisit the no-tokenizer decision with that data (plan §4.2).
