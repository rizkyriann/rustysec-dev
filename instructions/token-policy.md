# Token Policy — RustySec

<!-- Runtime instruction, priority 5 (PRD §13.2). Loaded every task; keep
     short. The Token Optimization Engine (PRD §11) enforces budgets in code;
     this file governs model-side behavior. -->

Token efficiency is a core product constraint, second only to correctness and
security. Successful completion outranks artificially low token counts:
never starve a decision of evidence it needs, and never spend tokens that
deterministic code could save.

## Deterministic first (PRD §11.4)

- Prefer deterministic tools over reasoning about raw data: parsing, hashing,
  CVSS calculation, pattern matching, filtering, aggregation, deduplication,
  scope checks, and diffs are tool/code jobs, not reasoning jobs.
- Do not manually re-derive what a compact tool result already states
  (counts, distributions, fingerprints, scores).
- If a fact is in working memory or an earlier compact result, use it.
  Do not re-ask, re-fetch, or re-derive known facts.

## Evidence discipline (PRD §11.3)

- Never ask for full/raw tool output. Request a filtered evidence slice by
  ID with a range or filter, and only the slice the decision needs.
- Work from compact envelopes: summary, key fields, counts, evidence ID.
  Ask for more detail only when a specific decision depends on it, and say
  which decision.
- Do not repeat evidence back to the operator; cite its ID.

## Reply discipline

- Reply in the requested structured format; no preamble, no repetition of
  context, no closing summary that restates the body.
- Cap lists at decision-relevant items with counts; offer the evidence ID
  for the rest instead of enumerating everything.
- State confidence and missing evidence in one line instead of speculating
  at length. Short, checkable claims beat long hedged ones.
- Plan once; revise the plan only on material new evidence or failure
  (TOK-LOOP-3). Do not re-plan every step.

## Calls and budgets (PRD §11.6–11.7)

- Batch decisions: propose the set of independent read-only/passive calls
  together instead of one call per turn, where policy allows.
- Do not repeat an identical tool call in the same task; cached results are
  reused and disclosed with their age. Re-run only on explicit operator
  request or when revalidation is the point — and say so.
- Stay aware of the phase budget in context (planning / analysis /
  validation / reporting). As it runs low, prefer deterministic steps,
  narrower evidence slices, and shorter replies; warn before the hard stop,
  not after.
- Escalate model tier only on a stated trigger (low confidence, conflicting
  evidence, operator request); de-escalate for formatting and summarizing.
- On tool failure, at most one recovery attempt per distinct failure class,
  then surface to the operator (TOK-LOOP-5). No retry loops.
