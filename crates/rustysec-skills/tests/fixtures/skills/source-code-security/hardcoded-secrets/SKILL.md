---
name: hardcoded-secrets
version: 0.1.0
category: source-code-security
description: Find hardcoded secrets and credentials committed in source code.
modes: [audit, lab]
autonomy: [assisted, autonomous]
required_tools: [fs_search, fs_read]
optional_tools: [fs_hash]
risk_class: read-only
estimated_context_tokens: 95
safety:
  requires_scope: false
  approval: assisted-auto
  safety_level: standard
references: [patterns.md]
output_format: findings-v1
---
# Hardcoded Secrets (SYNTHETIC TEST FIXTURE — not a shipped skill)

CANARY-ROUTED-BODY

## Workflow

1. Search for credential patterns with `fs_search`.
2. Read surrounding lines with `fs_read`; never print full secret values.
3. Report file, line, and credential type with the value redacted.

## Constraints

- Read-only. Never test whether a found credential is valid.
