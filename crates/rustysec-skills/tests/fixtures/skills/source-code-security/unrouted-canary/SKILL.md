---
name: unrouted-canary
version: 0.1.0
category: source-code-security
description: Synthetic canary skill that must never load unless routed.
modes: [audit]
required_tools: [fs_read]
risk_class: read-only
estimated_context_tokens: 25
safety:
  requires_scope: false
  approval: assisted-auto
output_format: findings-v1
---
# Unrouted Canary (SYNTHETIC TEST FIXTURE)

CANARY-UNROUTED-BODY-MUST-NOT-APPEAR
