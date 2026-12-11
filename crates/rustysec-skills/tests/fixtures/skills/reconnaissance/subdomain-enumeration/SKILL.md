---
name: subdomain-enumeration
version: 0.1.0
category: reconnaissance
description: Enumerate subdomains of an in-scope target using passive sources.
modes: [bug-bounty, lab]
required_tools: [subfinder]
risk_class: network-passive
estimated_context_tokens: 40
safety:
  requires_scope: true
  approval: assisted-auto
output_format: findings-v1
---
# Subdomain Enumeration (SYNTHETIC TEST FIXTURE — not a shipped skill)

CANARY-UNAVAILABLE-BODY

Run passive enumeration only against in-scope targets.
