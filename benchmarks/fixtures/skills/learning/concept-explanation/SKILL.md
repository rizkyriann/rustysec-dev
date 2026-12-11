---
name: concept-explanation
version: 0.1.0
category: learning
description: Explain security concepts clearly for learning.
modes: [learn]
required_tools: [fs_read]
optional_tools: [fs_hash]
risk_class: read-only
estimated_context_tokens: 300
safety:
  requires_scope: false
  approval: assisted-auto
output_format: findings-v1
---
# Concept explanation
Explain the concept, give a small example, name common misconceptions, and end with a check question. Work deterministically: list first, search with narrow patterns, read only the slices that decide the question, and cite evidence IDs for every claim. Distinguish a real finding from a lookalike by checking whether the value is a live credential, a placeholder, or merely the name of an environment variable. Never print secret values. Record what was checked and what was ruled out so the result is auditable. Work deterministically: list first, search with narrow patterns, read only the slices that decide the question, and cite evidence IDs for every claim. Distinguish a real finding from a lookalike by checking whether the value is a live credential, a placeholder, or merely the name of an environment variable. Never print secret values. Record what was checked and what was ruled out so the result is auditable.
