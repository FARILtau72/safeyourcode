# Declarative YAML Rules

CodeSentinel loads declarative rules from `rules/` plus any directories configured in `analysis.custom_rule_dirs`. Rules are parsed safely using `yaml.safe_load()` and validated strictly with Pydantic.

## Schema

```yaml
version: 1
rules:
  - id: CUSTOM-SEC-001
    languages: [python]          # python | javascript | typescript
    category: security           # bug | security | logic | error_handling | performance | maintainability | code_smell | style
    severity: high               # critical | high | medium | low | informational
    confidence: medium           # high | medium | low
    certainty: potential         # confirmed | likely | potential | informational
    title: "Short rule title"
    description: "Clear technical explanation of why this pattern matters."
    pattern: '\bdangerous_api\s*\('
    skip_comments: true          # Set false only when matching intentional comments (e.g. @ts-ignore)
    recommendation: "Actionable guidance to remediate."
    references:
      - "https://cwe.mitre.org/"
```

## Best Practices

1. Avoid catastrophic backtracking in regex patterns (no nested unbounded quantifiers like `(a+)+`).
2. Keep `skip_comments: true` for code patterns so documentation mentioning risky APIs does not cause false positives.
3. Verify your custom rules load cleanly with:
   ```bash
   codesentinel rules .
   ```
4. Always test both positive (should match) and negative (clean code, comments, safe alternatives) cases.
