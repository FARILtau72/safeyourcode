---
name: regression-testing
description: Read-only regression test planner that identifies affected existing tests, missing coverage areas, boundary edge cases, and prioritized test scenarios for code changes.
command-alias: /test-plan
---

# CodeSentinel Skill — Regression Test Planning (`/test-plan`)

## 1. Purpose

Generate actionable, prioritized test recommendations tailored to actual code changes and identified findings — without modifying production code or executing untrusted tests automatically.

## 2. Input Expectations

- Target repository path.
- Optional Git diff scope (`--base <ref>`) or `--full` for module-wide planning.
- Optional review findings JSON from `codesentinel review` / `codesentinel scan`.

## 3. Analysis Workflow

1. **Generate baseline test plan:**
   ```bash
   codesentinel test-plan [path] --base main --format json
   ```
2. **Map changed code to existing tests:** Locate matching test files, fixtures, and helpers in `tests/`, `test/`, or `__tests__/`.
3. **Identify uncovered modules and branches:** Call out changed production files without corresponding tests.
4. **Derive high-value test scenarios:**
   - Security regression cases (e.g., SQL metacharacters, shell metacharacters, invalid tokens).
   - Edge cases (empty inputs, `None`/`null`, zero/negative values, duplicate keys, malformed payloads).
   - Error-handling paths (downstream failures, timeouts, syntax/schema errors).
   - Async behavior (await completion, rejection propagation).
5. **Prioritize:** Order scenarios by finding severity and blast radius.

## 4. Output Format

- **Affected Existing Tests:** Exact relative paths to review and run manually.
- **Uncovered Changed Files:** Production modules lacking matching test files.
- **Prioritized Scenarios:** Table or bullet list with `ID`, `priority`, `category` (`unit`/`integration`/`edge_case`/`security`/`regression`), `target_file`, `rationale`, and `suggested_assertions`.
- **Execution Note:** State explicitly that tests were not executed automatically.

## 5. Safety Restrictions

- Do NOT modify production source files.
- Do NOT execute repository tests or scripts unless the user explicitly approves running them after reviewing repository trust.
- Do NOT claim test coverage percentages or pass/fail results that were not actually measured.

## 6. Example Usage

- **CLI:**
  ```bash
  codesentinel test-plan . --base main
  codesentinel test-plan src/ --full --format json
  ```
- **Agent prompt (portable):**
  > "Follow the CodeSentinel `regression-testing` skill (`skills/regression-testing/SKILL.md`) to propose prioritized unit, edge-case, and regression test scenarios for the current diff. Do not run tests or modify source files."
