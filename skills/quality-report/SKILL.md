---
name: quality-report
description: Generates a consolidated, schema-validated CodeSentinel Quality Report combining review summary, normalized findings, severity/confidence breakdown, test plan, analyzer status, warnings, and limitations in Markdown or JSON.
command-alias: /quality-report
---

# CodeSentinel Skill — Quality Report (`/quality-report`)

## 1. Purpose

Produce a single structured, shareable quality report summarizing analysis scope, validated findings, remediation guidance, regression test recommendations, executed analyzer status, and transparent limitations.

## 2. Input Expectations

- Repository path or file target.
- Diff mode (default) or full scan (`--full`).
- Desired output format: `markdown` (human-readable) or `json` (automation/CI).

## 3. Analysis Workflow

1. **Execute consolidated report generation:**
   ```bash
   codesentinel report [path] --base main --format markdown
   # or full static audit as JSON:
   codesentinel report [path] --full --format json -o codesentinel-report.json
   ```
2. **Verify schema validity:** Ensure every finding includes `id`, `category`, `severity`, `confidence`, `certainty`, `title`, `description`, `file`, `line`, `evidence` (redacted), and `recommendation`.
3. **Preserve tool transparency:** List every analyzer (`completed`, `skipped`, `missing`, `disabled`, `error`) and include installation hints for missing external tools.
4. **Include privacy disclosures & limitations:** Document whether external AI analysis ran (disabled by default) and list scope caps or static-analysis blind spots.

## 4. Output Format

Markdown or JSON conforming to `QualityReport`:

- Overall summary & counts by severity, confidence, and category
- Pull request summary (when in diff mode)
- Deduplicated, redacted findings
- Regression test plan
- Analyzer execution status table
- Warnings (including prompt-injection notices) and transparent limitations

## 5. Safety Restrictions

- Do NOT write reports over source files; write only to stdout or an explicit user-chosen output path.
- Ensure secret redaction remains enabled in all exported reports.
- Do NOT fabricate numeric quality grades (e.g., "94/100 A+") or claim analyzers executed when they were skipped/missing.

## 6. Example Usage

- **CLI:**
  ```bash
  codesentinel report . --base main
  codesentinel report . --full --format json --output codesentinel-report.json
  codesentinel report . --base main --fail-on high
  ```
- **Agent prompt (portable):**
  > "Use the CodeSentinel `quality-report` skill (`skills/quality-report/SKILL.md`) to generate a consolidated Markdown quality report for this repository, including findings, severity vs confidence, analyzer status, test recommendations, and limitations."
