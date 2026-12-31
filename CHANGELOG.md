# Changelog

All notable changes to CodeSentinel OSS will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-31

### Added

- **Core engine & Pydantic models:** `Finding`, `QualityReport`, `ToolStatus`, `PRSummary`, `TestPlan`, `ChangeSet`, and strict `CodeSentinelConfig` validation with independent `severity`, `confidence`, and `certainty` fields.
- **Built-in static analyzers:**
  - `python-ast`: deterministic AST checks for logic bugs, mutable defaults, conservative `None` dereference, division by zero, unreachable code, duplicate dict keys, bare/swallowed exceptions, unclosed `open()`, unawaited coroutines, `eval`/`exec`, `pickle`, `shell=True`, `os.system`, SQL injection, and blocking calls in `async def`.
  - `js-ts-builtin`: comment-preserving static checks for `eval`/`new Function`, DOM XSS sinks, SQL template/concatenation injection, `exec`/`execSync` command injection, assignment in condition, self-comparison, empty `catch`, and `async` in `.forEach`.
  - `yaml-rules`: declarative YAML rule loader with 14 bundled rules across `general`, `python`, `javascript`, and `typescript`.
  - `secret-scanner`: credential and private key detection with strict redaction and placeholder filtering.
- **Optional external analyzer adapters:** Safe read-only adapters for `ruff` (`--isolated`, `--no-fix`), `bandit`, `eslint` (`--no-config-lookup` in safe mode), `tsc` (`--noEmit`, opt-in repo config), and `semgrep` (`--metrics=off`, local config only).
- **Safety & Git utilities:** Read-only Git CLI integration (`--no-ext-diff`, `--no-textconv`, `core.fsmonitor=false`, ref validation), symlink/path-traversal containment, scrubbed subprocess environments (`shell=False`), secret redaction across all outputs, and nonce-delimited prompt-injection neutralization/detection.
- **Optional AI providers:** Opt-in, disabled-by-default `openai_compat` and `anthropic` HTTP adapters (stdlib `urllib`) with HTTPS enforcement (loopback allowed), strict JSON/scope validation, and explicit data-flow disclosure.
- **PR explanation & test planning:** Offline Git diff summaries, component risk ratings, regression hotspot identification, and read-only test planning mapping changed files to existing tests.
- **Reporters & CLI:** Typer CLI (`review`, `scan`, `security`, `explain-pr`, `test-plan`, `report`, `tools`, `rules`) with Markdown and JSON reporters and `--fail-on` CI exit codes.
- **Portable agent skills:** Six documented `SKILL.md` files (`code-review`, `bug-detection`, `security-review`, `regression-testing`, `pull-request-analysis`, `quality-report`).
- **Tests, CI & OSS files:** 34 pytest tests (including a 26-case ground-truth accuracy benchmark), Apache 2.0 license, GitHub Actions CI workflow, issue templates, PR template, and documentation.
