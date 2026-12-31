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
- **Tests, CI & OSS files:** 34 initial pytest tests (expanded to 49 with audit regression coverage), Apache 2.0 license, GitHub Actions CI workflow, issue templates, PR template, and documentation.

### Fixed (Post-Audit Hardening)

- **Security:** Stripped `ai.*`, `analyzers.allow_repo_config`, `analyzers.semgrep_config`, and `analysis.custom_rule_dirs` from auto-loaded repo configs unless `--trust-repo-config` or explicit `--config` is passed (`AUD-001`).
- **Security:** Redacted full source lines *before* truncating evidence to 240 chars (`AUD-003`), iterated all matches per line with `finditer()` (`AUD-015`), and added `ENCRYPTED PRIVATE KEY` and `rediss://` patterns.
- **Security:** Sanitized and wrapped `allowed_files` filenames inside nonce-delimited untrusted data blocks (`AUD-012`), escaped `<system>`/`<assistant>`/`<instruction>` tags in `sanitize_untrusted_text`, disabled HTTP redirects and capped response reads at 2 MiB (`AUD-013`, `AUD-025`), and enforced `ai.require_disclosure_ack` via `--ack-ai-disclosure` (`AUD-011`).
- **Security:** Used dynamic backtick fence lengths and newline-escaped Markdown table cells (`AUD-007`).
- **Packaging:** Bundled `rules/` and `skills/` into wheels via Hatchling `force-include` and loaded bundled rules via `importlib.resources` (`AUD-002`).
- **Git & Engine:** Fixed `--head` without `--base` (`AUD-004`), read snapshots via `git show` into an isolated temp directory when analyzing non-worktree refs/index (`AUD-005`), preserved delete-only `changed_lines` sets (`AUD-008`), handled quoted diff paths with spaces (`AUD-010`), and enabled `core.quotepath=false`.
- **Analyzers:** Added JS/TS regex-literal tracking in `strip_js_comments_preserve_lines()` (`AUD-006`), skipped static string literals and caught `+=` in `JS-SEC-XSS-DOM` (`AUD-020`), checked `tsc` exit codes properly (`AUD-009`), supported `*.yml` rules and inline `/* ... */` stripping (`AUD-024`), and fixed Python AST branch-reassigned `None` FPs (`AUD-016`), class-method async collision FPs (`AUD-017`), returned/yielded `open()` handle FPs (`AUD-019`), and `{1, True}` dict key collisions (`AUD-023`).
- **Normalization & Helpers:** Deduplicated `PY-ERR-SWALLOW-EXCEPT` with `RUFF-S110` (`AUD-014`), validated AI JSON scalar types strictly (`AUD-018`), tightened `test_planner` stem matching (`AUD-021`), matched `pr_analyzer` sensitive tokens on boundaries (`AUD-022`), added Windows env keys (`AUD-026`), and tightened `matches_exclude` directory prefix matching.
- **CLI:** Added `--trust-repo-config`, `--ack-ai-disclosure`, `--staged`/`--model` on `report`, `--config` on `rules`, defaulted `ANTHROPIC_API_KEY` when selecting `--provider anthropic`, and removed duplicate `CodeSentinelEngine` init.
