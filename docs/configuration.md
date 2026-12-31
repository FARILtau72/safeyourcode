# Configuration Reference

CodeSentinel reads configuration from the first matching file in the repository root:

1. Explicit path passed via `--config` / `-c`
2. `.codesentinel.yaml`
3. `.codesentinel.yml`
4. `codesentinel.yaml`

Copy [`codesentinel.example.yaml`](../codesentinel.example.yaml) as a starting point.

> **Security boundary:** When CodeSentinel auto-loads a config file from inside the target repository, privilege-escalating keys (`ai.*`, `analyzers.allow_repo_config`, `analyzers.semgrep_config`, and `analysis.custom_rule_dirs`) are stripped with transparent warnings unless you pass `--trust-repo-config` or supply an explicit `--config <path>`. When `ai.require_disclosure_ack: true` is set, runs require `--ack-ai-disclosure` before sending redacted code to an AI endpoint.

## Top-Level Sections

### `analysis`

| Key | Default | Description |
|---|---|---|
| `languages` | `["python", "javascript", "typescript"]` | Languages included in scope |
| `exclude_paths` | `.git/**`, `.venv/**`, `node_modules/**`, `dist/**`, etc. | Relative POSIX glob exclusions |
| `max_file_bytes` | `524288` (512 KiB) | Maximum file size read |
| `max_files` | `500` | Maximum files processed per run |
| `context_lines` | `3` | Surrounding lines included in evidence snippets |
| `custom_rule_dirs` | `[]` | Extra directories containing YAML rule bundles |
| `fail_on` | `null` | Optional severity threshold returning exit code `1` |

### `analyzers`

| Key | Default | Description |
|---|---|---|
| `python_ast` | `true` | Built-in Python AST analyzer |
| `js_ts_builtin` | `true` | Built-in comment-aware JS/TS analyzer |
| `yaml_rules` | `true` | Declarative YAML rules (`rules/` + `custom_rule_dirs`) |
| `secret_scanner` | `true` | Hardcoded secret scanner with redaction |
| `ruff` | `true` | Runs system `ruff` with `--isolated --no-fix` if installed |
| `bandit` | `true` | Runs system `bandit -f json -q` if installed |
| `eslint` | `true` | Runs system `eslint --no-config-lookup` on JS in safe mode |
| `tsc` | `true` | Runs `tsc --noEmit` only when `allow_repo_config: true` |
| `semgrep` | `false` | Opt-in; requires local `semgrep_config` (`--metrics=off`) |
| `allow_repo_config` | `false` | Opt-in for loading repo ESLint/Ruff/`tsconfig.json` configs |
| `semgrep_config` | `null` | Path inside repo to local Semgrep rule file/directory |
| `timeout_seconds` | `30` | Timeout per external tool invocation |

### `ai`

External AI integration is **disabled by default**.

| Key | Default | Description |
|---|---|---|
| `enabled` | `false` | Must be `true` (or `--ai`) to contact an AI endpoint |
| `provider` | `none` | `none`, `openai_compat`, or `anthropic` |
| `model` | `null` | Provider model override |
| `base_url` | `null` | Custom OpenAI-compatible URL (HTTPS required except loopback) |
| `api_key_env` | `CODESENTINEL_API_KEY` | Name of env var holding API key (never put raw keys in YAML) |
| `timeout_seconds` | `60` | HTTP request timeout |
| `max_prompt_chars` | `40000` | Max redacted prompt characters sent per run |

### `report`

| Key | Default | Description |
|---|---|---|
| `format` | `markdown` | Default format (`markdown` or `json`) |
| `redact_secrets` | `true` | Redact credentials in all rendered fields |
| `include_tool_status` | `true` | Include analyzer status table in reports |
| `include_test_plan` | `true` | Include regression test plan when requested |

## Environment Variable Overrides

- `CODESENTINEL_AI_ENABLED` (`true`/`false`)
- `CODESENTINEL_AI_PROVIDER` (`none`/`openai_compat`/`anthropic`)
- `CODESENTINEL_MODEL`
- `CODESENTINEL_BASE_URL`
- `CODESENTINEL_API_KEY_ENV`
- `CODESENTINEL_API_KEY` (default secret env var for `openai_compat`; falls back to `OPENAI_API_KEY`)
- `ANTHROPIC_API_KEY` (for `anthropic`)
- `CODESENTINEL_FORMAT` (`markdown`/`json`)
- `CODESENTINEL_ALLOW_REPO_CONFIG` (`true`/`false`)

## Data Flow Disclosure

When AI analysis is enabled, CodeSentinel prints a privacy disclosure notice in the report (`ai_disclosure`) and stderr describing how many files were sent and to which endpoint/model. All secrets matching `redaction.py` are masked first, and source code is wrapped in nonce-delimited `<untrusted_repository_data>` tags.
