# CodeSentinel OSS

> **"Your AI Coding Agent's Code Quality Guardian."**

CodeSentinel is an open-source, read-only code quality skill and static analysis toolkit designed to help AI coding agents and software engineers review code changes, detect bugs, catch security issues, explain pull requests, and plan regression tests.

It is **not** a chatbot, **not** a SaaS dashboard, and **not** a hosted platform. v0.1.0 prioritizes a lightweight, transparent, privacy-first OSS experience that works completely offline out of the box with optional, opt-in AI provider integration.

---

## Problem Statement

AI coding agents accelerate development, but speed without guardrails introduces subtle logic bugs, unhandled edge cases, security regressions, and noisy review feedback. Many review tools either:

- rely exclusively on LLMs (high latency, hallucinations, accidental code uploads, prompt injection risks), or
- rely solely on noisy regex rules that overwhelm developers with false positives, or
- execute untrusted repository code/configs during inspection.

CodeSentinel combines **deterministic static analysis**, **explicit evidence and confidence ratings**, **strict read-only safety boundaries**, and **portable agent skill instructions** in one small Python package.

---

## Key Features

- **Code Review (`review` / `/review`):** Reviews changed lines from Git diffs (working tree, `--staged`, or `--base`/`--head` ref ranges) with context snippets and actionable remediation advice.
- **Full Static Scan (`scan`):** Scans Python, JavaScript, and TypeScript directories or single files without requiring Git.
- **Bug Detection (`/bug-scan`):** AST-based Python checks (logic bugs like always-truthy `or`, mutable defaults, conservative `None` dereference, division by literal zero, unreachable code, duplicate dict keys, bare/swallowed exceptions, unclosed `open()`, unawaited coroutines) and comment-aware JS/TS checks (assignment in condition, self-comparison, empty `catch`, `async` inside `.forEach`).
- **Security Review (`security` / `/security-check`):** Detects SQL injection, `eval`/`exec`, `pickle.loads`, unsafe `yaml.load`, `subprocess(..., shell=True)`, DOM XSS sinks, prototype pollution, weak hashes, insecure temp files, permissive CORS, disabled TLS verification, and hardcoded secrets — with **strict redaction** everywhere.
- **Pull Request Analysis (`explain-pr` / `/explain-pr`):** Offline Git diff summary, affected components, regression hotspots, grounded risk level, findings, and recommended tests — no GitHub App required.
- **Regression Test Planning (`test-plan` / `/test-plan`):** Maps changed modules to existing test files, flags uncovered production files, and suggests prioritized edge-case scenarios without executing untrusted tests.
- **Quality Reports (`report` / `/quality-report`):** Schema-validated Markdown and JSON output with independent `severity`, `confidence`, and `certainty` fields, analyzer status table, warnings, and transparent limitations.
- **Portable Agent Skills (`skills/*/SKILL.md`):** Six structured skill definitions usable across AI coding agents with or without native slash-command support.
- **Optional AI Providers (Off by Default):** Modular `openai_compat` (OpenAI, Ollama, vLLM, compatible gateways) and `anthropic` HTTP adapters with secret redaction, nonce-delimited prompt-injection protection, strict JSON validation, and explicit data-flow disclosure.

---

## Architecture Overview

```mermaid
flowchart LR
    CLI["Typer CLI / Agent Skills"] --> Engine["CodeSentinelEngine"]
    Engine --> Scope["Git CLI (read-only) & Scoped FS"]
    Scope --> Builtin["Built-in Analyzers\n(Python AST, JS/TS, YAML Rules, Secrets)"]
    Scope --> External["Optional External Adapters\n(Ruff, Bandit, ESLint, TSC, Semgrep)"]
    Scope --> PI["Prompt Safety Scanner\n& Secret Redactor"]
    Builtin --> AI["Optional Opt-in AI Provider\n(disabled by default)"]
    External --> Norm["Normalizer\n(Redact, Deduplicate, Validate, Sort)"]
    PI --> AI
    AI --> Norm
    Norm --> PR["PR Analyzer & Test Planner"]
    PR --> Reporters["Markdown / JSON Reporters"]
```

See [docs/architecture.md](docs/architecture.md) for module responsibilities, data flow, and threat model.

---

## Installation

### Requirements

- Python **3.11+**
- Git CLI (required for `review`, `explain-pr`, and diff-based `test-plan`/`report`; optional for `scan`)
- Optional external analyzers (auto-detected on system `PATH`): `ruff`, `bandit`, `eslint`, `tsc`, `semgrep`

### From Source

```bash
git clone https://github.com/FARILtau72/safeyourcode.git
cd safeyourcode
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Verify installation and detect available external static analysis tools:

```bash
codesentinel --version
codesentinel tools
```

---

## Quick Start

```bash
# Scan a directory or file (no Git required; local static mode)
codesentinel scan examples/

# Review uncommitted working-tree Git changes (changed lines only)
codesentinel review .

# Review staged changes as JSON
codesentinel review . --staged --format json

# Compare current branch against main and fail CI on high/critical findings
codesentinel review . --base main --fail-on high

# Focused security audit
codesentinel security src/

# Explain a PR/branch diff with regression risks and test ideas
codesentinel explain-pr . --base main

# Generate a consolidated Markdown quality report
codesentinel report . --full --output codesentinel-report.md

# List loaded declarative YAML rules
codesentinel rules
```

---

## Supported Languages

| Language | Built-in Analysis | Optional External Tools |
|---|---|---|
| **Python** (`.py`, `.pyi`) | AST bug/logic/async/security analyzer + YAML rules + secret scanner | `ruff` (isolated, `--no-fix`), `bandit`, `semgrep` (local config) |
| **JavaScript** (`.js`, `.mjs`, `.cjs`, `.jsx`) | Comment-aware static analyzer + YAML rules + secret scanner | `eslint` (`--no-config-lookup` in safe mode), `semgrep` |
| **TypeScript** (`.ts`, `.mts`, `.cts`, `.tsx`) | Comment-aware static analyzer + TS YAML rules + secret scanner | `tsc --noEmit` (with opt-in repo config), `eslint` (opt-in repo config), `semgrep` |

Additional languages can be added by registering a new `BaseAnalyzer`, updating `LANGUAGE_BY_EXTENSION`, and adding YAML rule files under `rules/<language>/`.

---

## Example Output

Excerpt from an actual run of `codesentinel report examples --full -o examples/sample-report.md` (full output in [`examples/sample-report.md`](examples/sample-report.md)):

```markdown
# CodeSentinel Quality Report (`report`)

- **Version:** 0.1.0
- **Scope:** `full-scan`
- **Files analyzed:** 3
- **Summary:** Analyzed 3 file(s) in full-scan mode. Found 9 issue(s): 1 critical, 5 high, 2 medium, 1 low, 0 informational.

| ID | Severity | Confidence | Certainty | Category | Location | Title |
|---|---|---|---|---|---|---|
| `CS-SEC-001` | CRITICAL | high | likely | security | `examples/vulnerable_python.py:17` | Potential SQL injection via dynamic query formatting |
| `CS-LOG-001` | HIGH | high | likely | logic | `examples/buggy_typescript.ts:9` | Assignment inside conditional expression |
| `CS-LOG-002` | HIGH | high | confirmed | logic | `examples/vulnerable_python.py:22` | Always-truthy literal in boolean `or` condition |
| `CS-BUG-001` | HIGH | high | confirmed | bug | `examples/vulnerable_python.py:27` | Mutable default argument in 'append_tag()' |
| `CS-SEC-002` | HIGH | high | confirmed | security | `examples/vulnerable_python.py:33` | subprocess invoked with shell=True |
| `CS-SEC-003` | HIGH | medium | potential | security | `examples/buggy_typescript.ts:5` | Unsafe HTML sink (innerHTML / outerHTML / document.write) |
| `CS-BUG-002` | MEDIUM | high | likely | bug | `examples/buggy_typescript.ts:16` | Async callback inside Array.prototype.forEach() |
| `CS-ERR-001` | MEDIUM | high | likely | error_handling | `examples/buggy_typescript.ts:24` | Empty catch block silently swallows errors |
| `CS-MNT-001` | LOW | medium | potential | maintainability | `examples/buggy_typescript.ts:23` | Double assertion through unknown/any bypasses type checker |
```

Notice that `examples/clean_python.py` produced zero findings, while overlapping `ruff` diagnostics were semantically deduplicated with reference URLs preserved.

---

## Configuration

Copy [`codesentinel.example.yaml`](codesentinel.example.yaml) to `.codesentinel.yaml` in your repository root. External AI analysis is **disabled by default**.

To opt in to an external AI provider (never commit raw API keys):

```bash
export CODESENTINEL_API_KEY="your-key-here"
codesentinel review . --ai --provider openai_compat --model gpt-4o-mini
```

Or use a local OpenAI-compatible server such as Ollama (loopback HTTP is permitted; non-local plain HTTP is blocked):

```bash
export CODESENTINEL_BASE_URL="http://localhost:11434/v1"
codesentinel review . --ai --provider openai_compat --model qwen2.5-coder
```

See [docs/configuration.md](docs/configuration.md) and [docs/agent-compatibility.md](docs/agent-compatibility.md) for full options and agent integration details.

---

## Security Considerations

- **Read-only by default:** Never modifies source files, never runs `--fix`, never commits, never pushes, never runs untrusted tests.
- **No repo code execution:** System binaries only (relative `PATH` entries like `./node_modules/.bin` are stripped); `ruff` runs with `--isolated`; `eslint` runs with `--no-config-lookup` by default; `tsc` skips repo `tsconfig.json` unless `--allow-repo-config` is explicitly enabled; `semgrep` requires a local config with `--metrics=off`.
- **Safe Git & subprocess handling:** `shell=False` everywhere, NUL-byte rejection, ref validation against option injection, `--no-ext-diff`, `--no-textconv`, `core.fsmonitor=false`, and scrubbed subprocess environments without API keys.
- **Secret redaction & prompt-injection defense:** Findings, evidence, warnings, reports, and AI requests pass through `redact_secrets()`. Repository text sent to optional AI providers is wrapped in nonce-scoped `<untrusted_repository_data>` delimiters.

See [SECURITY.md](SECURITY.md) to report vulnerabilities.

---

## Known Limitations (v0.1.0)

- Static analysis cannot prove the absence of bugs or catch every business-logic or authorization flaw.
- Built-in JavaScript/TypeScript analysis is pattern-based and comment-aware, not full AST or cross-file taint/dataflow analysis.
- Python `None`-dereference tracking is intentionally conservative and intraprocedural to minimize false positives.
- `eslint` isolated mode (`--no-config-lookup`) checks `.js`/`.mjs`/`.cjs`/`.jsx` files only; TypeScript linting via ESLint requires `--allow-repo-config` with a trusted repo config.
- Optional AI providers (`openai_compat` and `anthropic`) are validated via mocked tests; live external API calls require user-supplied credentials and explicit opt-in.
- Pull request analysis operates on local Git diffs in v0.1.0 (no GitHub App or hosted PR webhook bot yet).

---

## Contributing

Contributions are welcome — especially new language analyzers, YAML rules, false-positive bug reports, and test fixtures. See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

## Roadmap

- **v0.1.0 (Current):** Core read-only CLI, Python AST + JS/TS + YAML + secret analyzers, optional external tool adapters, opt-in AI providers, Markdown/JSON reports, 6 portable agent skills.
- **Planned (Post-v0.1.0 OSS):** Full JS/TS AST parser integration (e.g., tree-sitter), SARIF output format, baseline suppression file, Go/Rust/Java language packs, cross-file call-graph context.
- **Future Separate Phase (Non-OSS Optional Services):** Hosted repository analysis, team analytics, historical trends, org-level governance.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
