# Architecture Overview

CodeSentinel separates skill instructions, orchestration, static analysis, AI integration, normalization, reporting, and CLI interfaces so each component stays small, testable, and extensible.

## Component Map

```mermaid
flowchart TD
    subgraph Interface
        CLI["cli/main.py\n(Typer CLI)"]
        Skills["skills/*/SKILL.md\n(Portable Agent Skills)"]
    end

    subgraph Core
        Config["core/config_loader.py"]
        Engine["core/engine.py"]
        Norm["core/normalizer.py"]
        PR["core/pr_analyzer.py"]
        TP["core/test_planner.py"]
    end

    subgraph Utilities
        Git["utils/git.py"]
        FS["utils/fs.py"]
        SafeSub["utils/subprocess_safe.py"]
        Redact["utils/redaction.py"]
        Prompt["utils/prompt_safety.py"]
    end

    subgraph Analyzers
        Reg["analyzers/registry.py"]
        PyAST["python_ast.py"]
        JSTS["js_ts_builtin.py"]
        Rules["rule_engine.py + rules/"]
        Secrets["secret_scanner.py"]
        Ext["external_{ruff,bandit,eslint,tsc,semgrep}.py"]
    end

    subgraph AI
        Factory["providers/factory.py"]
        Prompts["providers/prompts.py"]
        Parser["providers/response_parser.py"]
        OAI["providers/openai_compat.py"]
        Ant["providers/anthropic.py"]
    end

    subgraph Output
        JSON["reporters/json_reporter.py"]
        MD["reporters/markdown_reporter.py"]
    end

    CLI --> Engine
    Skills -. invokes .-> CLI
    Engine --> Config
    Engine --> Git
    Engine --> FS
    Engine --> Reg
    Reg --> PyAST & JSTS & Rules & Secrets & Ext
    Ext --> SafeSub
    Engine --> Prompt
    Engine --> Factory
    Factory --> OAI & Ant
    OAI & Ant --> Prompts & Parser
    Engine --> Norm
    Norm --> Redact
    Engine --> PR & TP
    Engine --> JSON & MD
```

## Module Responsibilities

- **`models/`:** Strict Pydantic v2 schemas (`Finding`, `ToolStatus`, `PRSummary`, `TestPlan`, `QualityReport`, `ChangeSet`, `CodeSentinelConfig`).
- **`utils/`:** Security primitives — safe subprocess execution (`shell=False`, scrubbed env), path/symlink containment, read-only Git wrapper, secret scanning/redaction, and prompt-injection defenses.
- **`analyzers/`:** Built-in analyzers plus thin adapters for external CLI tools. Each returns an `AnalyzerResult` containing both findings and an honest `ToolStatus`.
- **`providers/`:** Opt-in, disabled-by-default LLM adapters using stdlib `urllib` (no SDK bloat). Enforces HTTPS except loopback, wraps untrusted files in nonce-scoped delimiters, and strictly validates JSON responses against `allowed_files`.
- **`core/`:** Configuration loading, orchestration, semantic deduplication & normalization, PR risk summaries, and regression test planning.
- **`reporters/`:** Deterministic JSON and Markdown formatters with final redaction pass.
- **`cli/`:** Typer commands mapping cleanly to core modes and skill workflows.

## Key Design Decisions

1. **Read-only by default:** No source mutation, no `--fix`, no untrusted test execution, no repo config execution (`allow_repo_config: false`).
2. **Independent severity, confidence, and certainty:** Impact (`critical`–`informational`) never implies likelihood (`high`–`low`) or epistemic state (`confirmed`, `likely`, `potential`, `informational`).
3. **Zero external AI surprises:** Static analysis works offline out of the box. External LLM calls require explicit opt-in and emit a privacy disclosure.
4. **Minimal dependencies:** Only `pydantic`, `typer`, and `PyYAML` are required at runtime.

## Extending CodeSentinel

- **Add a new language:** Add extensions in `utils/fs.py`, add rules under `rules/<lang>/`, implement a `BaseAnalyzer` subclass, and register it in `analyzers/registry.py`.
- **Add an external tool:** Subclass `BaseAnalyzer`, locate executables with `find_system_binary()`, run via `run_safe_command()`, honor `diff_only` via `is_line_in_scope()`, and report accurate `ToolStatus`.
- **Add an AI provider:** Subclass `BaseAIProvider`, reuse `build_user_prompt()` and `parse_ai_findings()`, and add it to `providers/factory.py`.
