"""Configuration schema validated with Pydantic."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from codesentinel.models.finding import Severity

DEFAULT_EXCLUDE_PATHS: list[str] = [
    ".git/**",
    ".venv/**",
    "venv/**",
    "env/**",
    "node_modules/**",
    "dist/**",
    "build/**",
    "__pycache__/**",
    ".pytest_cache/**",
    ".ruff_cache/**",
    "*.min.js",
    "*.min.css",
    "*.lock",
]


class AnalysisConfig(BaseModel):
    """Scope and rule execution settings."""

    model_config = ConfigDict(extra="forbid")

    languages: list[Literal["python", "javascript", "typescript"]] = Field(
        default_factory=lambda: ["python", "javascript", "typescript"]
    )
    exclude_paths: list[str] = Field(default_factory=lambda: list(DEFAULT_EXCLUDE_PATHS))
    max_file_bytes: int = Field(default=524_288, ge=1024, le=10_485_760)
    max_files: int = Field(default=500, ge=1, le=10_000)
    context_lines: int = Field(default=3, ge=0, le=20)
    custom_rule_dirs: list[str] = Field(default_factory=list)
    fail_on: Severity | None = None


class AnalyzersConfig(BaseModel):
    """Enable/disable toggles for built-in and optional external analyzers."""

    model_config = ConfigDict(extra="forbid")

    python_ast: bool = True
    js_ts_builtin: bool = True
    yaml_rules: bool = True
    secret_scanner: bool = True

    ruff: bool = True
    bandit: bool = True
    eslint: bool = True
    tsc: bool = True
    semgrep: bool = False

    allow_repo_config: bool = False
    semgrep_config: str | None = None
    timeout_seconds: int = Field(default=30, ge=1, le=300)


class AIConfig(BaseModel):
    """Optional, opt-in AI provider configuration.

    External AI analysis is disabled by default so repository code never leaves
    the local machine unexpectedly.
    """

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    provider: Literal["none", "openai_compat", "anthropic"] = "none"
    model: str | None = None
    base_url: str | None = None
    api_key_env: str = Field(default="CODESENTINEL_API_KEY", min_length=1, max_length=128)
    timeout_seconds: int = Field(default=60, ge=5, le=300)
    max_prompt_chars: int = Field(default=40_000, ge=1000, le=200_000)
    require_disclosure_ack: bool = False

    @field_validator("api_key_env")
    @classmethod
    def validate_env_var_name(cls, value: str) -> str:
        # Guard against accidentally putting a raw secret into `api_key_env`.
        if not value.replace("_", "").isalnum() or value.startswith(("sk-", "ghp_", "AKIA")):
            raise ValueError(
                "api_key_env must be an environment variable name (e.g. CODESENTINEL_API_KEY), "
                "never a literal API key."
            )
        return value


class ReportConfig(BaseModel):
    """Report formatting and safety options."""

    model_config = ConfigDict(extra="forbid")

    format: Literal["markdown", "json"] = "markdown"
    redact_secrets: bool = True
    include_tool_status: bool = True
    include_test_plan: bool = True


class CodeSentinelConfig(BaseModel):
    """Root CodeSentinel configuration model."""

    model_config = ConfigDict(extra="forbid")

    version: int = Field(default=1, ge=1, le=1)
    analysis: AnalysisConfig = Field(default_factory=AnalysisConfig)
    analyzers: AnalyzersConfig = Field(default_factory=AnalyzersConfig)
    ai: AIConfig = Field(default_factory=AIConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)
