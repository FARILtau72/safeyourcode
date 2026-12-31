"""Finding, tool status, PR summary, test plan, and quality report schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Severity(StrEnum):
    """Impact severity of a finding (distinct from confidence)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFORMATIONAL: 0,
}


class Confidence(StrEnum):
    """Likelihood that the reported finding is a true positive."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


CONFIDENCE_ORDER: dict[Confidence, int] = {
    Confidence.HIGH: 2,
    Confidence.MEDIUM: 1,
    Confidence.LOW: 0,
}


class Certainty(StrEnum):
    """Explicit epistemic classification required for bug/issue reporting."""

    CONFIRMED = "confirmed"
    LIKELY = "likely"
    POTENTIAL = "potential"
    INFORMATIONAL = "informational"


class Category(StrEnum):
    """Primary classification of a finding."""

    BUG = "bug"
    SECURITY = "security"
    LOGIC = "logic"
    ERROR_HANDLING = "error_handling"
    PERFORMANCE = "performance"
    MAINTAINABILITY = "maintainability"
    CODE_SMELL = "code_smell"
    STYLE = "style"


class Finding(BaseModel):
    """Validated structured representation of a single CodeSentinel finding.

    Severity and confidence are independent dimensions and must never be conflated.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    id: str = Field(..., min_length=3, max_length=64)
    category: Category
    severity: Severity
    confidence: Confidence
    certainty: Certainty = Certainty.POTENTIAL
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=5, max_length=2000)
    file: str = Field(..., min_length=1, max_length=512)
    line: int = Field(..., ge=1)
    end_line: int | None = Field(default=None, ge=1)
    evidence: str = Field(..., min_length=1, max_length=2000)
    recommendation: str = Field(..., min_length=5, max_length=2000)
    source: str = Field(default="builtin", min_length=1, max_length=64)
    rule_id: str | None = Field(default=None, max_length=128)
    references: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("file")
    @classmethod
    def normalize_file_path(cls, value: str) -> str:
        """Normalize slashes and reject absolute traversal paths in output."""
        normalized = value.replace("\\", "/")
        if normalized.startswith("./"):
            normalized = normalized[2:]
        return normalized

    @field_validator("end_line")
    @classmethod
    def validate_end_line(cls, value: int | None, info) -> int | None:
        start = info.data.get("line")
        if value is not None and start is not None and value < start:
            return start
        return value


class ToolStatus(BaseModel):
    """Transparent execution status for an analyzer or AI provider."""

    model_config = ConfigDict(extra="forbid")

    name: str
    kind: Literal["builtin", "external", "ai_provider"]
    available: bool
    executed: bool
    status: Literal["completed", "skipped", "missing", "disabled", "error"]
    version: str | None = None
    findings_count: int = 0
    message: str = ""
    install_hint: str | None = None


class TestScenario(BaseModel):
    """Recommended regression or unit test scenario derived from code changes."""

    model_config = ConfigDict(extra="forbid")

    id: str
    target_file: str
    priority: Severity
    category: Literal["unit", "integration", "edge_case", "security", "regression"]
    title: str
    rationale: str
    suggested_assertions: list[str] = Field(default_factory=list)


class TestPlan(BaseModel):
    """Structured regression testing plan without executing untrusted tests."""

    model_config = ConfigDict(extra="forbid")

    affected_existing_tests: list[str] = Field(default_factory=list)
    uncovered_files: list[str] = Field(default_factory=list)
    edge_cases: list[str] = Field(default_factory=list)
    scenarios: list[TestScenario] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class PRSummary(BaseModel):
    """Structured summary of a Git diff or pull request."""

    model_config = ConfigDict(extra="forbid")

    base_ref: str | None = None
    head_ref: str | None = None
    files_changed: int = 0
    lines_added: int = 0
    lines_deleted: int = 0
    languages: list[str] = Field(default_factory=list)
    affected_components: list[str] = Field(default_factory=list)
    change_summary: str = ""
    potential_regressions: list[str] = Field(default_factory=list)
    risk_level: Severity = Severity.INFORMATIONAL
    risk_rationale: str = ""


class QualityReport(BaseModel):
    """Top-level validated CodeSentinel report suitable for JSON or Markdown output."""

    model_config = ConfigDict(extra="forbid")

    tool: str = "CodeSentinel"
    version: str = "0.1.0"
    generated_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    mode: Literal["review", "scan", "security", "explain_pr", "test_plan", "report"]
    scope: str
    target_path: str
    files_analyzed: list[str] = Field(default_factory=list)
    summary: str
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    counts_by_confidence: dict[str, int] = Field(default_factory=dict)
    counts_by_category: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    tools: list[ToolStatus] = Field(default_factory=list)
    pr_summary: PRSummary | None = None
    test_plan: TestPlan | None = None
    ai_disclosure: str | None = None
    warnings: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
