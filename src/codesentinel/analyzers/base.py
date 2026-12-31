"""Base interface and shared context for CodeSentinel analyzers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from codesentinel.models.config import CodeSentinelConfig
from codesentinel.models.finding import Finding, ToolStatus


@dataclass
class SourceFile:
    """In-memory snapshot of a scoped repository file."""

    abs_path: Path
    rel_path: str
    language: str
    content: str
    changed_lines: set[int] | None = None  # None means entire file is in scope


@dataclass
class AnalyzerContext:
    """Read-only context passed to every analyzer."""

    repo_root: Path
    files: list[SourceFile]
    config: CodeSentinelConfig
    diff_only: bool = False
    warnings: list[str] = field(default_factory=list)


@dataclass
class AnalyzerResult:
    """Raw findings and transparent execution status from one analyzer."""

    status: ToolStatus
    findings: list[Finding] = field(default_factory=list)


class BaseAnalyzer(ABC):
    """Abstract base class for built-in and external static analyzers."""

    name: str
    kind: str  # "builtin" | "external"
    supported_languages: frozenset[str] = frozenset({"python", "javascript", "typescript"})
    install_hint: str | None = None

    @abstractmethod
    def analyze(self, context: AnalyzerContext) -> AnalyzerResult:
        """Analyze scoped files in read-only mode without modifying repository state."""


def is_line_in_scope(file: SourceFile, line: int, *, diff_only: bool) -> bool:
    """Return True when a finding line falls within the requested analysis scope."""
    if not diff_only or file.changed_lines is None:
        return True
    return line in file.changed_lines
