"""Provider-agnostic AI integration contracts."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from codesentinel.models.finding import Finding


class ProviderError(RuntimeError):
    """Raised when an AI provider request fails or returns unusable data."""


@dataclass(frozen=True)
class AIAnalysisRequest:
    """Redacted, nonce-wrapped analysis payload passed to an AI provider."""

    mode: str
    allowed_files: list[str]
    redacted_snippets: list[tuple[str, str]]  # (rel_path, content)
    existing_finding_summaries: list[str] = field(default_factory=list)
    max_prompt_chars: int = 40_000


@dataclass(frozen=True)
class AIAnalysisResponse:
    """Validated findings and metadata produced by an AI provider."""

    provider_name: str
    model: str
    findings: list[Finding]
    warnings: list[str] = field(default_factory=list)


class BaseAIProvider(ABC):
    """Abstract interface for optional LLM-based code review providers."""

    name: str
    model: str
    endpoint_description: str

    @abstractmethod
    def is_configured(self) -> tuple[bool, str]:
        """Return (configured, reason) without revealing secret values."""

    @abstractmethod
    def analyze(self, request: AIAnalysisRequest) -> AIAnalysisResponse:
        """Analyze redacted repository snippets and return validated findings."""
