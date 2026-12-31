"""Provider-agnostic AI integration contracts and safe HTTP helpers."""

from __future__ import annotations

import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from codesentinel.models.finding import Finding

MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap


class ProviderError(RuntimeError):
    """Raised when an AI provider request fails or returns unusable data."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so API keys and code payloads are never forwarded elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise ProviderError(f"Refusing to follow HTTP redirect ({code}) from AI endpoint.")


def open_no_redirect(req: urllib.request.Request, *, timeout_seconds: int) -> bytes:
    """Execute an HTTP request without following redirects and with a strict response size cap."""
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=timeout_seconds) as resp:
        data = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
    if len(data) > MAX_HTTP_RESPONSE_BYTES:
        raise ProviderError(
            f"AI provider response exceeded maximum allowed size ({MAX_HTTP_RESPONSE_BYTES} bytes)."
        )
    return data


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
