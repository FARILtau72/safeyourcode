"""Anthropic Messages API HTTP provider adapter."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from codesentinel.providers.base import (
    AIAnalysisRequest,
    AIAnalysisResponse,
    BaseAIProvider,
    ProviderError,
)
from codesentinel.providers.prompts import SYSTEM_PROMPT, build_user_prompt
from codesentinel.providers.response_parser import parse_ai_findings

ANTHROPIC_ENDPOINT = "https://api.anthropic.com/v1/messages"
DEFAULT_MODEL = "claude-sonnet-4-20250514"


class AnthropicProvider(BaseAIProvider):
    """Calls Anthropic's Messages API using Python stdlib urllib."""

    name = "anthropic"

    def __init__(
        self,
        *,
        model: str | None = None,
        api_key_env: str = "ANTHROPIC_API_KEY",
        timeout_seconds: int = 60,
    ) -> None:
        self.model = model or DEFAULT_MODEL
        self.api_key_env = api_key_env
        self.timeout_seconds = timeout_seconds
        self.endpoint_description = f"{ANTHROPIC_ENDPOINT} (model={self.model})"

    def _get_api_key(self) -> str | None:
        return os.environ.get(self.api_key_env) or os.environ.get("ANTHROPIC_API_KEY")

    def is_configured(self) -> tuple[bool, str]:
        if self._get_api_key():
            return True, f"Configured via environment variable ({self.api_key_env})."
        return (
            False,
            f"Missing API key: set {self.api_key_env} (or ANTHROPIC_API_KEY) to enable {self.name}.",
        )

    def analyze(self, request: AIAnalysisRequest) -> AIAnalysisResponse:
        api_key = self._get_api_key()
        if not api_key:
            raise ProviderError(f"Missing API key environment variable: {self.api_key_env}")

        user_prompt, prompt_warnings = build_user_prompt(request)
        body = json.dumps(
            {
                "model": self.model,
                "max_tokens": 2048,
                "temperature": 0.0,
                "system": SYSTEM_PROMPT,
                "messages": [{"role": "user", "content": user_prompt}],
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            ANTHROPIC_ENDPOINT,
            data=body,
            headers={
                "Content-Type": "application/json",
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "User-Agent": "CodeSentinel/0.1.0",
            },
            method="POST",
        )
        from codesentinel.providers.base import open_no_redirect

        try:
            raw_payload = open_no_redirect(req, timeout_seconds=self.timeout_seconds).decode(
                "utf-8", errors="replace"
            )
        except urllib.error.HTTPError as exc:
            raise ProviderError(f"Anthropic HTTP error {exc.code}: {exc.reason}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderError(f"Anthropic request failed: {exc}") from exc

        try:
            data = json.loads(raw_payload)
            blocks = data["content"]
            content = "\n".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ProviderError("Anthropic returned an unexpected response envelope.") from exc

        findings, parse_warnings = parse_ai_findings(
            content,
            allowed_files=set(request.allowed_files),
            source_name=f"ai:{self.name}",
        )
        return AIAnalysisResponse(
            provider_name=self.name,
            model=self.model,
            findings=findings,
            warnings=[*prompt_warnings, *parse_warnings],
        )
