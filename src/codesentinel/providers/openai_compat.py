"""OpenAI-compatible HTTP AI provider adapter (OpenAI, Ollama, vLLM, gateways)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from urllib.parse import urlparse

from codesentinel.providers.base import (
    AIAnalysisRequest,
    AIAnalysisResponse,
    BaseAIProvider,
    ProviderError,
)
from codesentinel.providers.prompts import SYSTEM_PROMPT, build_user_prompt
from codesentinel.providers.response_parser import parse_ai_findings

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _validate_endpoint_url(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise ProviderError(f"Invalid AI base URL: {base_url!r}")
    if parsed.scheme == "http" and parsed.hostname not in _LOOPBACK_HOSTS:
        raise ProviderError(
            "Refusing to send source code or API keys over unencrypted HTTP to a non-local host. "
            "Use https:// (or localhost/127.0.0.1 for local inference)."
        )
    return base_url.rstrip("/")


class OpenAICompatibleProvider(BaseAIProvider):
    """Calls `<base_url>/chat/completions` using Python stdlib urllib."""

    name = "openai_compat"

    def __init__(
        self,
        *,
        model: str | None = None,
        base_url: str | None = None,
        api_key_env: str = "CODESENTINEL_API_KEY",
        timeout_seconds: int = 60,
    ) -> None:
        self.model = model or DEFAULT_MODEL
        self.base_url = _validate_endpoint_url(base_url or DEFAULT_BASE_URL)
        self.api_key_env = api_key_env
        self.timeout_seconds = timeout_seconds
        self.endpoint_description = f"{self.base_url}/chat/completions (model={self.model})"

    def _is_local(self) -> bool:
        return (urlparse(self.base_url).hostname or "") in _LOOPBACK_HOSTS

    def _get_api_key(self) -> str | None:
        return os.environ.get(self.api_key_env) or os.environ.get("OPENAI_API_KEY")

    def is_configured(self) -> tuple[bool, str]:
        if self._is_local():
            return True, f"Local OpenAI-compatible endpoint configured ({self.base_url})."
        if self._get_api_key():
            return True, f"Configured via environment variable ({self.api_key_env})."
        return (
            False,
            f"Missing API key: set {self.api_key_env} (or OPENAI_API_KEY) to enable {self.name}.",
        )

    def analyze(self, request: AIAnalysisRequest) -> AIAnalysisResponse:
        api_key = self._get_api_key()
        if not api_key and not self._is_local():
            raise ProviderError(f"Missing API key environment variable: {self.api_key_env}")

        user_prompt, prompt_warnings = build_user_prompt(request)
        payload_dict = {
            "model": self.model,
            "temperature": 0.0,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": {"type": "json_object"},
        }

        headers = {"Content-Type": "application/json", "User-Agent": "CodeSentinel/0.1.0"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        from codesentinel.providers.base import open_no_redirect

        def _send(body_obj: dict) -> str:
            req = urllib.request.Request(
                f"{self.base_url}/chat/completions",
                data=json.dumps(body_obj).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            return open_no_redirect(req, timeout_seconds=self.timeout_seconds).decode(
                "utf-8", errors="replace"
            )

        try:
            try:
                raw_payload = _send(payload_dict)
            except urllib.error.HTTPError as exc:
                # Some OpenAI-compatible gateways/models reject response_format: json_object with 400.
                if exc.code == 400:
                    payload_dict.pop("response_format", None)
                    raw_payload = _send(payload_dict)
                else:
                    raise
        except urllib.error.HTTPError as exc:
            raise ProviderError(f"AI provider HTTP error {exc.code}: {exc.reason}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderError(f"AI provider request failed: {exc}") from exc

        try:
            data = json.loads(raw_payload)
            content = data["choices"][0]["message"]["content"]
        except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
            raise ProviderError("AI provider returned an unexpected response envelope.") from exc

        if not isinstance(content, str):
            raise ProviderError("AI provider message content was not text.")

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
