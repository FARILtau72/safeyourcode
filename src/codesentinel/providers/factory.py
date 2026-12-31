"""Factory for instantiating configured optional AI providers."""

from __future__ import annotations

from codesentinel.models.config import AIConfig
from codesentinel.providers.anthropic import AnthropicProvider
from codesentinel.providers.base import BaseAIProvider, ProviderError
from codesentinel.providers.openai_compat import OpenAICompatibleProvider


def build_ai_provider(config: AIConfig) -> tuple[BaseAIProvider | None, str]:
    """Build an AI provider only when explicitly enabled.

    Returns (provider_or_none, transparent_status_message).
    """
    if not config.enabled or config.provider == "none":
        return None, "External AI analysis disabled (running in local static-analysis mode)."

    try:
        if config.provider == "openai_compat":
            return (
                OpenAICompatibleProvider(
                    model=config.model,
                    base_url=config.base_url,
                    api_key_env=config.api_key_env,
                    timeout_seconds=config.timeout_seconds,
                ),
                "OpenAI-compatible AI provider selected.",
            )
        if config.provider == "anthropic":
            return (
                AnthropicProvider(
                    model=config.model,
                    api_key_env=config.api_key_env,
                    timeout_seconds=config.timeout_seconds,
                ),
                "Anthropic AI provider selected.",
            )
    except ProviderError as exc:
        return None, str(exc)

    return None, f"Unsupported AI provider: {config.provider}"
