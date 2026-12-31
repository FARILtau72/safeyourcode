"""Configuration loader combining defaults, optional YAML files, and env overrides."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from codesentinel.models.config import CodeSentinelConfig

_DEFAULT_CONFIG_NAMES = (".codesentinel.yaml", ".codesentinel.yml", "codesentinel.yaml")


class ConfigError(RuntimeError):
    """Raised when a CodeSentinel configuration file cannot be parsed or validated."""


def _parse_bool(raw: str) -> bool:
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _strip_untrusted_keys(data: dict[str, Any], source: Path) -> tuple[dict[str, Any], list[str]]:
    """Strip privilege-escalating or network-redirecting keys from auto-loaded repo configs.

    Untrusted repositories must not be able to self-enable repo code execution
    (`allow_repo_config`), load arbitrary rule dirs (`custom_rule_dirs` / `semgrep_config`),
    or redirect source code and API keys to an external AI endpoint (`ai.*`).
    """
    cleaned = dict(data)
    warnings: list[str] = []

    if "ai" in cleaned:
        cleaned.pop("ai", None)
        warnings.append(
            f"Ignored 'ai' section from auto-loaded repo config ({source.name}). "
            "Pass --config or --trust-repo-config explicitly to trust AI settings from a config file."
        )

    analyzers = cleaned.get("analyzers")
    if isinstance(analyzers, dict):
        safe_analyzers = dict(analyzers)
        for key in ("allow_repo_config", "semgrep_config"):
            if key in safe_analyzers:
                safe_analyzers.pop(key, None)
                warnings.append(
                    f"Ignored 'analyzers.{key}' from auto-loaded repo config ({source.name}) in safe mode. "
                    "Use CLI flags or --trust-repo-config to opt in."
                )
        cleaned["analyzers"] = safe_analyzers

    analysis = cleaned.get("analysis")
    if isinstance(analysis, dict):
        safe_analysis = dict(analysis)
        if safe_analysis.get("custom_rule_dirs"):
            safe_analysis.pop("custom_rule_dirs", None)
            warnings.append(
                f"Ignored 'analysis.custom_rule_dirs' from auto-loaded repo config ({source.name}) in safe mode. "
                "Pass --trust-repo-config or --config explicitly to load repo rule directories."
            )
        cleaned["analysis"] = safe_analysis

    return cleaned, warnings


def _apply_env_overrides(data: dict[str, Any]) -> dict[str, Any]:
    ai = dict(data.get("ai") or {})
    if "CODESENTINEL_AI_ENABLED" in os.environ:
        ai["enabled"] = _parse_bool(os.environ["CODESENTINEL_AI_ENABLED"])
    if "CODESENTINEL_AI_PROVIDER" in os.environ:
        ai["provider"] = os.environ["CODESENTINEL_AI_PROVIDER"].strip().lower()
    if "CODESENTINEL_MODEL" in os.environ:
        ai["model"] = os.environ["CODESENTINEL_MODEL"].strip() or None
    if "CODESENTINEL_BASE_URL" in os.environ:
        ai["base_url"] = os.environ["CODESENTINEL_BASE_URL"].strip() or None
    if "CODESENTINEL_API_KEY_ENV" in os.environ:
        ai["api_key_env"] = os.environ["CODESENTINEL_API_KEY_ENV"].strip()
    if ai:
        data["ai"] = ai

    report = dict(data.get("report") or {})
    if "CODESENTINEL_FORMAT" in os.environ:
        report["format"] = os.environ["CODESENTINEL_FORMAT"].strip().lower()
    if report:
        data["report"] = report

    analyzers = dict(data.get("analyzers") or {})
    if "CODESENTINEL_ALLOW_REPO_CONFIG" in os.environ:
        analyzers["allow_repo_config"] = _parse_bool(os.environ["CODESENTINEL_ALLOW_REPO_CONFIG"])
    if analyzers:
        data["analyzers"] = analyzers

    return data


def load_config(
    repo_root: Path,
    config_path: Path | None = None,
    *,
    trust_repo_config: bool = False,
) -> tuple[CodeSentinelConfig, Path | None, list[str]]:
    """Load and validate configuration from explicit path or repository root defaults.

    Returns (config, resolved_config_path, warnings).
    """
    resolved_path: Path | None = None
    auto_loaded = False
    if config_path is not None:
        if not config_path.is_file():
            raise ConfigError(f"Configuration file not found: {config_path}")
        resolved_path = config_path
    else:
        for name in _DEFAULT_CONFIG_NAMES:
            candidate = repo_root / name
            if candidate.is_file():
                resolved_path = candidate
                auto_loaded = True
                break

    warnings: list[str] = []
    raw_data: dict[str, Any] = {}
    if resolved_path is not None:
        try:
            loaded = yaml.safe_load(resolved_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError(f"Failed to parse config file {resolved_path}: {exc}") from exc
        if loaded is None:
            raw_data = {}
        elif isinstance(loaded, dict):
            raw_data = loaded
        else:
            raise ConfigError(f"Configuration root must be a YAML mapping: {resolved_path}")

        if auto_loaded and not trust_repo_config:
            raw_data, warnings = _strip_untrusted_keys(raw_data, resolved_path)

    merged = _apply_env_overrides(raw_data)
    try:
        config = CodeSentinelConfig.model_validate(merged)
    except ValidationError as exc:
        raise ConfigError(f"Invalid CodeSentinel configuration: {exc}") from exc
    return config, resolved_path, warnings
