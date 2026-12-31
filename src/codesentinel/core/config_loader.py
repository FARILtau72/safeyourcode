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
    repo_root: Path, config_path: Path | None = None
) -> tuple[CodeSentinelConfig, Path | None]:
    """Load and validate configuration from explicit path or repository root defaults."""
    resolved_path: Path | None = None
    if config_path is not None:
        if not config_path.is_file():
            raise ConfigError(f"Configuration file not found: {config_path}")
        resolved_path = config_path
    else:
        for name in _DEFAULT_CONFIG_NAMES:
            candidate = repo_root / name
            if candidate.is_file():
                resolved_path = candidate
                break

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

    merged = _apply_env_overrides(raw_data)
    try:
        config = CodeSentinelConfig.model_validate(merged)
    except ValidationError as exc:
        raise ConfigError(f"Invalid CodeSentinel configuration: {exc}") from exc
    return config, resolved_path
