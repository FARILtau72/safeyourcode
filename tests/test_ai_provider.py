"""Tests for AI provider config, privacy disclosure, malformed output, and HTTPS enforcement."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from codesentinel.core.engine import CodeSentinelEngine
from codesentinel.models.config import AIConfig, CodeSentinelConfig
from codesentinel.providers.base import ProviderError
from codesentinel.providers.factory import build_ai_provider
from codesentinel.providers.openai_compat import OpenAICompatibleProvider
from codesentinel.providers.response_parser import parse_ai_findings


def test_ai_disabled_by_default() -> None:
    provider, msg = build_ai_provider(AIConfig())
    assert provider is None
    assert "disabled" in msg.lower()


def test_missing_ai_api_key_falls_back_cleanly_to_static_mode(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("CODESENTINEL_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    target = tmp_path / "app.py"
    target.write_text("def bad(x):\n    return x / 0\n", encoding="utf-8")

    cfg = CodeSentinelConfig()
    cfg.ai.enabled = True
    cfg.ai.provider = "openai_compat"
    report = CodeSentinelEngine(target, config_override=cfg).run(mode="scan", use_git_diff=False)

    assert any(f.rule_id == "PY-BUG-ZERO-DIV" for f in report.findings)
    assert any("AI analysis skipped" in w for w in report.warnings)
    ai_status = next(t for t in report.tools if t.kind == "ai_provider")
    assert not ai_status.executed and ai_status.status == "missing"


def test_non_local_http_endpoint_rejected() -> None:
    with pytest.raises(ProviderError):
        OpenAICompatibleProvider(base_url="http://api.example.org/v1")

    local = OpenAICompatibleProvider(base_url="http://localhost:11434/v1")
    configured, _ = local.is_configured()
    assert configured is True


def test_malformed_ai_responses_rejected_safely() -> None:
    with pytest.raises(ProviderError):
        parse_ai_findings("", allowed_files={"a.py"}, source_name="ai:test")
    with pytest.raises(ProviderError):
        parse_ai_findings("not json at all", allowed_files={"a.py"}, source_name="ai:test")
    with pytest.raises(ProviderError):
        parse_ai_findings('{"items": []}', allowed_files={"a.py"}, source_name="ai:test")

    # Valid JSON wrapped in markdown fences with one out-of-scope file and one malformed item.
    raw = """\
Here is my review:
```json
{
  "findings": [
    "bad-item",
    {
      "category": "logic",
      "severity": "medium",
      "confidence": "medium",
      "certainty": "potential",
      "title": "Off-by-one boundary",
      "description": "Loop stops one element too early.",
      "file": "a.py",
      "line": 3,
      "evidence": "range(len(items) - 1)",
      "recommendation": "Iterate over range(len(items))."
    },
    {
      "category": "bug",
      "severity": "high",
      "confidence": "high",
      "title": "Hallucinated file",
      "description": "Should be discarded.",
      "file": "other_repo/ghost.py",
      "line": 1,
      "evidence": "x",
      "recommendation": "Fix it."
    }
  ]
}
```"""
    findings, warnings = parse_ai_findings(raw, allowed_files={"a.py"}, source_name="ai:test")
    assert len(findings) == 1
    assert findings[0].file == "a.py"
    assert len(warnings) == 2


def test_ai_disclosure_included_when_provider_executes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("CODESENTINEL_API_KEY", "dummy-key-for-mock-test")
    target = tmp_path / "app.py"
    target.write_text("def ok():\n    return 1\n", encoding="utf-8")

    cfg = CodeSentinelConfig()
    cfg.ai.enabled = True
    cfg.ai.provider = "openai_compat"

    with patch(
        "codesentinel.providers.openai_compat.OpenAICompatibleProvider.analyze",
        side_effect=ProviderError("simulated timeout"),
    ):
        report = CodeSentinelEngine(target, config_override=cfg).run(
            mode="scan", use_git_diff=False
        )

    assert report.ai_disclosure is not None
    assert "Data disclosure" in report.ai_disclosure
    assert any("simulated timeout" in w for w in report.warnings)
