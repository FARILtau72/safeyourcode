"""Tests for external analyzer adapters: missing tools, safe isolation, and JSON parsing."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from codesentinel.analyzers.base import AnalyzerContext, SourceFile
from codesentinel.analyzers.external_bandit import BanditAnalyzer
from codesentinel.analyzers.external_eslint import EslintAnalyzer
from codesentinel.analyzers.external_ruff import RuffAnalyzer
from codesentinel.analyzers.external_semgrep import SemgrepAnalyzer
from codesentinel.analyzers.external_tsc import TypeScriptCompilerAnalyzer
from codesentinel.models.config import CodeSentinelConfig
from codesentinel.utils.subprocess_safe import CommandResult


def _make_context(
    tmp_path: Path, rel: str, lang: str, content: str, *, allow_repo_config: bool = False
) -> AnalyzerContext:
    file_path = tmp_path / rel
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(content, encoding="utf-8")
    cfg = CodeSentinelConfig()
    cfg.analyzers.allow_repo_config = allow_repo_config
    return AnalyzerContext(
        repo_root=tmp_path,
        files=[SourceFile(abs_path=file_path, rel_path=rel, language=lang, content=content)],
        config=cfg,
    )


def test_missing_tools_never_report_executed(tmp_path: Path) -> None:
    py_ctx = _make_context(tmp_path, "a.py", "python", "x = 1\n")
    ts_ctx = _make_context(tmp_path, "a.ts", "typescript", "export const x: number = 1;\n")

    with patch("codesentinel.analyzers.external_ruff.find_system_binary", return_value=None):
        res = RuffAnalyzer().analyze(py_ctx)
        assert (
            not res.status.available and not res.status.executed and res.status.status == "missing"
        )

    with patch("codesentinel.analyzers.external_bandit.find_system_binary", return_value=None):
        res = BanditAnalyzer().analyze(py_ctx)
        assert (
            not res.status.available and not res.status.executed and res.status.status == "missing"
        )

    with patch("codesentinel.analyzers.external_eslint.find_system_binary", return_value=None):
        res = EslintAnalyzer().analyze(ts_ctx)
        assert (
            not res.status.available and not res.status.executed and res.status.status == "missing"
        )

    with patch("codesentinel.analyzers.external_tsc.find_system_binary", return_value=None):
        res = TypeScriptCompilerAnalyzer().analyze(ts_ctx)
        assert (
            not res.status.available and not res.status.executed and res.status.status == "missing"
        )

    with patch("codesentinel.analyzers.external_semgrep.find_system_binary", return_value=None):
        res = SemgrepAnalyzer().analyze(py_ctx)
        assert (
            not res.status.available and not res.status.executed and res.status.status == "missing"
        )


def test_bandit_adapter_parses_json_output(tmp_path: Path) -> None:
    ctx = _make_context(tmp_path, "vuln.py", "python", "eval('1')\n")
    fake_payload = {
        "results": [
            {
                "filename": "vuln.py",
                "line_number": 1,
                "test_id": "B307",
                "issue_severity": "MEDIUM",
                "issue_confidence": "HIGH",
                "issue_text": "Use of possibly insecure function - consider using safer ast.literal_eval.",
                "more_info": "https://bandit.readthedocs.io/",
            }
        ]
    }
    with (
        patch(
            "codesentinel.analyzers.external_bandit.find_system_binary",
            return_value="/usr/bin/bandit",
        ),
        patch.object(BanditAnalyzer, "probe_version", return_value=(True, "bandit 1.8.0")),
        patch(
            "codesentinel.analyzers.external_bandit.run_safe_command",
            return_value=CommandResult(
                args=(), returncode=1, stdout=json.dumps(fake_payload), stderr=""
            ),
        ),
    ):
        res = BanditAnalyzer().analyze(ctx)
        assert res.status.executed and res.status.status == "completed"
        assert len(res.findings) == 1
        assert res.findings[0].rule_id == "BANDIT-B307"


def test_tsc_skips_repo_tsconfig_in_safe_mode(tmp_path: Path) -> None:
    (tmp_path / "tsconfig.json").write_text("{}", encoding="utf-8")
    ctx = _make_context(
        tmp_path, "app.ts", "typescript", "const x: number = 'bad';\n", allow_repo_config=False
    )
    with (
        patch(
            "codesentinel.analyzers.external_tsc.find_system_binary", return_value="/usr/bin/tsc"
        ),
        patch.object(
            TypeScriptCompilerAnalyzer, "probe_version", return_value=(True, "Version 5.6.0")
        ),
    ):
        res = TypeScriptCompilerAnalyzer().analyze(ctx)
        assert res.status.available and not res.status.executed and res.status.status == "skipped"


def test_semgrep_requires_local_config_and_uses_metrics_off(tmp_path: Path) -> None:
    ctx = _make_context(tmp_path, "app.py", "python", "x = 1\n")
    with (
        patch(
            "codesentinel.analyzers.external_semgrep.find_system_binary",
            return_value="/usr/bin/semgrep",
        ),
        patch.object(SemgrepAnalyzer, "probe_version", return_value=(True, "1.90.0")),
    ):
        res = SemgrepAnalyzer().analyze(ctx)
        assert res.status.status == "skipped" and not res.status.executed

        (tmp_path / "rules.yml").write_text("rules: []\n", encoding="utf-8")
        ctx.config.analyzers.semgrep_config = "rules.yml"
        captured_args: list[str] = []

        def _fake_run(args, **_kwargs):
            captured_args.extend(args)
            return CommandResult(
                args=tuple(args), returncode=0, stdout='{"results": []}', stderr=""
            )

        with patch(
            "codesentinel.analyzers.external_semgrep.run_safe_command", side_effect=_fake_run
        ):
            res2 = SemgrepAnalyzer().analyze(ctx)
            assert res2.status.status == "completed"
            assert "--metrics=off" in captured_args
            assert "auto" not in captured_args
