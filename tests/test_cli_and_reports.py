"""End-to-end CLI tests verifying JSON/Markdown reports, exit codes, and error messages."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from codesentinel.cli.main import app

runner = CliRunner()


def test_cli_tools_and_rules_commands() -> None:
    tools_res = runner.invoke(app, ["tools", "--json"])
    assert tools_res.exit_code == 0
    tools_data = json.loads(tools_res.stdout)
    names = {item["name"] for item in tools_data}
    assert {"ruff", "bandit", "eslint", "tsc", "semgrep"}.issubset(names)

    rules_res = runner.invoke(app, ["rules", "--json"])
    assert rules_res.exit_code == 0
    rules_data = json.loads(rules_res.stdout)
    assert len(rules_data["rules"]) >= 10


def test_cli_scan_json_and_markdown_and_fail_on(tmp_path: Path) -> None:
    fixtures = Path(__file__).parent / "fixtures"
    clean = fixtures / "clean_repo"
    clean_res = runner.invoke(app, ["scan", str(clean), "--format", "json", "--fail-on", "low"])
    assert clean_res.exit_code == 0
    clean_payload = json.loads(clean_res.stdout)
    assert clean_payload["findings"] == []

    vuln = fixtures / "security_cases" / "vuln.py"
    fail_res = runner.invoke(app, ["scan", str(vuln), "--format", "json", "--fail-on", "high"])
    assert fail_res.exit_code == 1
    vuln_payload = json.loads(fail_res.stdout)
    assert vuln_payload["counts_by_severity"].get("critical", 0) >= 1

    out_md = tmp_path / "report.md"
    md_res = runner.invoke(app, ["report", str(vuln), "--full", "--output", str(out_md)])
    assert md_res.exit_code == 0
    content = out_md.read_text(encoding="utf-8")
    assert "# CodeSentinel Quality Report" in content
    assert "## Analyzer Status" in content
    assert "## Transparent Limitations" in content


def test_cli_review_on_non_git_dir_returns_clear_error(tmp_path: Path) -> None:
    res = runner.invoke(app, ["review", str(tmp_path)])
    assert res.exit_code == 2
    assert "Not a git repository" in res.output or "not a git repository" in res.output.lower()


def test_cli_missing_target_returns_error(tmp_path: Path) -> None:
    res = runner.invoke(app, ["scan", str(tmp_path / "does_not_exist.py")])
    assert res.exit_code == 2
