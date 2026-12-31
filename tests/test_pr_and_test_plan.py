"""Tests for PR explanation and read-only regression test planning."""

from __future__ import annotations

from codesentinel.core.engine import CodeSentinelEngine
from codesentinel.models.finding import Severity
from conftest import git


def test_explain_pr_and_test_plan_on_auth_change(init_git_repo) -> None:
    repo = init_git_repo(
        {
            "src/auth/login.py": "def verify(user):\n    return bool(user)\n",
            "tests/test_login.py": "def test_verify_basic():\n    assert True\n",
            "src/billing/invoice.py": "def total(x: int) -> int:\n    return x\n",
        }
    )
    git(repo, "checkout", "-b", "feature/auth-query")
    (repo / "src/auth/login.py").write_text(
        "def verify(conn, user):\n"
        "    return conn.execute(f\"SELECT * FROM users WHERE name = '{user}'\")\n",
        encoding="utf-8",
    )
    (repo / "src/billing/invoice.py").write_text(
        "def total(x: int, cache=[]) -> int:\n    cache.append(x)\n    return sum(cache)\n",
        encoding="utf-8",
    )
    git(repo, "add", ".")
    git(repo, "commit", "-m", "Update auth and billing")

    report = CodeSentinelEngine(repo).run(
        mode="report",
        use_git_diff=True,
        base_ref="main",
        include_pr_summary=True,
        include_test_plan=True,
    )
    assert report.pr_summary is not None
    assert report.pr_summary.files_changed == 2
    assert report.pr_summary.risk_level == Severity.CRITICAL
    assert "src/auth" in report.pr_summary.affected_components
    assert "src/billing" in report.pr_summary.affected_components
    assert any("Sensitive component" in r for r in report.pr_summary.potential_regressions)

    assert report.test_plan is not None
    assert "tests/test_login.py" in report.test_plan.affected_existing_tests
    assert "src/billing/invoice.py" in report.test_plan.uncovered_files
    assert any("NOT executed" in n for n in report.test_plan.notes)
    assert len(report.test_plan.scenarios) >= 2
