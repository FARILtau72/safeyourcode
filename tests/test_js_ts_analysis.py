"""Tests for JavaScript and TypeScript static analysis and comment handling."""

from __future__ import annotations

from pathlib import Path

from codesentinel.analyzers.js_ts_builtin import strip_js_comments_preserve_lines
from codesentinel.core.engine import CodeSentinelEngine


def _fixtures() -> Path:
    return Path(__file__).parent / "fixtures"


def test_clean_typescript_and_comment_mentions_produce_zero_findings() -> None:
    target = _fixtures() / "clean_repo" / "greet.ts"
    report = CodeSentinelEngine(target).run(mode="scan", use_git_diff=False)
    assert report.findings == [], f"Unexpected findings: {report.findings}"


def test_js_ts_comment_stripper_preserves_line_numbers() -> None:
    code = "const a = 1;\n// eval(danger)\n/* multi\ninnerHTML = x\n*/\nconst b = 2;\n"
    stripped = strip_js_comments_preserve_lines(code)
    assert stripped.count("\n") == code.count("\n")
    assert "eval" not in stripped
    assert "innerHTML" not in stripped
    assert "const b = 2;" in stripped


def test_js_ts_issues_fixture_detects_all_known_patterns() -> None:
    target = _fixtures() / "js_ts_cases" / "issues.ts"
    report = CodeSentinelEngine(target).run(mode="scan", use_git_diff=False)
    rule_ids = {f.rule_id for f in report.findings}
    expected = {
        "JS-SEC-EVAL",
        "JS-SEC-XSS-DOM",
        "JS-SEC-SQLI",
        "JS-LOGIC-ASSIGN-COND",
        "JS-LOGIC-SELF-COMPARE",
        "JS-ERR-EMPTY-CATCH",
        "JS-BUG-ASYNC-FOREACH",
        "TS-MAINT-TSIGNORE-001",
        "TS-BUG-ANY-CAST-001",
    }
    missing = expected - rule_ids
    assert not missing, f"Missing JS/TS rules: {missing}; got {rule_ids}"


def test_obj_property_comparison_is_not_flagged_as_self_compare(tmp_path: Path) -> None:
    sample = tmp_path / "filter.ts"
    sample.write_text(
        "export const eq = (u: { id: string }, id: string) => u.id === id;\n", encoding="utf-8"
    )
    report = CodeSentinelEngine(sample).run(mode="scan", use_git_diff=False)
    assert not any(f.rule_id == "JS-LOGIC-SELF-COMPARE" for f in report.findings)
