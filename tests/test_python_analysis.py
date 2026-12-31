"""Tests for Python AST and YAML rule analysis."""

from __future__ import annotations

from pathlib import Path

from codesentinel.core.engine import CodeSentinelEngine
from codesentinel.models.finding import Certainty, Confidence, Severity


def _fixtures() -> Path:
    return Path(__file__).parent / "fixtures"


def test_clean_python_produces_zero_findings() -> None:
    target = _fixtures() / "clean_repo" / "service.py"
    report = CodeSentinelEngine(target).run(mode="scan", use_git_diff=False)
    assert report.findings == [], f"Unexpected findings: {report.findings}"


def test_python_bugs_fixture_detects_all_known_bug_classes() -> None:
    target = _fixtures() / "python_bugs" / "bugs.py"
    report = CodeSentinelEngine(target).run(mode="scan", use_git_diff=False)
    rule_ids = {f.rule_id for f in report.findings}
    expected = {
        "PY-LOGIC-TRUTHY-OR",
        "PY-BUG-MUTABLE-DEFAULT",
        "PY-BUG-NONE-DEREF",
        "PY-BUG-ZERO-DIV",
        "PY-BUG-UNREACHABLE",
        "PY-LOGIC-DUP-KEY",
        "PY-ERR-BARE-EXCEPT",
        "PY-ERR-SWALLOW-EXCEPT",
        "PY-BUG-RESOURCE-LEAK",
        "PY-BUG-UNAWAITED-CORO",
    }
    missing = expected - rule_ids
    assert not missing, f"Missing expected Python bug rules: {missing}; got {rule_ids}"

    # Verify certainty distinguishes confirmed vs likely issues.
    by_rule = {f.rule_id: f for f in report.findings}
    assert by_rule["PY-BUG-ZERO-DIV"].certainty == Certainty.CONFIRMED
    assert by_rule["PY-BUG-NONE-DEREF"].certainty == Certainty.LIKELY


def test_python_security_fixture_detects_vulns_and_keeps_severity_confidence_distinct() -> None:
    target = _fixtures() / "security_cases" / "vuln.py"
    report = CodeSentinelEngine(target).run(mode="security", use_git_diff=False, security_only=True)
    rule_ids = {f.rule_id for f in report.findings}
    expected = {
        "PY-SEC-SQLI",
        "PY-SEC-EXEC",
        "PY-SEC-PICKLE",
        "PY-SEC-SHELL-TRUE",
        "PY-SEC-TEMP-001",
    }
    missing = expected - rule_ids
    assert not missing, f"Missing expected security rules: {missing}; got {rule_ids}"
    # Weak hash and unsafe yaml may be fulfilled by built-in YAML rules or deduplicated higher-severity Ruff rules.
    assert rule_ids & {"PY-SEC-HASH-001", "RUFF-S324"}
    assert rule_ids & {"PY-SEC-YAML-001", "RUFF-S506"}

    by_rule = {f.rule_id: f for f in report.findings}
    assert by_rule["PY-SEC-SQLI"].severity == Severity.CRITICAL
    hash_finding = by_rule.get("PY-SEC-HASH-001") or by_rule["RUFF-S324"]
    assert hash_finding.confidence == Confidence.MEDIUM
    # Deduplication ensures single entry for eval() and yaml.load() even when Ruff + built-in both detect them.
    assert len([f for f in report.findings if "eval" in f.title.lower()]) == 1
    assert (
        len(
            [f for f in report.findings if "yaml" in f.title.lower() or "S506" in (f.rule_id or "")]
        )
        == 1
    )
