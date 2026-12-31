"""Ground-truth benchmark measuring TP, FP, FN, precision, and recall on labeled fixtures."""

from __future__ import annotations

from pathlib import Path

from codesentinel.core.engine import CodeSentinelEngine


def test_ground_truth_precision_and_recall() -> None:
    fixtures = Path(__file__).parent / "fixtures"

    expected_by_file: dict[str, set[str]] = {
        "clean_repo/service.py": set(),
        "clean_repo/greet.ts": set(),
        "python_bugs/bugs.py": {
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
        },
        "security_cases/vuln.py": {
            "PY-SEC-SQLI",
            "PY-SEC-EXEC",
            "PY-SEC-PICKLE",
            "PY-SEC-YAML-001",
            "PY-SEC-SHELL-TRUE",
            "PY-SEC-HASH-001",
            "PY-SEC-TEMP-001",
        },
        "js_ts_cases/issues.ts": {
            "JS-SEC-EVAL",
            "JS-SEC-XSS-DOM",
            "JS-SEC-SQLI",
            "JS-LOGIC-ASSIGN-COND",
            "JS-LOGIC-SELF-COMPARE",
            "JS-ERR-EMPTY-CATCH",
            "JS-BUG-ASYNC-FOREACH",
            "TS-MAINT-TSIGNORE-001",
            "TS-BUG-ANY-CAST-001",
        },
    }

    true_positives = 0
    false_positives = 0
    false_negatives = 0

    from codesentinel.models.config import CodeSentinelConfig

    cfg = CodeSentinelConfig()
    cfg.analyzers.ruff = False
    cfg.analyzers.bandit = False
    cfg.analyzers.eslint = False
    cfg.analyzers.tsc = False
    cfg.analyzers.semgrep = False

    for rel, expected in expected_by_file.items():
        report = CodeSentinelEngine(fixtures / rel, config_override=cfg).run(
            mode="scan", use_git_diff=False
        )
        detected = {f.rule_id for f in report.findings if f.rule_id}
        true_positives += len(detected & expected)
        false_positives += len(detected - expected)
        false_negatives += len(expected - detected)

    precision = (
        true_positives / (true_positives + false_positives)
        if (true_positives + false_positives)
        else 0.0
    )
    recall = (
        true_positives / (true_positives + false_negatives)
        if (true_positives + false_negatives)
        else 0.0
    )

    assert true_positives == 26, f"Expected 26 TP, got {true_positives}"
    assert false_positives == 0, f"Unexpected FP count: {false_positives}"
    assert false_negatives == 0, f"Unexpected FN count: {false_negatives}"
    assert precision == 1.0
    assert recall == 1.0
