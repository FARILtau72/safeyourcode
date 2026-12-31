"""Regression test planning based on changed files and review findings.

Read-only: never executes repository tests or modifies production source files.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath

from codesentinel.models.finding import Category, Finding, Severity, TestPlan, TestScenario

_TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "spec"})


def _is_test_file(rel_path: str) -> bool:
    p = PurePosixPath(rel_path)
    if any(part in _TEST_DIR_NAMES for part in p.parts):
        return True
    name = p.name.lower()
    return name.startswith("test_") or name.endswith(
        ("_test.py", ".test.js", ".spec.js", ".test.ts", ".spec.ts", ".test.tsx", ".spec.tsx")
    )


def _candidate_test_names(stem: str) -> frozenset[str]:
    return frozenset(
        {
            f"test_{stem}",
            f"{stem}_test",
            f"{stem}.test",
            f"{stem}.spec",
        }
    )


def _find_candidate_tests(repo_root: Path, target_rel: str) -> list[str]:
    """Match a source file stem against existing test filenames using exact naming conventions."""
    import os

    from codesentinel.utils.fs import ALWAYS_EXCLUDED_DIRS

    if _is_test_file(target_rel):
        return [target_rel]
    stem = PurePosixPath(target_rel).stem.lower()
    if not stem or stem == "__init__":
        return []
    wanted = _candidate_test_names(stem)
    matches: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in ALWAYS_EXCLUDED_DIRS]
        current_dir = Path(dirpath)
        for filename in sorted(filenames):
            candidate = current_dir / filename
            try:
                rel = candidate.relative_to(repo_root).as_posix()
            except ValueError:
                continue
            if not _is_test_file(rel):
                continue
            cname = candidate.stem.lower()
            if cname in wanted or cname.startswith((f"test_{stem}_", f"{stem}_test_")):
                matches.append(rel)
    return sorted(set(matches))[:5]


def _edge_cases_for_finding(finding: Finding) -> list[str]:
    title_l = finding.title.lower()
    if "sql" in title_l:
        return [
            "Input containing quotes/SQL metacharacters (e.g., `' OR '1'='1`) must be treated strictly as literal data.",
            "Empty and oversized parameter values return expected validation errors.",
        ]
    if "none" in title_l or "null" in title_l:
        return [
            "Explicit None/null and missing-key inputs should raise a handled error or return a safe fallback.",
        ]
    if "zero" in title_l or "division" in title_l:
        return ["Zero and negative boundary inputs must be tested explicitly."]
    if "mutable default" in title_l:
        return ["Calling the function twice without arguments must not leak state between calls."]
    if "eval" in title_l or "exec" in title_l or "shell" in title_l or "command" in title_l:
        return ["Crafted shell/code metacharacters must never execute outside intended arguments."]
    if "async" in title_l or "coroutine" in title_l:
        return ["Verify awaited side effects actually complete and rejected promises are surfaced."]
    if finding.category == Category.ERROR_HANDLING:
        return [
            "Simulate downstream exception and assert it is logged, handled, or re-raised appropriately."
        ]
    return [f"Add a focused test exercising the code path around {finding.file}:{finding.line}."]


def build_test_plan(
    repo_root: Path,
    analyzed_files: list[str],
    findings: list[Finding],
) -> TestPlan:
    """Produce a prioritized, read-only regression test plan."""
    affected_tests: set[str] = set()
    uncovered_files: list[str] = []
    edge_cases: list[str] = []
    scenarios: list[TestScenario] = []

    prod_files = [f for f in analyzed_files if not _is_test_file(f)]
    for rel in prod_files:
        matched = _find_candidate_tests(repo_root, rel)
        if matched:
            affected_tests.update(matched)
        else:
            uncovered_files.append(rel)

    for idx, finding in enumerate(findings[:15], start=1):
        cases = _edge_cases_for_finding(finding)
        edge_cases.extend(cases)
        cat = "security" if finding.category == Category.SECURITY else "regression"
        scenarios.append(
            TestScenario(
                id=f"TP-{idx:03d}",
                target_file=finding.file,
                priority=finding.severity,
                category=cat,
                title=f"Verify fix for {finding.id}: {finding.title}"[:160],
                rationale=f"Guards against {finding.category.value} risk at {finding.file}:{finding.line}.",
                suggested_assertions=cases,
            )
        )

    for idx, rel in enumerate(uncovered_files[:10], start=len(scenarios) + 1):
        scenarios.append(
            TestScenario(
                id=f"TP-{idx:03d}",
                target_file=rel,
                priority=Severity.MEDIUM,
                category="unit",
                title=f"Add baseline unit tests for {rel}",
                rationale="No matching existing test file was discovered for this changed module.",
                suggested_assertions=[
                    "Cover primary happy-path behavior.",
                    "Cover empty/null/boundary inputs and expected error responses.",
                ],
            )
        )

    unique_edges = list(dict.fromkeys(edge_cases))[:20]
    notes = [
        "Tests were NOT executed automatically by CodeSentinel (read-only safety mode).",
        "Review and run relevant test suites manually after validating repository trust.",
    ]
    return TestPlan(
        affected_existing_tests=sorted(affected_tests),
        uncovered_files=sorted(uncovered_files),
        edge_cases=unique_edges,
        scenarios=scenarios,
        notes=notes,
    )
