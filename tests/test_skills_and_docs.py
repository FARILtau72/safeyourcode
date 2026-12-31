"""Tests validating YAML rules, portable skill documents, and required schema fields."""

from __future__ import annotations

from pathlib import Path

from codesentinel.analyzers.rule_engine import default_rules_dir, load_rules_from_dirs


def test_bundled_yaml_rules_load_without_warnings() -> None:
    rules_dir = default_rules_dir()
    assert rules_dir is not None and rules_dir.is_dir()
    loaded, warnings = load_rules_from_dirs([rules_dir])
    assert warnings == []
    assert len(loaded) >= 10


def test_all_skills_contain_required_sections() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    expected_skills = (
        "code-review",
        "bug-detection",
        "security-review",
        "regression-testing",
        "pull-request-analysis",
        "quality-report",
    )
    required_headings = (
        "## 1. Purpose",
        "## 2. Input Expectations",
        "## 3. Analysis Workflow",
        "## 4. Output Format",
        "## 5. Safety Restrictions",
        "## 6. Example Usage",
    )
    for skill in expected_skills:
        path = repo_root / "skills" / skill / "SKILL.md"
        assert path.is_file(), f"Missing skill file: {path}"
        text = path.read_text(encoding="utf-8")
        assert text.startswith("---\n"), f"Skill missing YAML frontmatter: {skill}"
        for heading in required_headings:
            assert heading in text, f"Skill {skill} missing section: {heading}"
