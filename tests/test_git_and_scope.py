"""Tests for Git integration, diff scoping, ref safety, and invalid repositories."""

from __future__ import annotations

from pathlib import Path

import pytest

from codesentinel.core.engine import CodeSentinelEngine
from codesentinel.utils.fs import is_within_root, read_text_safe
from codesentinel.utils.git import GitError, GitRepository, parse_unified_diff
from conftest import git


def test_invalid_git_repository_raises_git_error(tmp_path: Path) -> None:
    plain_dir = tmp_path / "not_a_repo"
    plain_dir.mkdir()
    with pytest.raises(GitError):
        GitRepository(plain_dir)


def test_ref_injection_rejected(init_git_repo) -> None:
    repo = init_git_repo({"app.py": "x = 1\n"})
    git_repo = GitRepository(repo)
    with pytest.raises(GitError):
        git_repo.get_changeset(base_ref="--exec=malicious")
    with pytest.raises(GitError):
        git_repo.get_changeset(base_ref="main;rm -rf /")


def test_parse_unified_diff_tracks_added_lines_and_renames() -> None:
    sample = """\
diff --git a/old.py b/new.py
similarity index 90%
rename from old.py
rename to new.py
--- a/old.py
+++ b/new.py
@@ -1,2 +1,3 @@
 def greet():
-    return "hi"
+    value = "hello"
+    return value
"""
    files = parse_unified_diff(sample)
    assert len(files) == 1
    assert files[0].status == "renamed"
    assert files[0].path == "new.py"
    assert files[0].old_path == "old.py"
    assert files[0].added_lines == {2, 3}
    assert files[0].lines_added_count == 2
    assert files[0].lines_deleted_count == 1


def test_diff_only_mode_reports_only_changed_lines(init_git_repo) -> None:
    repo = init_git_repo(
        {
            "app.py": (
                "def old_bug(x: int) -> float:\n"
                "    return x / 0\n"
                "\n"
                "def stable() -> int:\n"
                "    return 1\n"
            )
        }
    )
    # Modify only lines below the pre-existing bug to add a new issue.
    (repo / "app.py").write_text(
        "def old_bug(x: int) -> float:\n"
        "    return x / 0\n"
        "\n"
        "def stable() -> int:\n"
        "    return 1\n"
        "\n"
        "def new_issue(expr: str):\n"
        "    return eval(expr)\n",
        encoding="utf-8",
    )

    engine = CodeSentinelEngine(repo)
    diff_report = engine.run(mode="review", use_git_diff=True, diff_only=True)
    diff_rules = {f.rule_id for f in diff_report.findings}
    assert "PY-SEC-EXEC" in diff_rules
    assert "PY-BUG-ZERO-DIV" not in diff_rules

    full_report = engine.run(mode="review", use_git_diff=True, diff_only=False)
    full_rules = {f.rule_id for f in full_report.findings}
    assert "PY-SEC-EXEC" in full_rules
    assert "PY-BUG-ZERO-DIV" in full_rules


def test_branch_comparison_and_staged_changes(init_git_repo) -> None:
    repo = init_git_repo({"app.js": "export const ok = 1;\n"})
    git(repo, "checkout", "-b", "feature/xss")
    (repo / "app.js").write_text(
        "export function render(el, raw) {\n  el.innerHTML = raw;\n}\n",
        encoding="utf-8",
    )
    git(repo, "add", "app.js")

    staged_report = CodeSentinelEngine(repo).run(mode="review", use_git_diff=True, staged_only=True)
    assert any(f.rule_id == "JS-SEC-XSS-DOM" for f in staged_report.findings)

    git(repo, "commit", "-m", "Add render")
    pr_report = CodeSentinelEngine(repo).run(
        mode="explain_pr",
        use_git_diff=True,
        base_ref="main",
        include_pr_summary=True,
    )
    assert pr_report.pr_summary is not None
    assert pr_report.pr_summary.files_changed == 1
    assert any(f.rule_id == "JS-SEC-XSS-DOM" for f in pr_report.findings)


def test_symlink_escape_is_blocked(tmp_path: Path) -> None:
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP SECRET", encoding="utf-8")
    root = tmp_path / "repo"
    root.mkdir()
    link = root / "leak.py"
    link.symlink_to(outside)

    assert not is_within_root(link, root)
    content, reason = read_text_safe(link, root=root)
    assert content is None
    assert reason == "outside_repository_scope"
