"""Pull request and Git diff summary / risk assessment generator."""

from __future__ import annotations

from pathlib import PurePosixPath

from codesentinel.models.diff import ChangeSet
from codesentinel.models.finding import Category, Finding, PRSummary, Severity

_SENSITIVE_PATH_TOKENS = (
    "auth",
    "login",
    "token",
    "secret",
    "crypt",
    "perm",
    "acl",
    "sql",
    "db",
    "query",
    "payment",
    "billing",
    "security",
    "config",
    "middleware",
)


def _component_name(rel_path: str) -> str:
    parts = PurePosixPath(rel_path).parts
    if len(parts) == 1:
        return "root"
    if parts[0] in {"src", "app", "lib", "packages"} and len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def _is_sensitive_path(rel_path: str) -> bool:
    import re

    tokens = {tok for tok in re.split(r"[/_\-.]+", rel_path.lower()) if tok}
    return bool(tokens & set(_SENSITIVE_PATH_TOKENS))


def build_pr_summary(changeset: ChangeSet, findings: list[Finding]) -> PRSummary:
    """Summarize changed files, components, regression hotspots, and risk level."""
    added = sum(f.lines_added_count for f in changeset.files)
    deleted = sum(f.lines_deleted_count for f in changeset.files)
    languages = sorted({f.language for f in changeset.files if f.language})
    components = sorted({_component_name(f.path) for f in changeset.files})

    regressions: list[str] = []
    sensitive_touched = [f.path for f in changeset.files if _is_sensitive_path(f.path)]
    if sensitive_touched:
        regressions.append(
            f"Sensitive component(s) modified: {', '.join(sensitive_touched[:5])} — verify authorization, validation, and failure paths."
        )
    deleted_files = [f.path for f in changeset.files if f.status == "deleted"]
    if deleted_files:
        regressions.append(
            f"Deleted file(s) ({len(deleted_files)}): verify no remaining imports or external callers break."
        )
    high_or_crit = [f for f in findings if f.severity in {Severity.CRITICAL, Severity.HIGH}]
    sec_findings = [f for f in findings if f.category == Category.SECURITY]
    if sec_findings:
        regressions.append(
            f"{len(sec_findings)} security-related finding(s) detected in changed scope."
        )
    if added + deleted >= 400:
        regressions.append(
            f"Large diff ({added + deleted} changed lines) increases review blind-spot risk."
        )

    if any(f.severity == Severity.CRITICAL for f in findings):
        risk = Severity.CRITICAL
        rationale = "Critical-severity finding(s) require resolution before merge."
    elif any(f.severity == Severity.HIGH for f in findings):
        risk = Severity.HIGH
        rationale = "High-severity finding(s) detected in the changed scope."
    elif sensitive_touched and (added + deleted > 0):
        risk = Severity.MEDIUM
        rationale = "Changes touch security- or data-sensitive module paths."
    elif any(f.severity == Severity.MEDIUM for f in findings) or (added + deleted >= 200):
        risk = Severity.MEDIUM
        rationale = "Moderate finding severity or diff size warrants targeted regression checks."
    elif changeset.files or changeset.untracked_files:
        risk = Severity.LOW
        rationale = "No high-severity findings detected; standard review and tests recommended."
    else:
        risk = Severity.INFORMATIONAL
        rationale = "No tracked Git diff changes detected in the selected scope."

    file_count = len(changeset.files)
    if file_count == 0 and changeset.untracked_files:
        summary = (
            f"No tracked diff changes; {len(changeset.untracked_files)} untracked file(s) present."
        )
    else:
        summary = (
            f"{file_count} file(s) changed (+{added}/-{deleted} lines) across "
            f"{len(components)} component(s) with {len(findings)} finding(s) "
            f"({len(high_or_crit)} high/critical)."
        )

    return PRSummary(
        base_ref=changeset.base_ref,
        head_ref=changeset.head_ref,
        files_changed=file_count,
        lines_added=added,
        lines_deleted=deleted,
        languages=languages,
        affected_components=components,
        change_summary=summary,
        potential_regressions=regressions,
        risk_level=risk,
        risk_rationale=rationale,
    )
