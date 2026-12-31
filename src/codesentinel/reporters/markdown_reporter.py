"""Markdown reporter optimized for terminal reading and pull request reviews."""

from __future__ import annotations

from codesentinel.models.finding import QualityReport
from codesentinel.utils.redaction import redact_secrets

_SEVERITY_LABELS = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
}


def _code_fence(text: str) -> str:
    """Return a backtick fence strictly longer than any backtick run inside text."""
    max_run = 0
    current = 0
    for ch in text:
        if ch == "`":
            current += 1
            if current > max_run:
                max_run = current
        else:
            current = 0
    return "`" * max(3, max_run + 1)


def _escape_table_cell(text: str) -> str:
    return text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("|", "\\|")


class MarkdownReporter:
    """Renders QualityReport objects as concise, actionable Markdown."""

    format_name = "markdown"

    def render(self, report: QualityReport, *, include_tool_status: bool = True) -> str:
        lines: list[str] = [
            f"# CodeSentinel Quality Report (`{report.mode}`)",
            "",
            f"- **Version:** {report.version}",
            f"- **Scope:** `{report.scope}`",
            f"- **Files analyzed:** {len(report.files_analyzed)}",
            f"- **Summary:** {report.summary}",
        ]
        if report.ai_disclosure:
            lines.append(f"- **AI disclosure:** {report.ai_disclosure}")
        lines.append("")

        if report.pr_summary is not None:
            pr = report.pr_summary
            lines.extend(
                [
                    "## Pull Request Summary",
                    "",
                    f"- **Ref range:** `{pr.base_ref or 'N/A'}` -> `{pr.head_ref or 'N/A'}`",
                    f"- **Diff stats:** {pr.files_changed} file(s), +{pr.lines_added}/-{pr.lines_deleted} lines",
                    f"- **Risk level:** **{_SEVERITY_LABELS.get(pr.risk_level.value, pr.risk_level.value.upper())}** — {pr.risk_rationale}",
                    f"- **Affected components:** {', '.join(f'`{c}`' for c in pr.affected_components) or 'none'}",
                ]
            )
            if pr.languages:
                lines.append(f"- **Languages:** {', '.join(pr.languages)}")
            if pr.potential_regressions:
                lines.append("")
                lines.append("### Potential Regressions")
                for item in pr.potential_regressions:
                    lines.append(f"- {item}")
            lines.append("")

        lines.append("## Findings")
        lines.append("")
        if not report.findings:
            lines.append("No issues were reported by the executed analyzers for the scoped files.")
            lines.append("")
        else:
            lines.extend(
                [
                    "| ID | Severity | Confidence | Certainty | Category | Location | Title |",
                    "|---|---|---|---|---|---|---|",
                ]
            )
            for f in report.findings:
                sev = _SEVERITY_LABELS.get(f.severity.value, f.severity.value.upper())
                loc = f"`{f.file}:{f.line}`"
                safe_title = _escape_table_cell(f.title)
                lines.append(
                    f"| `{f.id}` | {sev} | {f.confidence.value} | {f.certainty.value} | {f.category.value} | {loc} | {safe_title} |"
                )
            lines.append("")

            for f in report.findings:
                sev = _SEVERITY_LABELS.get(f.severity.value, f.severity.value.upper())
                fence = _code_fence(f.evidence)
                lines.extend(
                    [
                        f"### {f.id}: {f.title}",
                        "",
                        f"- **Severity:** {sev} | **Confidence:** {f.confidence.value} | **Certainty:** {f.certainty.value} | **Category:** {f.category.value}",
                        f"- **Location:** `{f.file}:{f.line}` (source: `{f.source}`{f', rule: `{f.rule_id}`' if f.rule_id else ''})",
                        f"- **Why it matters:** {f.description}",
                        f"- **Recommendation:** {f.recommendation}",
                    ]
                )
                if f.references:
                    lines.append(f"- **References:** {', '.join(f.references)}")
                lines.extend(
                    [
                        "",
                        f"{fence}text",
                        f.evidence,
                        fence,
                        "",
                    ]
                )

        if report.test_plan is not None:
            tp = report.test_plan
            lines.extend(["## Regression Test Plan", ""])
            if tp.affected_existing_tests:
                lines.append("### Existing Tests Potentially Affected")
                for t in tp.affected_existing_tests:
                    lines.append(f"- `{t}`")
                lines.append("")
            if tp.uncovered_files:
                lines.append("### Changed Files Without Matching Test File")
                for u in tp.uncovered_files:
                    lines.append(f"- `{u}`")
                lines.append("")
            if tp.scenarios:
                lines.append("### Recommended Scenarios")
                for sc in tp.scenarios:
                    lines.append(
                        f"- **{sc.id}** (`{sc.priority.value}`, `{sc.category}`) — **{sc.title}** (`{sc.target_file}`): {sc.rationale}"
                    )
                    for assertion in sc.suggested_assertions:
                        lines.append(f"  - {assertion}")
                lines.append("")
            if tp.notes:
                for note in tp.notes:
                    lines.append(f"> {note}")
                lines.append("")

        if include_tool_status and report.tools:
            lines.extend(
                [
                    "## Analyzer Status",
                    "",
                    "| Tool | Kind | Status | Executed | Findings | Notes |",
                    "|---|---|---|---|---|---|",
                ]
            )
            for t in report.tools:
                note = _escape_table_cell(t.message)
                if t.status == "missing" and t.install_hint:
                    note = f"{note} (`{t.install_hint}`)"
                lines.append(
                    f"| `{t.name}` | {t.kind} | {t.status} | {'yes' if t.executed else 'no'} | {t.findings_count} | {note} |"
                )
            lines.append("")

        if report.warnings:
            lines.extend(["## Warnings", ""])
            for w in report.warnings:
                lines.append(f"- {w}")
            lines.append("")

        if report.limitations:
            lines.extend(["## Transparent Limitations", ""])
            for lim in report.limitations:
                lines.append(f"- {lim}")
            lines.append("")

        return redact_secrets("\n".join(lines).rstrip() + "\n")
