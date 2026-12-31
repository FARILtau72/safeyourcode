"""Safe read-only adapter for the Bandit Python security analyzer."""

from __future__ import annotations

import json
from pathlib import Path

from codesentinel.analyzers.base import (
    AnalyzerContext,
    AnalyzerResult,
    BaseAnalyzer,
    is_line_in_scope,
)
from codesentinel.models.finding import (
    Category,
    Certainty,
    Confidence,
    Finding,
    Severity,
    ToolStatus,
)
from codesentinel.utils.fs import extract_snippet
from codesentinel.utils.subprocess_safe import find_system_binary, run_safe_command


def _map_severity(value: str) -> Severity:
    mapping = {
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }
    return mapping.get(value.upper(), Severity.LOW)


def _map_confidence(value: str) -> Confidence:
    mapping = {
        "HIGH": Confidence.HIGH,
        "MEDIUM": Confidence.MEDIUM,
        "LOW": Confidence.LOW,
    }
    return mapping.get(value.upper(), Confidence.LOW)


class BanditAnalyzer(BaseAnalyzer):
    """Runs `bandit -f json -q` when installed on system PATH."""

    name = "bandit"
    kind = "external"
    supported_languages = frozenset({"python"})
    install_hint = "pip install bandit"

    def probe_version(self) -> tuple[bool, str | None]:
        binary = find_system_binary("bandit")
        if not binary:
            return False, None
        result = run_safe_command([binary, "--version"], cwd=Path.cwd(), timeout_seconds=5)
        if result.returncode == 0 and result.stdout.strip():
            return True, result.stdout.strip().splitlines()[0]
        return True, None

    def analyze(self, context: AnalyzerContext) -> AnalyzerResult:
        py_files = [f for f in context.files if f.language == "python"]
        binary = find_system_binary("bandit")
        if not py_files:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=bool(binary),
                    executed=False,
                    status="skipped",
                    message="No Python files in scope.",
                    install_hint=self.install_hint,
                )
            )
        if not binary:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=False,
                    executed=False,
                    status="missing",
                    message="bandit is not installed on system PATH.",
                    install_hint=self.install_hint,
                )
            )

        available, version = self.probe_version()
        cmd = [binary, "-f", "json", "-q", "--"]
        cmd.extend(f.rel_path for f in py_files)
        result = run_safe_command(
            cmd,
            cwd=context.repo_root,
            timeout_seconds=context.config.analyzers.timeout_seconds,
        )
        if result.error:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=False,
                    status="error",
                    version=version,
                    message=result.error,
                    install_hint=self.install_hint,
                )
            )
        if result.returncode not in (0, 1):
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=True,
                    status="error",
                    version=version,
                    message=result.stderr.strip() or f"bandit exited with code {result.returncode}",
                    install_hint=self.install_hint,
                )
            )

        try:
            payload = json.loads(result.stdout or "{}")
        except json.JSONDecodeError as exc:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=True,
                    status="error",
                    version=version,
                    message=f"Failed to parse bandit JSON output: {exc}",
                    install_hint=self.install_hint,
                )
            )

        file_map = {f.abs_path.resolve(): f for f in py_files}
        findings: list[Finding] = []
        for item in payload.get("results", []):
            filename_raw = item.get("filename")
            if not filename_raw:
                continue
            src = file_map.get((context.repo_root / filename_raw).resolve())
            if src is None:
                continue
            line_no = int(item.get("line_number") or 1)
            if not is_line_in_scope(src, line_no, diff_only=context.diff_only):
                continue
            test_id = str(item.get("test_id") or "B000")
            issue_text = str(item.get("issue_text") or "Bandit reported a security issue.")
            more_info = item.get("more_info")
            conf = _map_confidence(str(item.get("issue_confidence") or "LOW"))
            findings.append(
                Finding(
                    id="CS-BND-TMP",
                    category=Category.SECURITY,
                    severity=_map_severity(str(item.get("issue_severity") or "LOW")),
                    confidence=conf,
                    certainty=Certainty.LIKELY if conf == Confidence.HIGH else Certainty.POTENTIAL,
                    title=f"[{test_id}] {issue_text}"[:200],
                    description=issue_text,
                    file=src.rel_path,
                    line=max(1, line_no),
                    evidence=extract_snippet(
                        src.content, line_no, context.config.analysis.context_lines
                    ),
                    recommendation=f"Review Bandit check {test_id} and remediate unsafe usage.",
                    source=self.name,
                    rule_id=f"BANDIT-{test_id}",
                    references=[str(more_info)] if more_info else [],
                )
            )

        return AnalyzerResult(
            status=ToolStatus(
                name=self.name,
                kind="external",
                available=available,
                executed=True,
                status="completed",
                version=version,
                findings_count=len(findings),
                message=f"Scanned {len(py_files)} Python file(s) with bandit.",
                install_hint=self.install_hint,
            ),
            findings=findings,
        )
