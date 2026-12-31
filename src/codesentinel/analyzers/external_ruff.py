"""Safe read-only adapter for the Ruff Python linter/static analyzer."""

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


def _map_ruff_code(code: str) -> tuple[Category, Severity, Confidence, Certainty]:
    if code.startswith(("S", "B")):
        if code.startswith("S"):
            return Category.SECURITY, Severity.HIGH, Confidence.MEDIUM, Certainty.LIKELY
        return Category.BUG, Severity.MEDIUM, Confidence.HIGH, Certainty.LIKELY
    if code.startswith("F"):
        return Category.BUG, Severity.HIGH, Confidence.HIGH, Certainty.CONFIRMED
    if code.startswith("E"):
        return Category.STYLE, Severity.LOW, Confidence.HIGH, Certainty.CONFIRMED
    return Category.MAINTAINABILITY, Severity.LOW, Confidence.MEDIUM, Certainty.INFORMATIONAL


class RuffAnalyzer(BaseAnalyzer):
    """Runs `ruff check --output-format json --no-fix` when installed on system PATH."""

    name = "ruff"
    kind = "external"
    supported_languages = frozenset({"python"})
    install_hint = "pip install ruff"

    def probe_version(self) -> tuple[bool, str | None]:
        binary = find_system_binary("ruff")
        if not binary:
            return False, None
        result = run_safe_command([binary, "--version"], cwd=Path.cwd(), timeout_seconds=5)
        if result.returncode == 0 and result.stdout.strip():
            return True, result.stdout.strip().splitlines()[0]
        return True, None

    def analyze(self, context: AnalyzerContext) -> AnalyzerResult:
        py_files = [f for f in context.files if f.language == "python"]
        if not py_files:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=bool(find_system_binary("ruff")),
                    executed=False,
                    status="skipped",
                    message="No Python files in scope.",
                    install_hint=self.install_hint,
                )
            )

        binary = find_system_binary("ruff")
        if not binary:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=False,
                    executed=False,
                    status="missing",
                    message="ruff is not installed on system PATH.",
                    install_hint=self.install_hint,
                )
            )

        available, version = self.probe_version()
        cmd = [
            binary,
            "check",
            "--output-format",
            "json",
            "--no-fix",
            "--select",
            "F,B,S,E9",
        ]
        if not context.config.analyzers.allow_repo_config:
            cmd.append("--isolated")
        cmd.append("--")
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

        # Ruff exits 0 (clean) or 1 (findings found). Other codes indicate errors.
        if result.returncode not in (0, 1):
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=True,
                    status="error",
                    version=version,
                    message=result.stderr.strip() or f"ruff exited with code {result.returncode}",
                    install_hint=self.install_hint,
                )
            )

        try:
            payload = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=True,
                    status="error",
                    version=version,
                    message=f"Failed to parse ruff JSON output: {exc}",
                    install_hint=self.install_hint,
                )
            )

        file_map = {f.abs_path.resolve(): f for f in py_files}
        findings: list[Finding] = []
        for item in payload:
            code = str(item.get("code") or "RUFF")
            # Skip assert-warning noise inside test files.
            filename_raw = item.get("filename")
            if not filename_raw:
                continue
            resolved = Path(filename_raw).resolve()
            src = file_map.get(resolved)
            if src is None:
                continue
            if code == "S101" and (
                "tests/" in src.rel_path or Path(src.rel_path).name.startswith("test_")
            ):
                continue
            line_no = int((item.get("location") or {}).get("row") or 1)
            end_line = int((item.get("end_location") or {}).get("row") or line_no)
            if not is_line_in_scope(src, line_no, diff_only=context.diff_only):
                continue
            category, severity, confidence, certainty = _map_ruff_code(code)
            message = str(item.get("message") or "Ruff reported an issue.")
            url = item.get("url")
            findings.append(
                Finding(
                    id="CS-RUF-TMP",
                    category=category,
                    severity=severity,
                    confidence=confidence,
                    certainty=certainty,
                    title=f"[{code}] {message}"[:200],
                    description=message,
                    file=src.rel_path,
                    line=max(1, line_no),
                    end_line=max(1, end_line),
                    evidence=extract_snippet(
                        src.content, line_no, context.config.analysis.context_lines
                    ),
                    recommendation=f"Resolve Ruff rule {code} (see reference link if available).",
                    source=self.name,
                    rule_id=f"RUFF-{code}",
                    references=[str(url)] if url else [],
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
                message=f"Checked {len(py_files)} Python file(s) with ruff.",
                install_hint=self.install_hint,
            ),
            findings=findings,
        )
