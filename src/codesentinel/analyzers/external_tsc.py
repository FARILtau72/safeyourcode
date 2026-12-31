"""Safe read-only adapter for the TypeScript compiler (`tsc --noEmit`)."""

from __future__ import annotations

import re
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

_TSC_LINE_RE = re.compile(r"^(.+?)\((\d+),(\d+)\):\s+(error|warning)\s+(TS\d+):\s+(.+)$")


class TypeScriptCompilerAnalyzer(BaseAnalyzer):
    """Runs system `tsc --noEmit --pretty false` when tsconfig.json is present."""

    name = "tsc"
    kind = "external"
    supported_languages = frozenset({"typescript"})
    install_hint = "npm install -g typescript"

    def probe_version(self) -> tuple[bool, str | None]:
        binary = find_system_binary("tsc")
        if not binary:
            return False, None
        result = run_safe_command([binary, "--version"], cwd=Path.cwd(), timeout_seconds=5)
        if result.returncode == 0 and result.stdout.strip():
            return True, result.stdout.strip().splitlines()[0]
        return True, None

    def analyze(self, context: AnalyzerContext) -> AnalyzerResult:
        ts_files = [f for f in context.files if f.language == "typescript"]
        binary = find_system_binary("tsc")
        if not ts_files:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=bool(binary),
                    executed=False,
                    status="skipped",
                    message="No TypeScript files in scope.",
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
                    message="tsc is not installed on system PATH.",
                    install_hint=self.install_hint,
                )
            )

        available, version = self.probe_version()
        tsconfig = context.repo_root / "tsconfig.json"
        if tsconfig.is_file() and context.config.analyzers.allow_repo_config:
            cmd = [binary, "--noEmit", "--pretty", "false", "-p", str(tsconfig)]
        elif tsconfig.is_file() and not context.config.analyzers.allow_repo_config:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=False,
                    status="skipped",
                    version=version,
                    message=(
                        "Skipped tsc using repo tsconfig.json in safe mode (plugins could execute). "
                        "Set allow_repo_config: true to enable project-wide tsc checking."
                    ),
                    install_hint=self.install_hint,
                )
            )
        else:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=False,
                    status="skipped",
                    version=version,
                    message="No tsconfig.json found at repository root; skipped tsc.",
                    install_hint=self.install_hint,
                )
            )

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

        if result.returncode not in (0, 2):
            detail = (result.stderr.strip() or result.stdout.strip())[:400]
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=True,
                    status="error",
                    version=version,
                    message=detail or f"tsc exited with code {result.returncode}",
                    install_hint=self.install_hint,
                )
            )

        file_map = {f.abs_path.resolve(): f for f in ts_files}
        findings: list[Finding] = []
        matched_any_diag = False
        for line in (result.stdout + "\n" + result.stderr).splitlines():
            match = _TSC_LINE_RE.match(line.strip())
            if not match:
                continue
            matched_any_diag = True
            raw_path, row_s, _col_s, level, code, message = match.groups()
            src = file_map.get((context.repo_root / raw_path).resolve())
            if src is None:
                continue
            line_no = int(row_s)
            if not is_line_in_scope(src, line_no, diff_only=context.diff_only):
                continue
            findings.append(
                Finding(
                    id="CS-TSC-TMP",
                    category=Category.BUG,
                    severity=Severity.HIGH if level == "error" else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    certainty=Certainty.CONFIRMED,
                    title=f"[{code}] {message}"[:200],
                    description=message,
                    file=src.rel_path,
                    line=max(1, line_no),
                    evidence=extract_snippet(
                        src.content, line_no, context.config.analysis.context_lines
                    ),
                    recommendation=f"Fix TypeScript diagnostic {code}.",
                    source=self.name,
                    rule_id=f"TSC-{code}",
                )
            )

        if result.returncode == 2 and not matched_any_diag:
            detail = (result.stderr.strip() or result.stdout.strip())[:400]
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=True,
                    status="error",
                    version=version,
                    message=detail
                    or "tsc exited with code 2 and produced no parseable diagnostics.",
                    install_hint=self.install_hint,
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
                message=f"Type-checked {len(ts_files)} TypeScript file(s) with tsc --noEmit.",
                install_hint=self.install_hint,
            ),
            findings=findings,
        )
