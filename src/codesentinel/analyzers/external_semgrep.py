"""Safe offline-oriented adapter for Semgrep using user-provided local rules."""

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
from codesentinel.utils.fs import extract_snippet, is_within_root
from codesentinel.utils.subprocess_safe import find_system_binary, run_safe_command


def _map_semgrep_severity(value: str) -> Severity:
    upper = value.upper()
    if upper == "ERROR":
        return Severity.HIGH
    if upper == "WARNING":
        return Severity.MEDIUM
    return Severity.LOW


class SemgrepAnalyzer(BaseAnalyzer):
    """Runs Semgrep strictly with --metrics=off and an explicit local config path."""

    name = "semgrep"
    kind = "external"
    supported_languages = frozenset({"python", "javascript", "typescript"})
    install_hint = "pip install semgrep"

    def probe_version(self) -> tuple[bool, str | None]:
        binary = find_system_binary("semgrep")
        if not binary:
            return False, None
        result = run_safe_command([binary, "--version"], cwd=Path.cwd(), timeout_seconds=5)
        if result.returncode == 0 and result.stdout.strip():
            return True, result.stdout.strip().splitlines()[0]
        return True, None

    def analyze(self, context: AnalyzerContext) -> AnalyzerResult:
        binary = find_system_binary("semgrep")
        if not binary:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=False,
                    executed=False,
                    status="missing",
                    message="semgrep is not installed on system PATH.",
                    install_hint=self.install_hint,
                )
            )
        available, version = self.probe_version()
        config_path_raw = context.config.analyzers.semgrep_config
        if not config_path_raw:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=False,
                    status="skipped",
                    version=version,
                    message=(
                        "Skipped semgrep: configure a local analyzers.semgrep_config path "
                        "(remote '--config auto' is disabled for privacy and offline safety)."
                    ),
                    install_hint=self.install_hint,
                )
            )

        config_path = Path(config_path_raw)
        if not config_path.is_absolute():
            config_path = context.repo_root / config_path
        if not config_path.exists() or not is_within_root(config_path, context.repo_root):
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=False,
                    status="skipped",
                    version=version,
                    message=f"Skipped semgrep: local config not found within scope ({config_path_raw}).",
                    install_hint=self.install_hint,
                )
            )

        cmd = [
            binary,
            "scan",
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            "--config",
            str(config_path),
            "--",
            *[f.rel_path for f in context.files],
        ]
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
                    message=result.stderr.strip()
                    or f"semgrep exited with code {result.returncode}",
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
                    message=f"Failed to parse semgrep JSON output: {exc}",
                    install_hint=self.install_hint,
                )
            )

        file_map = {f.abs_path.resolve(): f for f in context.files}
        findings: list[Finding] = []
        for item in payload.get("results", []):
            raw_path = item.get("path")
            if not raw_path:
                continue
            src = file_map.get((context.repo_root / raw_path).resolve())
            if src is None:
                continue
            line_no = int((item.get("start") or {}).get("line") or 1)
            end_line = int((item.get("end") or {}).get("line") or line_no)
            if not is_line_in_scope(src, line_no, diff_only=context.diff_only):
                continue
            extra = item.get("extra") or {}
            check_id = str(item.get("check_id") or "semgrep-rule")
            message = str(extra.get("message") or "Semgrep matched a rule.")
            findings.append(
                Finding(
                    id="CS-SMG-TMP",
                    category=Category.SECURITY,
                    severity=_map_semgrep_severity(str(extra.get("severity") or "WARNING")),
                    confidence=Confidence.MEDIUM,
                    certainty=Certainty.POTENTIAL,
                    title=f"[{check_id}] {message}"[:200],
                    description=message,
                    file=src.rel_path,
                    line=max(1, line_no),
                    end_line=max(1, end_line),
                    evidence=extract_snippet(
                        src.content, line_no, context.config.analysis.context_lines
                    ),
                    recommendation=str(extra.get("fix") or f"Review Semgrep rule {check_id}."),
                    source=self.name,
                    rule_id=f"SEMGREP-{check_id}",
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
                message=f"Scanned {len(context.files)} file(s) with semgrep (offline).",
                install_hint=self.install_hint,
            ),
            findings=findings,
        )
