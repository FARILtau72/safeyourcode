"""Safe read-only adapter for ESLint without executing untrusted repo configs."""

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


class EslintAnalyzer(BaseAnalyzer):
    """Runs system ESLint in safe read-only mode (no repo config execution by default)."""

    name = "eslint"
    kind = "external"
    supported_languages = frozenset({"javascript", "typescript"})
    install_hint = "npm install -g eslint"

    def probe_version(self) -> tuple[bool, str | None]:
        binary = find_system_binary("eslint")
        if not binary:
            return False, None
        result = run_safe_command([binary, "--version"], cwd=Path.cwd(), timeout_seconds=5)
        if result.returncode == 0 and result.stdout.strip():
            return True, result.stdout.strip().splitlines()[0]
        return True, None

    def _supports_no_config_lookup(self, binary: str) -> bool:
        result = run_safe_command([binary, "--help"], cwd=Path.cwd(), timeout_seconds=5)
        return "--no-config-lookup" in result.stdout

    def analyze(self, context: AnalyzerContext) -> AnalyzerResult:
        js_files = [f for f in context.files if f.language in self.supported_languages]
        binary = find_system_binary("eslint")
        if not js_files:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=bool(binary),
                    executed=False,
                    status="skipped",
                    message="No JavaScript/TypeScript files in scope.",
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
                    message="eslint is not installed on system PATH.",
                    install_hint=self.install_hint,
                )
            )

        available, version = self.probe_version()
        allow_repo_config = context.config.analyzers.allow_repo_config
        if not allow_repo_config:
            # ESLint flat/legacy config files execute arbitrary JS from the repository.
            # Without explicit opt-in, run with --no-config-lookup and minimal safe rules
            # (or skip transparently if unsupported by the installed ESLint version).
            if not self._supports_no_config_lookup(binary):
                return AnalyzerResult(
                    status=ToolStatus(
                        name=self.name,
                        kind="external",
                        available=available,
                        executed=False,
                        status="skipped",
                        version=version,
                        message=(
                            "Skipped eslint: installed version lacks --no-config-lookup, and "
                            "repo config execution is disabled in safe mode (set allow_repo_config: true to opt in)."
                        ),
                        install_hint=self.install_hint,
                    )
                )

            cmd = [
                binary,
                "--no-config-lookup",
                "--format",
                "json",
                "--rule",
                "no-eval: error",
                "--rule",
                "no-implied-eval: error",
                "--rule",
                "no-unreachable: error",
                "--rule",
                "no-cond-assign: error",
                "--rule",
                "no-empty: warn",
                "--rule",
                "no-self-compare: error",
                "--",
            ]
        else:
            cmd = [binary, "--format", "json", "--"]

        # Note: without TypeScript parser configured, only feed JS files to --no-config-lookup ESLint.
        target_files = (
            [f for f in js_files if f.language == "javascript"]
            if not allow_repo_config
            else js_files
        )
        if not target_files:
            return AnalyzerResult(
                status=ToolStatus(
                    name=self.name,
                    kind="external",
                    available=available,
                    executed=False,
                    status="skipped",
                    version=version,
                    message=(
                        "Skipped eslint for TypeScript files in safe mode (--no-config-lookup "
                        "has no TS parser). Built-in JS/TS analyzer still checked them."
                    ),
                    install_hint=self.install_hint,
                )
            )

        cmd.extend(f.rel_path for f in target_files)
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
                    message=result.stderr.strip() or f"eslint exited with code {result.returncode}",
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
                    message=f"Failed to parse eslint JSON output: {exc}",
                    install_hint=self.install_hint,
                )
            )

        file_map = {f.abs_path.resolve(): f for f in target_files}
        findings: list[Finding] = []
        for entry in payload:
            raw_path = entry.get("filePath")
            if not raw_path:
                continue
            src = file_map.get(Path(raw_path).resolve())
            if src is None:
                continue
            for msg in entry.get("messages", []):
                line_no = int(msg.get("line") or 1)
                if not is_line_in_scope(src, line_no, diff_only=context.diff_only):
                    continue
                rule_id = str(msg.get("ruleId") or "parse-error")
                sev = Severity.HIGH if msg.get("severity") == 2 else Severity.MEDIUM
                cat = Category.SECURITY if "eval" in rule_id else Category.BUG
                text = str(msg.get("message") or "ESLint reported an issue.")
                findings.append(
                    Finding(
                        id="CS-ESL-TMP",
                        category=cat,
                        severity=sev,
                        confidence=Confidence.HIGH,
                        certainty=Certainty.CONFIRMED
                        if rule_id != "parse-error"
                        else Certainty.LIKELY,
                        title=f"[{rule_id}] {text}"[:200],
                        description=text,
                        file=src.rel_path,
                        line=max(1, line_no),
                        evidence=extract_snippet(
                            src.content, line_no, context.config.analysis.context_lines
                        ),
                        recommendation=f"Resolve ESLint rule '{rule_id}'.",
                        source=self.name,
                        rule_id=f"ESLINT-{rule_id}",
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
                message=f"Checked {len(target_files)} JS file(s) with eslint ({'isolated' if not allow_repo_config else 'repo config'}).",
                install_hint=self.install_hint,
            ),
            findings=findings,
        )
