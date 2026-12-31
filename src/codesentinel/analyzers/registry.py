"""Analyzer registry and external tool discovery."""

from __future__ import annotations

from pathlib import Path

from codesentinel.analyzers.base import AnalyzerContext, AnalyzerResult, BaseAnalyzer
from codesentinel.analyzers.external_bandit import BanditAnalyzer
from codesentinel.analyzers.external_eslint import EslintAnalyzer
from codesentinel.analyzers.external_ruff import RuffAnalyzer
from codesentinel.analyzers.external_semgrep import SemgrepAnalyzer
from codesentinel.analyzers.external_tsc import TypeScriptCompilerAnalyzer
from codesentinel.analyzers.js_ts_builtin import JsTsBuiltinAnalyzer
from codesentinel.analyzers.python_ast import PythonASTAnalyzer
from codesentinel.analyzers.rule_engine import YamlRuleAnalyzer
from codesentinel.analyzers.secret_scanner import SecretScannerAnalyzer
from codesentinel.models.config import CodeSentinelConfig
from codesentinel.models.finding import ToolStatus


def discover_external_tools() -> list[ToolStatus]:
    """Detect installed optional external static analyzers accurately."""
    adapters = [
        RuffAnalyzer(),
        BanditAnalyzer(),
        EslintAnalyzer(),
        TypeScriptCompilerAnalyzer(),
        SemgrepAnalyzer(),
    ]
    statuses: list[ToolStatus] = []
    for adapter in adapters:
        available, version = adapter.probe_version()
        statuses.append(
            ToolStatus(
                name=adapter.name,
                kind="external",
                available=available,
                executed=False,
                status="skipped" if available else "missing",
                version=version,
                message=(
                    f"Available ({version or 'version unknown'})"
                    if available
                    else f"Not found on PATH. Install with: {adapter.install_hint}"
                ),
                install_hint=adapter.install_hint,
            )
        )
    return statuses


class AnalyzerRegistry:
    """Builds and runs configured built-in and optional external analyzers."""

    def __init__(self, config: CodeSentinelConfig, repo_root: Path) -> None:
        self.config = config
        self.repo_root = repo_root

    def _build_analyzers(self) -> tuple[list[BaseAnalyzer], list[ToolStatus]]:
        cfg = self.config.analyzers
        active: list[BaseAnalyzer] = []
        disabled_statuses: list[ToolStatus] = []

        extra_dirs: list[Path] = []
        for raw_dir in self.config.analysis.custom_rule_dirs:
            path = Path(raw_dir)
            extra_dirs.append(path if path.is_absolute() else (self.repo_root / path))

        entries: list[tuple[bool, BaseAnalyzer]] = [
            (cfg.python_ast, PythonASTAnalyzer()),
            (cfg.js_ts_builtin, JsTsBuiltinAnalyzer()),
            (cfg.yaml_rules, YamlRuleAnalyzer(extra_rule_dirs=extra_dirs or None)),
            (cfg.secret_scanner, SecretScannerAnalyzer()),
            (cfg.ruff, RuffAnalyzer()),
            (cfg.bandit, BanditAnalyzer()),
            (cfg.eslint, EslintAnalyzer()),
            (cfg.tsc, TypeScriptCompilerAnalyzer()),
            (cfg.semgrep, SemgrepAnalyzer()),
        ]
        for enabled, analyzer in entries:
            if enabled:
                active.append(analyzer)
            else:
                disabled_statuses.append(
                    ToolStatus(
                        name=analyzer.name,
                        kind="builtin" if analyzer.kind == "builtin" else "external",
                        available=analyzer.kind == "builtin",
                        executed=False,
                        status="disabled",
                        message="Disabled via configuration.",
                        install_hint=analyzer.install_hint,
                    )
                )
        return active, disabled_statuses

    def run_all(self, context: AnalyzerContext) -> tuple[list[AnalyzerResult], list[ToolStatus]]:
        analyzers, disabled_statuses = self._build_analyzers()
        results: list[AnalyzerResult] = []
        for analyzer in analyzers:
            try:
                res = analyzer.analyze(context)
            except Exception as exc:
                # Surface unexpected analyzer crashes transparently instead of swallowing them.
                res = AnalyzerResult(
                    status=ToolStatus(
                        name=analyzer.name,
                        kind="builtin" if analyzer.kind == "builtin" else "external",
                        available=True,
                        executed=True,
                        status="error",
                        message=f"Unexpected analyzer error: {exc}",
                        install_hint=analyzer.install_hint,
                    )
                )
            results.append(res)
        return results, disabled_statuses
