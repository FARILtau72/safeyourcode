"""Main CodeSentinel analysis engine orchestrating scope, analyzers, AI, and reports."""

from __future__ import annotations

import tempfile
from collections import Counter
from pathlib import Path
from typing import Literal

from codesentinel import __version__
from codesentinel.analyzers.base import AnalyzerContext, SourceFile
from codesentinel.analyzers.registry import AnalyzerRegistry
from codesentinel.core.config_loader import load_config
from codesentinel.core.normalizer import normalize_findings
from codesentinel.core.pr_analyzer import build_pr_summary
from codesentinel.core.test_planner import build_test_plan
from codesentinel.models.config import CodeSentinelConfig
from codesentinel.models.diff import ChangeSet
from codesentinel.models.finding import (
    Category,
    Certainty,
    Confidence,
    Finding,
    QualityReport,
    Severity,
    ToolStatus,
)
from codesentinel.providers.base import AIAnalysisRequest, ProviderError
from codesentinel.providers.factory import build_ai_provider
from codesentinel.utils.fs import (
    detect_language,
    is_within_root,
    iter_scoped_files,
    matches_exclude,
    read_text_safe,
)
from codesentinel.utils.git import GitError, GitRepository
from codesentinel.utils.prompt_safety import detect_prompt_injection
from codesentinel.utils.redaction import redact_secrets

ReportMode = Literal["review", "scan", "security", "explain_pr", "test_plan", "report"]

_LIMITATIONS: list[str] = [
    "Static analysis cannot prove absence of bugs or discover all business-logic vulnerabilities.",
    "JavaScript/TypeScript built-in checks are pattern-based without full cross-file type/dataflow resolution.",
    "Optional external tools (ruff, bandit, eslint, tsc, semgrep) run only when installed on PATH.",
    "Default mode is read-only and never executes target repository code, tests, or repo ESLint/TS configs.",
]


class EngineError(RuntimeError):
    """Raised on fatal scope or repository errors."""


class CodeSentinelEngine:
    """Read-only code analysis orchestrator."""

    def __init__(
        self,
        target_path: Path,
        *,
        config_path: Path | None = None,
        config_override: CodeSentinelConfig | None = None,
        trust_repo_config: bool = False,
    ) -> None:
        self.target_path = target_path.resolve()
        if not self.target_path.exists():
            raise EngineError(f"Target path does not exist: {target_path}")
        self.search_root = (
            self.target_path if self.target_path.is_dir() else self.target_path.parent
        )
        self.repo_root = self._resolve_repo_root()
        self.config_warnings: list[str] = []
        if config_override is not None:
            self.config = config_override
            self.config_file: Path | None = None
        else:
            self.config, self.config_file, self.config_warnings = load_config(
                self.repo_root,
                config_path,
                trust_repo_config=trust_repo_config,
            )

    def _resolve_repo_root(self) -> Path:
        try:
            git_repo = GitRepository(self.target_path)
            return git_repo.root
        except GitError:
            return self.search_root

    def _load_full_scope(self, warnings: list[str]) -> list[SourceFile]:
        raw_files, scan_warnings = iter_scoped_files(
            self.target_path,
            root=self.repo_root,
            allowed_languages=set(self.config.analysis.languages),
            exclude_paths=self.config.analysis.exclude_paths,
            max_files=self.config.analysis.max_files,
            max_file_bytes=self.config.analysis.max_file_bytes,
        )
        warnings.extend(scan_warnings)
        loaded: list[SourceFile] = []
        for abs_path, rel_path, lang in raw_files:
            content, skip_reason = read_text_safe(
                abs_path,
                root=self.repo_root,
                max_bytes=self.config.analysis.max_file_bytes,
            )
            if content is None:
                warnings.append(f"Skipped {rel_path}: {skip_reason}")
                continue
            loaded.append(
                SourceFile(
                    abs_path=abs_path,
                    rel_path=rel_path,
                    language=lang,
                    content=content,
                    changed_lines=None,
                )
            )
        return loaded

    def _load_diff_scope(
        self,
        *,
        base_ref: str | None,
        head_ref: str | None,
        staged_only: bool,
        warnings: list[str],
    ) -> tuple[list[SourceFile], ChangeSet]:
        git_repo = GitRepository(
            self.target_path, timeout_seconds=self.config.analyzers.timeout_seconds
        )
        changeset = git_repo.get_changeset(
            base_ref=base_ref,
            head_ref=head_ref,
            staged_only=staged_only,
            include_untracked=True,
            context_lines=self.config.analysis.context_lines,
        )
        allowed_langs = set(self.config.analysis.languages)
        excludes = self.config.analysis.exclude_paths
        loaded: list[SourceFile] = []
        seen: set[str] = set()
        line_map = changeset.changed_line_map

        target_rel_prefix: str | None = None
        if self.target_path != self.repo_root and is_within_root(self.target_path, self.repo_root):
            target_rel_prefix = self.target_path.relative_to(self.repo_root).as_posix()

        def _in_target(rel: str) -> bool:
            if not target_rel_prefix:
                return True
            return rel == target_rel_prefix or rel.startswith(target_rel_prefix + "/")

        for rel, added_lines in line_map.items():
            if not _in_target(rel) or matches_exclude(rel, excludes):
                continue
            lang = detect_language(rel)
            if not lang or lang not in allowed_langs:
                continue
            abs_path = (self.repo_root / rel).resolve()
            if changeset.snapshot_ref is not None:
                content, skip_reason = git_repo.read_file_at_ref(
                    changeset.snapshot_ref,
                    rel,
                    max_bytes=self.config.analysis.max_file_bytes,
                )
            else:
                content, skip_reason = read_text_safe(
                    abs_path,
                    root=self.repo_root,
                    max_bytes=self.config.analysis.max_file_bytes,
                )
            if content is None:
                warnings.append(f"Skipped changed file {rel}: {skip_reason}")
                continue
            seen.add(rel)
            loaded.append(
                SourceFile(
                    abs_path=abs_path,
                    rel_path=rel,
                    language=lang,
                    content=content,
                    # Keep empty set (delete-only hunk) distinct from None (full-file scan).
                    changed_lines=set(added_lines),
                )
            )

        for rel in changeset.untracked_files:
            if rel in seen or not _in_target(rel) or matches_exclude(rel, excludes):
                continue
            lang = detect_language(rel)
            if not lang or lang not in allowed_langs:
                continue
            abs_path = (self.repo_root / rel).resolve()
            content, skip_reason = read_text_safe(
                abs_path,
                root=self.repo_root,
                max_bytes=self.config.analysis.max_file_bytes,
            )
            if content is None:
                warnings.append(f"Skipped untracked file {rel}: {skip_reason}")
                continue
            loaded.append(
                SourceFile(
                    abs_path=abs_path,
                    rel_path=rel,
                    language=lang,
                    content=content,
                    changed_lines=None,  # Entire untracked file is new.
                )
            )

        if len(loaded) > self.config.analysis.max_files:
            warnings.append(
                f"Capped diff scope to {self.config.analysis.max_files} file(s); remaining changed files skipped."
            )
            loaded = loaded[: self.config.analysis.max_files]

        return loaded, changeset

    def _run_analyzers_on_files(
        self,
        *,
        files: list[SourceFile],
        changeset: ChangeSet | None,
        diff_only: bool,
        use_git_diff: bool,
        warnings: list[str],
    ) -> tuple[list[Finding], list[ToolStatus]]:
        raw_findings: list[Finding] = []
        tool_statuses: list[ToolStatus] = []
        registry = AnalyzerRegistry(self.config, self.repo_root)

        use_snapshot_dir = changeset is not None and changeset.snapshot_ref is not None
        if use_snapshot_dir:
            # Materialize snapshot files into an isolated temp directory so both built-in
            # and external CLI analyzers inspect the exact ref/index bytes rather than disk.
            with tempfile.TemporaryDirectory(prefix="codesentinel_snap_") as tmp_dir:
                snap_root = Path(tmp_dir).resolve()
                snap_files: list[SourceFile] = []
                for src in files:
                    dest = (snap_root / src.rel_path).resolve()
                    if not dest.is_relative_to(snap_root):
                        continue
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text(src.content, encoding="utf-8")
                    snap_files.append(
                        SourceFile(
                            abs_path=dest,
                            rel_path=src.rel_path,
                            language=src.language,
                            content=src.content,
                            changed_lines=src.changed_lines,
                        )
                    )
                context = AnalyzerContext(
                    repo_root=snap_root,
                    files=snap_files,
                    config=self.config,
                    diff_only=diff_only and use_git_diff,
                    warnings=warnings,
                )
                results, disabled_statuses = registry.run_all(context)
        else:
            context = AnalyzerContext(
                repo_root=self.repo_root,
                files=files,
                config=self.config,
                diff_only=diff_only and use_git_diff,
                warnings=warnings,
            )
            results, disabled_statuses = registry.run_all(context)

        for res in results:
            tool_statuses.append(res.status)
            raw_findings.extend(res.findings)
        tool_statuses.extend(disabled_statuses)
        return raw_findings, tool_statuses

    def _scan_prompt_injection(self, files: list[SourceFile], warnings: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        for src in files:
            hits = detect_prompt_injection(src.content)
            for hit in hits[:5]:
                warnings.append(
                    f"Prompt-injection pattern ({hit.pattern_name}) detected in {src.rel_path}:{hit.line}; content neutralized before any AI call."
                )
                findings.append(
                    Finding(
                        id="CS-SEC-TMP",
                        category=Category.SECURITY,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.MEDIUM,
                        certainty=Certainty.POTENTIAL,
                        title="Potential prompt-injection text in repository file",
                        description=(
                            f"Detected instruction-like text ({hit.pattern_name}) that could manipulate "
                            "unprotected AI coding agents. CodeSentinel wraps all repository content inside "
                            "nonce-delimited untrusted-data boundaries."
                        ),
                        file=src.rel_path,
                        line=hit.line,
                        evidence=f"{hit.line}: {redact_secrets(hit.excerpt)}",
                        recommendation="Verify whether this comment/string is legitimate documentation or an untrusted prompt-injection attempt.",
                        source="prompt-safety",
                        rule_id="CS-PI-001",
                    )
                )
        return findings

    def _maybe_run_ai(
        self,
        *,
        mode: ReportMode,
        files: list[SourceFile],
        existing_findings: list[Finding],
        warnings: list[str],
        ack_ai_disclosure: bool = False,
    ) -> tuple[list[Finding], ToolStatus, str | None]:
        provider, status_msg = build_ai_provider(self.config.ai)
        if provider is None:
            return (
                [],
                ToolStatus(
                    name="ai-provider",
                    kind="ai_provider",
                    available=False,
                    executed=False,
                    status="disabled" if not self.config.ai.enabled else "error",
                    message=status_msg,
                ),
                None,
            )

        configured, reason = provider.is_configured()
        if not configured:
            warnings.append(f"AI analysis skipped: {reason} Continuing with static analysis only.")
            return (
                [],
                ToolStatus(
                    name=provider.name,
                    kind="ai_provider",
                    available=False,
                    executed=False,
                    status="missing",
                    version=provider.model,
                    message=reason,
                ),
                None,
            )

        if self.config.ai.require_disclosure_ack and not ack_ai_disclosure:
            msg = (
                "AI analysis requires explicit disclosure acknowledgement "
                f"before sending redacted code ({len(files)} file(s)) to {provider.endpoint_description}. "
                "Re-run with --ack-ai-disclosure to proceed."
            )
            warnings.append(msg)
            return (
                [],
                ToolStatus(
                    name=provider.name,
                    kind="ai_provider",
                    available=True,
                    executed=False,
                    status="skipped",
                    version=provider.model,
                    message=msg,
                ),
                None,
            )

        disclosure = (
            f"Data disclosure: redacted code snippets ({len(files)} file(s)) sent to "
            f"{provider.endpoint_description} with secret redaction and prompt-injection delimiters."
        )
        request = AIAnalysisRequest(
            mode=mode,
            allowed_files=[f.rel_path for f in files],
            redacted_snippets=[(f.rel_path, f.content) for f in files],
            existing_finding_summaries=[
                f"{f.file}:{f.line} [{f.category.value}] {f.title}" for f in existing_findings
            ],
            max_prompt_chars=self.config.ai.max_prompt_chars,
        )
        try:
            response = provider.analyze(request)
        except ProviderError as exc:
            warnings.append(
                f"AI provider error ({provider.name}): {exc}. Continuing with static findings."
            )
            return (
                [],
                ToolStatus(
                    name=provider.name,
                    kind="ai_provider",
                    available=True,
                    executed=True,
                    status="error",
                    version=provider.model,
                    message=str(exc),
                ),
                disclosure,
            )

        warnings.extend(response.warnings)
        return (
            response.findings,
            ToolStatus(
                name=provider.name,
                kind="ai_provider",
                available=True,
                executed=True,
                status="completed",
                version=response.model,
                findings_count=len(response.findings),
                message=f"Completed AI review using {response.model}.",
            ),
            disclosure,
        )

    def run(
        self,
        *,
        mode: ReportMode = "review",
        use_git_diff: bool = True,
        base_ref: str | None = None,
        head_ref: str | None = None,
        staged_only: bool = False,
        diff_only: bool = True,
        security_only: bool = False,
        include_pr_summary: bool = False,
        include_test_plan: bool = False,
        ack_ai_disclosure: bool = False,
    ) -> QualityReport:
        """Execute a complete read-only analysis run and return a validated QualityReport."""
        warnings: list[str] = list(self.config_warnings)
        changeset: ChangeSet | None = None

        if use_git_diff:
            files, changeset = self._load_diff_scope(
                base_ref=base_ref,
                head_ref=head_ref,
                staged_only=staged_only,
                warnings=warnings,
            )
            scope = f"git-diff ({changeset.base_ref}..{changeset.head_ref})"
        else:
            files = self._load_full_scope(warnings)
            scope = "full-scan"
            diff_only = False

        raw_findings: list[Finding] = []
        tool_statuses: list[ToolStatus] = []

        if files:
            raw_findings, tool_statuses = self._run_analyzers_on_files(
                files=files,
                changeset=changeset,
                diff_only=diff_only,
                use_git_diff=use_git_diff,
                warnings=warnings,
            )
            raw_findings.extend(self._scan_prompt_injection(files, warnings))
        else:
            warnings.append("No supported Python/JavaScript/TypeScript files in scope.")

        if security_only:
            raw_findings = [f for f in raw_findings if f.category == Category.SECURITY]

        ai_disclosure: str | None = None
        if files:
            ai_findings, ai_status, ai_disclosure = self._maybe_run_ai(
                mode=mode,
                files=files,
                existing_findings=raw_findings,
                warnings=warnings,
                ack_ai_disclosure=ack_ai_disclosure,
            )
            if security_only:
                ai_findings = [f for f in ai_findings if f.category == Category.SECURITY]
            raw_findings.extend(ai_findings)
            tool_statuses.append(ai_status)

        findings = normalize_findings(raw_findings, redact=self.config.report.redact_secrets)
        sev_counts = Counter(f.severity.value for f in findings)
        conf_counts = Counter(f.confidence.value for f in findings)
        cat_counts = Counter(f.category.value for f in findings)

        pr_summary = (
            build_pr_summary(changeset, findings)
            if (include_pr_summary and changeset is not None)
            else None
        )
        analyzed_paths = [f.rel_path for f in files]
        test_plan = (
            build_test_plan(self.repo_root, analyzed_paths, findings)
            if (include_test_plan and self.config.report.include_test_plan)
            else None
        )

        if not findings:
            summary = f"Analyzed {len(files)} file(s) in {scope} mode. No issues reported by executed analyzers."
        else:
            summary = (
                f"Analyzed {len(files)} file(s) in {scope} mode. Found {len(findings)} issue(s): "
                f"{sev_counts.get('critical', 0)} critical, {sev_counts.get('high', 0)} high, "
                f"{sev_counts.get('medium', 0)} medium, {sev_counts.get('low', 0)} low, "
                f"{sev_counts.get('informational', 0)} informational."
            )

        return QualityReport(
            version=__version__,
            mode=mode,
            scope=scope,
            target_path=str(self.target_path),
            files_analyzed=analyzed_paths,
            summary=summary,
            counts_by_severity=dict(sev_counts),
            counts_by_confidence=dict(conf_counts),
            counts_by_category=dict(cat_counts),
            findings=findings,
            tools=tool_statuses,
            pr_summary=pr_summary,
            test_plan=test_plan,
            ai_disclosure=ai_disclosure,
            warnings=[redact_secrets(w) for w in list(dict.fromkeys(warnings))],
            limitations=list(_LIMITATIONS),
        )
