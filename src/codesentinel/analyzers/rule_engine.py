"""Declarative YAML rule loader and safe pattern-matching engine."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from codesentinel.analyzers.base import (
    AnalyzerContext,
    AnalyzerResult,
    BaseAnalyzer,
    SourceFile,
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


class RuleDefinition(BaseModel):
    """Validated declarative pattern rule loaded from YAML."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=3, max_length=64)
    languages: list[Literal["python", "javascript", "typescript"]]
    category: Category
    severity: Severity
    confidence: Confidence
    certainty: Certainty = Certainty.POTENTIAL
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=5, max_length=2000)
    pattern: str = Field(..., min_length=1, max_length=600)
    skip_comments: bool = True
    recommendation: str = Field(..., min_length=5, max_length=2000)
    references: list[str] = Field(default_factory=list, max_length=10)


class RuleFile(BaseModel):
    """Top-level YAML rule bundle schema."""

    model_config = ConfigDict(extra="forbid")

    version: int = Field(default=1, ge=1, le=1)
    rules: list[RuleDefinition] = Field(default_factory=list)


def default_rules_dir() -> Path | None:
    """Locate bundled YAML rules in both wheel installs and source/editable checkouts."""
    from importlib.resources import files

    try:
        bundled_ref = files("codesentinel").joinpath("_bundled_rules")
        bundled_path = Path(str(bundled_ref))
        if bundled_path.is_dir():
            return bundled_path
    except (ModuleNotFoundError, TypeError, ValueError):
        pass

    # Fallback for source/editable checkouts: src/codesentinel/analyzers/rule_engine.py -> repo root.
    candidate = Path(__file__).resolve().parents[3] / "rules"
    if candidate.is_dir():
        return candidate
    return None


def load_rules_from_dirs(
    dirs: list[Path],
) -> tuple[list[tuple[RuleDefinition, re.Pattern[str]]], list[str]]:
    """Load and compile YAML rules safely using yaml.safe_load."""
    compiled: list[tuple[RuleDefinition, re.Pattern[str]]] = []
    warnings: list[str] = []
    seen_ids: set[str] = set()

    for rule_dir in dirs:
        if not rule_dir.is_dir():
            warnings.append(f"Rule directory does not exist and was skipped: {rule_dir}")
            continue
        yaml_files = sorted({*rule_dir.rglob("*.yaml"), *rule_dir.rglob("*.yml")})
        for yaml_path in yaml_files:
            try:
                raw_data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError) as exc:
                warnings.append(f"Failed to read rule file {yaml_path.name}: {exc}")
                continue
            if not raw_data:
                continue
            try:
                bundle = RuleFile.model_validate(raw_data)
            except ValidationError as exc:
                warnings.append(
                    f"Invalid rule schema in {yaml_path.name}: {exc.error_count()} error(s)"
                )
                continue

            for rule in bundle.rules:
                if rule.id in seen_ids:
                    warnings.append(f"Duplicate rule id '{rule.id}' in {yaml_path.name} skipped.")
                    continue
                try:
                    regex = re.compile(rule.pattern)
                except re.error as exc:
                    warnings.append(f"Invalid regex in rule '{rule.id}': {exc}")
                    continue
                seen_ids.add(rule.id)
                compiled.append((rule, regex))

    return compiled, warnings


def _strip_inline_comments(line: str, language: str) -> str:
    """Strip trailing line comments and inline JS/TS /* ... */ segments outside string literals."""
    if language == "python":
        in_single = False
        in_double = False
        escaped = False
        for idx, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                return line[:idx]
        return line

    out: list[str] = []
    in_single = False
    in_double = False
    in_backtick = False
    in_block = False
    escaped = False
    idx = 0
    length = len(line)
    while idx < length:
        ch = line[idx]
        nxt = line[idx + 1] if idx + 1 < length else ""
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                out.append("  ")
                idx += 2
            else:
                out.append(" ")
                idx += 1
            continue
        if escaped:
            out.append(ch)
            escaped = False
            idx += 1
            continue
        if ch == "\\" and (in_single or in_double or in_backtick):
            out.append(ch)
            escaped = True
            idx += 1
            continue
        if ch == "'" and not in_double and not in_backtick:
            in_single = not in_single
            out.append(ch)
        elif ch == '"' and not in_single and not in_backtick:
            in_double = not in_double
            out.append(ch)
        elif ch == "`" and not in_single and not in_double:
            in_backtick = not in_backtick
            out.append(ch)
        elif not in_single and not in_double and not in_backtick:
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block = True
                out.append("  ")
                idx += 2
                continue
            out.append(ch)
        else:
            out.append(ch)
        idx += 1
    return "".join(out)


class YamlRuleAnalyzer(BaseAnalyzer):
    """Applies declarative YAML rules across supported languages."""

    name = "yaml-rules"
    kind = "builtin"
    supported_languages = frozenset({"python", "javascript", "typescript"})

    def __init__(self, extra_rule_dirs: list[Path] | None = None) -> None:
        dirs: list[Path] = []
        extra_warnings: list[str] = []
        bundled = default_rules_dir()
        if bundled:
            dirs.append(bundled)
        else:
            extra_warnings.append(
                "Bundled YAML rules directory was not found; only custom rule dirs will run."
            )
        if extra_rule_dirs:
            dirs.extend(extra_rule_dirs)
        self.rules, load_warnings = load_rules_from_dirs(dirs)
        self.load_warnings = [*extra_warnings, *load_warnings]

    def _scan_file(
        self,
        src: SourceFile,
        *,
        diff_only: bool,
        context_lines: int,
    ) -> list[Finding]:
        findings: list[Finding] = []
        applicable = [(rule, rx) for rule, rx in self.rules if src.language in rule.languages]
        if not applicable:
            return findings

        in_block_comment = False
        for line_no, raw_line in enumerate(src.content.splitlines(), start=1):
            stripped = raw_line.strip()
            if src.language in {"javascript", "typescript"} and in_block_comment:
                end_idx = raw_line.find("*/")
                if end_idx == -1:
                    continue
                in_block_comment = False
                raw_line = raw_line[end_idx + 2 :]
                stripped = raw_line.strip()
                if not stripped:
                    continue
            elif (
                src.language in {"javascript", "typescript"}
                and stripped.startswith("/*")
                and "*/" not in stripped
            ):
                in_block_comment = True
                continue

            if not is_line_in_scope(src, line_no, diff_only=diff_only):
                continue

            for rule, regex in applicable:
                if rule.skip_comments:
                    if src.language == "python" and stripped.startswith("#"):
                        continue
                    if src.language != "python" and stripped.startswith(("//", "*")):
                        continue
                    target_text = _strip_inline_comments(raw_line, src.language)
                    if not target_text.strip():
                        continue
                else:
                    target_text = raw_line

                if regex.search(target_text):
                    findings.append(
                        Finding(
                            id=f"CS-{rule.category.value[:3].upper()}-TMP",
                            category=rule.category,
                            severity=rule.severity,
                            confidence=rule.confidence,
                            certainty=rule.certainty,
                            title=rule.title,
                            description=rule.description,
                            file=src.rel_path,
                            line=line_no,
                            evidence=extract_snippet(src.content, line_no, context_lines),
                            recommendation=rule.recommendation,
                            source=self.name,
                            rule_id=rule.id,
                            references=rule.references,
                        )
                    )
        return findings

    def analyze(self, context: AnalyzerContext) -> AnalyzerResult:
        context.warnings.extend(self.load_warnings)
        findings: list[Finding] = []
        for src in context.files:
            if src.language not in self.supported_languages:
                continue
            findings.extend(
                self._scan_file(
                    src,
                    diff_only=context.diff_only,
                    context_lines=context.config.analysis.context_lines,
                )
            )
        return AnalyzerResult(
            status=ToolStatus(
                name=self.name,
                kind="builtin",
                available=True,
                executed=True,
                status="completed",
                findings_count=len(findings),
                message=f"Applied {len(self.rules)} declarative YAML rule(s).",
            ),
            findings=findings,
        )
