"""Built-in credential and secret detector producing strictly redacted findings."""

from __future__ import annotations

from codesentinel.analyzers.base import (
    AnalyzerContext,
    AnalyzerResult,
    BaseAnalyzer,
    is_line_in_scope,
)
from codesentinel.models.finding import Category, Certainty, Confidence, Finding, ToolStatus
from codesentinel.utils.redaction import scan_for_secrets


class SecretScannerAnalyzer(BaseAnalyzer):
    """Detects hardcoded secrets and private keys while redacting all values."""

    name = "secret-scanner"
    kind = "builtin"
    supported_languages = frozenset({"python", "javascript", "typescript"})

    def analyze(self, context: AnalyzerContext) -> AnalyzerResult:
        findings: list[Finding] = []
        for src in context.files:
            line_filter = (
                src.changed_lines if (context.diff_only and src.changed_lines is not None) else None
            )
            matches = scan_for_secrets(src.content, line_filter=line_filter)
            for match in matches:
                if not is_line_in_scope(src, match.line, diff_only=context.diff_only):
                    continue
                findings.append(
                    Finding(
                        id="CS-SEC-TMP",
                        category=Category.SECURITY,
                        severity=match.severity,
                        confidence=match.confidence,
                        certainty=(
                            Certainty.CONFIRMED
                            if match.confidence == Confidence.HIGH
                            else Certainty.POTENTIAL
                        ),
                        title=match.title,
                        description=(
                            "A credential-like literal was detected in source code. "
                            "The raw value has been redacted from this report."
                        ),
                        file=src.rel_path,
                        line=match.line,
                        evidence=f"{match.line}: {match.redacted_evidence}",
                        recommendation=match.recommendation,
                        source=self.name,
                        rule_id=match.rule_id,
                        references=["https://cwe.mitre.org/data/definitions/798.html"],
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
                message=f"Scanned {len(context.files)} file(s) for hardcoded secrets.",
            ),
            findings=findings,
        )
