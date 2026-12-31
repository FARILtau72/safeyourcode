"""Built-in comment-aware static analyzer for JavaScript and TypeScript."""

from __future__ import annotations

import re
from dataclasses import dataclass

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


@dataclass(frozen=True)
class _JSPatternCheck:
    rule_id: str
    category: Category
    severity: Severity
    confidence: Confidence
    certainty: Certainty
    title: str
    description: str
    regex: re.Pattern[str]
    recommendation: str
    references: tuple[str, ...] = ()


_JS_CHECKS: tuple[_JSPatternCheck, ...] = (
    _JSPatternCheck(
        rule_id="JS-SEC-EVAL",
        category=Category.SECURITY,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        certainty=Certainty.LIKELY,
        title="Dynamic code execution via eval() or Function()",
        description="Evaluating dynamic strings as JavaScript enables arbitrary code execution when inputs are untrusted.",
        regex=re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
        recommendation="Avoid eval()/new Function(); use JSON.parse() or an explicit lookup table.",
        references=("https://cwe.mitre.org/data/definitions/95.html",),
    ),
    _JSPatternCheck(
        rule_id="JS-SEC-XSS-DOM",
        category=Category.SECURITY,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        certainty=Certainty.POTENTIAL,
        title="Unsafe HTML sink (innerHTML / outerHTML / document.write)",
        description="Writing dynamic data to raw HTML sinks can introduce cross-site scripting (XSS) vulnerabilities.",
        regex=re.compile(
            r"(?:\.(?:innerHTML|outerHTML)\s*=\s*(?![\"'`]\s*[\"'`])|\bdocument\.write\s*\()"
        ),
        recommendation="Use textContent for plain text or sanitize untrusted HTML with a vetted sanitizer such as DOMPurify.",
        references=("https://cwe.mitre.org/data/definitions/79.html",),
    ),
    _JSPatternCheck(
        rule_id="JS-SEC-SQLI",
        category=Category.SECURITY,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        certainty=Certainty.LIKELY,
        title="Potential SQL injection via interpolated query string",
        description="A SQL query appears to interpolate or concatenate runtime variables directly inside query()/execute().",
        regex=re.compile(
            r"""(?is)\.(?:query|execute)\s*\(\s*(?:`[^`]*\b(?:select|insert|update|delete)\b[^`]*\$\{|["'][^"']*\b(?:select|insert|update|delete)\b[^"']*["']\s*\+)"""
        ),
        recommendation="Use parameterized queries/placeholders (e.g., `db.query('SELECT * FROM users WHERE id = $1', [id])`).",
        references=("https://cwe.mitre.org/data/definitions/89.html",),
    ),
    _JSPatternCheck(
        rule_id="JS-SEC-CMD-INJECTION",
        category=Category.SECURITY,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        certainty=Certainty.LIKELY,
        title="Potential command injection in child_process exec()",
        description="Interpolating variables into exec()/execSync() runs through a shell and can execute injected commands.",
        regex=re.compile(r"""\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)"""),
        recommendation="Use execFile() or spawn() with an argument array and shell: false.",
        references=("https://cwe.mitre.org/data/definitions/78.html",),
    ),
    _JSPatternCheck(
        rule_id="JS-LOGIC-ASSIGN-COND",
        category=Category.LOGIC,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        certainty=Certainty.LIKELY,
        title="Assignment inside conditional expression",
        description="A single '=' inside `if (...)` assigns a value instead of comparing, which is a common logic bug.",
        regex=re.compile(r"\b(?:if|while)\s*\(\s*[A-Za-z_$][A-Za-z0-9_$.]*\s*=\s*[^=][^)]*\)"),
        recommendation="Use strict equality (`===`) unless assignment inside the condition is intentional and documented.",
    ),
    _JSPatternCheck(
        rule_id="JS-ERR-EMPTY-CATCH",
        category=Category.ERROR_HANDLING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        certainty=Certainty.LIKELY,
        title="Empty catch block silently swallows errors",
        description="An empty `catch` block discards runtime exceptions without logging, recovery, or rethrowing.",
        regex=re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}"),
        recommendation="Log the error with context, return a typed fallback explicitly, or rethrow the exception.",
    ),
    _JSPatternCheck(
        rule_id="JS-LOGIC-SELF-COMPARE",
        category=Category.LOGIC,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        certainty=Certainty.LIKELY,
        title="Self-comparison expression",
        description="Comparing an identifier to itself with === or !== is usually a typo (unless checking NaN).",
        regex=re.compile(
            r"(?<![.\w$])([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:===|!==|==|!=)\s*(?<!\.)\1\b(?!\.)"
        ),
        recommendation="Verify both operands or use Number.isNaN() when testing for NaN.",
    ),
    _JSPatternCheck(
        rule_id="JS-BUG-ASYNC-FOREACH",
        category=Category.BUG,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        certainty=Certainty.LIKELY,
        title="Async callback inside Array.prototype.forEach()",
        description="forEach() ignores returned Promises, so awaited work completes out of order and rejections may go unhandled.",
        regex=re.compile(r"\.forEach\s*\(\s*async\b"),
        recommendation="Use `for (const item of items) { await ... }` for sequential work or `await Promise.all(items.map(...))` for concurrent work.",
    ),
)


def strip_js_comments_preserve_lines(code: str) -> str:
    """Replace JS/TS comments with spaces while keeping newlines and string literals intact."""
    out: list[str] = []
    i = 0
    n = len(code)
    in_single = False
    in_double = False
    in_backtick = False
    in_line_comment = False
    in_block_comment = False
    escaped = False

    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if escaped:
            out.append(ch)
            escaped = False
            i += 1
            continue

        if (in_single or in_double or in_backtick) and ch == "\\":
            out.append(ch)
            escaped = True
            i += 1
            continue

        if ch == "'" and not in_double and not in_backtick:
            in_single = not in_single
            out.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single and not in_backtick:
            in_double = not in_double
            out.append(ch)
            i += 1
            continue
        if ch == "`" and not in_single and not in_double:
            in_backtick = not in_backtick
            out.append(ch)
            i += 1
            continue

        if not (in_single or in_double or in_backtick):
            if ch == "/" and nxt == "/":
                in_line_comment = True
                out.append("  ")
                i += 2
                continue
            if ch == "/" and nxt == "*":
                in_block_comment = True
                out.append("  ")
                i += 2
                continue

        out.append(ch)
        i += 1

    return "".join(out)


class JsTsBuiltinAnalyzer(BaseAnalyzer):
    """Built-in static analyzer for JavaScript and TypeScript files."""

    name = "js-ts-builtin"
    kind = "builtin"
    supported_languages = frozenset({"javascript", "typescript"})

    def _scan_file(
        self,
        src: SourceFile,
        *,
        diff_only: bool,
        context_lines: int,
    ) -> list[Finding]:
        stripped = strip_js_comments_preserve_lines(src.content)
        findings: list[Finding] = []
        seen: set[tuple[str, int]] = set()

        for check in _JS_CHECKS:
            for match in check.regex.finditer(stripped):
                line_no = stripped.count("\n", 0, match.start()) + 1
                if not is_line_in_scope(src, line_no, diff_only=diff_only):
                    continue
                key = (check.rule_id, line_no)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        id="CS-JS-TMP",
                        category=check.category,
                        severity=check.severity,
                        confidence=check.confidence,
                        certainty=check.certainty,
                        title=check.title,
                        description=check.description,
                        file=src.rel_path,
                        line=line_no,
                        evidence=extract_snippet(src.content, line_no, context_lines),
                        recommendation=check.recommendation,
                        source=self.name,
                        rule_id=check.rule_id,
                        references=list(check.references),
                    )
                )
        return findings

    def analyze(self, context: AnalyzerContext) -> AnalyzerResult:
        js_files = [f for f in context.files if f.language in self.supported_languages]
        findings: list[Finding] = []
        for src in js_files:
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
                message=f"Analyzed {len(js_files)} JS/TS file(s) with comment-aware built-in checks.",
            ),
            findings=findings,
        )
