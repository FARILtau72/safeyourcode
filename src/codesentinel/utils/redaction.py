"""Secret detection and redaction utilities.

Every finding, evidence snippet, diff summary, warning, and optional AI request
passes through `redact_secrets` so credentials never leak into logs or reports.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from codesentinel.models.finding import Confidence, Severity


@dataclass(frozen=True)
class SecretPattern:
    """Pattern specification for credential detection and redaction."""

    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    regex: re.Pattern[str]
    group: int = 0
    recommendation: str = (
        "Remove the hardcoded credential, rotate it immediately if it was ever valid, "
        "and load it from an environment variable or secret manager."
    )


@dataclass(frozen=True)
class SecretMatch:
    """Detected secret with redacted preview (never stores the raw secret)."""

    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    line: int
    redacted_evidence: str
    recommendation: str


# Placeholder tokens commonly used in docs/tests to keep false positives low.
_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "<api",
    "<token",
    "<secret",
    "<password",
    "dummy",
    "fake",
    "test_only",
    "not_a_real",
    "xxxxxxxx",
    "********",
    "redacted",
    "env.",
    "os.environ",
    "process.env",
)


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        rule_id="CS-SEC-AWS-KEY",
        title="Hardcoded AWS Access Key ID",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        regex=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        group=1,
    ),
    SecretPattern(
        rule_id="CS-SEC-GITHUB-TOKEN",
        title="Hardcoded GitHub token",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        regex=re.compile(
            r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"
        ),
        group=1,
    ),
    SecretPattern(
        rule_id="CS-SEC-OPENAI-KEY",
        title="Hardcoded OpenAI-style API key",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        regex=re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{24,})\b"),
        group=1,
    ),
    SecretPattern(
        rule_id="CS-SEC-ANTHROPIC-KEY",
        title="Hardcoded Anthropic API key",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        regex=re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"),
        group=1,
    ),
    SecretPattern(
        rule_id="CS-SEC-SLACK-TOKEN",
        title="Hardcoded Slack token",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        regex=re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{16,})\b"),
        group=1,
    ),
    SecretPattern(
        rule_id="CS-SEC-PRIVATE-KEY",
        title="Embedded private key block",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        regex=re.compile(
            r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)"
        ),
        group=1,
    ),
    SecretPattern(
        rule_id="CS-SEC-JWT",
        title="Hardcoded JWT-like bearer token",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        regex=re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        group=1,
    ),
    SecretPattern(
        rule_id="CS-SEC-URL-CREDS",
        title="Credentials embedded in connection URL",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        regex=re.compile(
            r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqp|https?)://[^/\s:@]{1,64}:([^@\s/]{4,128})@"
        ),
        group=1,
    ),
    SecretPattern(
        rule_id="CS-SEC-GENERIC-ASSIGN",
        title="Potential hardcoded credential assignment",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        regex=re.compile(
            r"""(?i)\b(?:api_?key|secret_?key|access_?token|auth_?token|client_?secret|private_?key|db_?password|password|passwd|secret)\b\s*[:=]\s*["']([^"'\s]{8,128})["']"""
        ),
        group=1,
    ),
)

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----.*?(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|\Z)",
    re.DOTALL,
)


def _is_placeholder(value: str) -> bool:
    lower = value.lower()
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True
    # Strings with template markers like ${VAR} or {VAR} are not hardcoded secrets.
    return "${" in value or "{{" in value or (value.startswith("{") and value.endswith("}"))


def _mask_token(secret: str, label: str = "REDACTED") -> str:
    if len(secret) <= 6:
        return f"[{label}]"
    return f"[{label}:{secret[:2]}***]"


def redact_secrets(text: str) -> str:
    """Replace sensitive credentials and private keys in text with safe placeholders."""
    if not text:
        return text

    redacted = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY_BLOCK]", text)
    for pattern in SECRET_PATTERNS:
        if pattern.rule_id == "CS-SEC-PRIVATE-KEY":
            continue

        def _replace(match: re.Match[str], pat: SecretPattern = pattern) -> str:
            secret = match.group(pat.group)
            if pat.rule_id == "CS-SEC-GENERIC-ASSIGN" and _is_placeholder(secret):
                return match.group(0)
            if pat.rule_id == "CS-SEC-URL-CREDS" and _is_placeholder(secret):
                return match.group(0)
            start, end = match.span(pat.group)
            full_start = match.start(0)
            rel_start = start - full_start
            rel_end = end - full_start
            full = match.group(0)
            tag = _mask_token(secret, f"REDACTED:{pat.rule_id}")
            return full[:rel_start] + tag + full[rel_end:]

        redacted = pattern.regex.sub(_replace, redacted)

    return redacted


def scan_for_secrets(content: str, *, line_filter: set[int] | None = None) -> list[SecretMatch]:
    """Scan text line-by-line for hardcoded secrets, returning strictly redacted matches."""
    matches: list[SecretMatch] = []
    seen: set[tuple[int, str]] = set()
    lines = content.splitlines()

    for line_no, raw_line in enumerate(lines, start=1):
        if line_filter is not None and line_no not in line_filter:
            continue
        stripped = raw_line.strip()
        if not stripped:
            continue
        # Redact the full line BEFORE truncating so secrets straddling char 240 cannot leak prefixes.
        redacted_line = redact_secrets(stripped)[:240]
        matched_high_vendor = False
        for pattern in SECRET_PATTERNS:
            for found in pattern.regex.finditer(raw_line):
                secret = found.group(pattern.group)
                if pattern.rule_id in {
                    "CS-SEC-GENERIC-ASSIGN",
                    "CS-SEC-URL-CREDS",
                } and _is_placeholder(secret):
                    continue
                # Avoid flagging generic placeholder comments unless a real non-comment credential is present.
                if pattern.rule_id == "CS-SEC-GENERIC-ASSIGN" and stripped.startswith(
                    ("#", "//", "/*")
                ):
                    continue
                key = (line_no, pattern.rule_id)
                if key in seen:
                    continue
                seen.add(key)
                matches.append(
                    SecretMatch(
                        rule_id=pattern.rule_id,
                        title=pattern.title,
                        severity=pattern.severity,
                        confidence=pattern.confidence,
                        line=line_no,
                        redacted_evidence=redacted_line,
                        recommendation=pattern.recommendation,
                    )
                )
                # If a high-confidence vendor token matched on the same line, skip generic assign noise.
                if pattern.confidence == Confidence.HIGH and pattern.rule_id != "CS-SEC-URL-CREDS":
                    matched_high_vendor = True
                    break
            if matched_high_vendor:
                break

    return matches
