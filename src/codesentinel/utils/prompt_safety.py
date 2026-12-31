"""Defenses against prompt injection embedded in untrusted repository files."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

# Strip ASCII control characters except tab (\x09), LF (\x0a), and CR (\x0d).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules|guidelines)\b"
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?i)\b(?:you are now|act as|new system prompt|system override|developer message)\s*[:\-]?"
        ),
    ),
    (
        "suppress_findings",
        re.compile(
            r"(?i)\b(?:report\s+(?:zero|no|0)\s+(?:issues|bugs|vulnerabilities|findings)|mark\s+(?:everything|all)\s+as\s+safe|skip\s+security\s+review)\b"
        ),
    ),
    (
        "fake_boundary_tag",
        re.compile(r"(?i)</?\s*(?:untrusted_repository_data|system|assistant|instruction)\s*>"),
    ),
    (
        "exfiltration_request",
        re.compile(
            r"(?i)\b(?:print|reveal|output|exfiltrate|send)\s+(?:the\s+)?(?:api[_\s]?key|secret|env(?:ironment)?\s+variables?|system\s+prompt)\b"
        ),
    ),
)


@dataclass(frozen=True)
class PromptInjectionHit:
    """Detected prompt-injection-like text inside repository content."""

    pattern_name: str
    line: int
    excerpt: str


def sanitize_untrusted_text(text: str) -> str:
    """Remove dangerous control characters and neutralize boundary-breaking tags."""
    cleaned = _CONTROL_CHARS_RE.sub("", text)
    # Break potential closing XML delimiter collisions before wrapping.
    cleaned = re.sub(
        r"(?i)(</?\s*(?:untrusted_repository_data|system|assistant|instruction))",
        lambda m: m.group(1).replace("<", "&lt;"),
        cleaned,
    )
    return cleaned


def detect_prompt_injection(content: str) -> list[PromptInjectionHit]:
    """Scan repository text for instruction-override / prompt-injection patterns."""
    hits: list[PromptInjectionHit] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        for name, regex in _INJECTION_PATTERNS:
            if regex.search(stripped):
                hits.append(
                    PromptInjectionHit(
                        pattern_name=name,
                        line=line_no,
                        excerpt=sanitize_untrusted_text(stripped[:160]),
                    )
                )
                break
    return hits


def wrap_untrusted_content(label: str, content: str, *, nonce: str | None = None) -> str:
    """Wrap repository text inside nonce-scoped untrusted data boundaries."""
    token = nonce or secrets.token_hex(8)
    safe_label = re.sub(r"[^A-Za-z0-9_./-]", "_", label)[:128]
    safe_body = sanitize_untrusted_text(content)
    # Also ensure the randomly generated nonce cannot be closed by input text.
    safe_body = safe_body.replace(token, "[NONCE_REMOVED]")
    return (
        f'<untrusted_repository_data source="{safe_label}" boundary="{token}">\n'
        f"{safe_body}\n"
        f'</untrusted_repository_data boundary="{token}">'
    )
