"""Strict validation and extraction of AI provider JSON responses."""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import ValidationError

from codesentinel.models.finding import Category, Certainty, Confidence, Finding, Severity
from codesentinel.providers.base import ProviderError
from codesentinel.utils.redaction import redact_secrets

_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse a JSON object from raw model output, handling optional Markdown code fences."""
    stripped = raw_text.strip()
    if not stripped:
        raise ProviderError("AI provider returned an empty response.")

    candidates = [stripped]
    fenced = _FENCE_RE.search(stripped)
    if fenced:
        candidates.insert(0, fenced.group(1).strip())
    # Also try slicing from first '{' to last '}' if surrounded by chatter.
    first_brace = stripped.find("{")
    last_brace = stripped.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        candidates.append(stripped[first_brace : last_brace + 1])

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed

    raise ProviderError("AI provider response did not contain a valid JSON object.")


def parse_ai_findings(
    raw_text: str,
    *,
    allowed_files: set[str],
    source_name: str,
) -> tuple[list[Finding], list[str]]:
    """Validate AI output into Finding objects while rejecting out-of-scope or malformed entries."""
    payload = _extract_json_object(raw_text)
    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        raise ProviderError("AI JSON response must include a 'findings' list.")

    findings: list[Finding] = []
    warnings: list[str] = []

    for idx, item in enumerate(raw_findings):
        if not isinstance(item, dict):
            warnings.append(f"Skipped malformed AI finding entry #{idx + 1} (not an object).")
            continue
        rel_file = str(item.get("file", "")).replace("\\", "/").lstrip("./")
        if allowed_files and rel_file not in allowed_files:
            warnings.append(
                f"Skipped out-of-scope AI finding referencing '{rel_file or '<empty>'}'."
            )
            continue
        raw_line = item.get("line", 1)
        if isinstance(raw_line, bool) or not isinstance(raw_line, (int, str)):
            warnings.append(f"Skipped invalid AI finding entry #{idx + 1}: invalid line value.")
            continue
        raw_title = item.get("title")
        raw_desc = item.get("description")
        raw_rec = item.get("recommendation")
        raw_evidence = item.get("evidence", "See referenced line.")
        if not all(
            isinstance(v, str) and v.strip() for v in (raw_title, raw_desc, raw_rec)
        ) or not isinstance(raw_evidence, str):
            warnings.append(
                f"Skipped invalid AI finding entry #{idx + 1}: title, description, recommendation, and evidence must be strings."
            )
            continue
        try:
            finding = Finding(
                id="CS-AI-TMP",
                category=Category(str(item.get("category", "bug")).lower()),
                severity=Severity(str(item.get("severity", "low")).lower()),
                confidence=Confidence(str(item.get("confidence", "low")).lower()),
                certainty=Certainty(str(item.get("certainty", "potential")).lower()),
                title=redact_secrets(raw_title)[:200],
                description=redact_secrets(raw_desc)[:2000],
                file=rel_file,
                line=int(raw_line),
                evidence=redact_secrets(raw_evidence)[:2000],
                recommendation=redact_secrets(raw_rec)[:2000],
                source=source_name,
                rule_id="AI-REVIEW",
                references=[
                    redact_secrets(r) for r in item.get("references", []) if isinstance(r, str)
                ][:10],
            )
            findings.append(finding)
        except (ValidationError, ValueError, TypeError) as exc:
            warnings.append(f"Skipped invalid AI finding entry #{idx + 1}: {exc}")

    return findings, warnings
