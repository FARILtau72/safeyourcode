"""Structured JSON reporter."""

from __future__ import annotations

import json

from codesentinel.models.finding import QualityReport
from codesentinel.utils.redaction import redact_secrets


class JsonReporter:
    """Renders QualityReport objects as deterministic, redacted JSON."""

    format_name = "json"

    def render(self, report: QualityReport, *, include_tool_status: bool = True) -> str:
        payload = report.model_dump(mode="json")
        if not include_tool_status:
            payload["tools"] = []
        serialized = json.dumps(payload, indent=2, ensure_ascii=False)
        return redact_secrets(serialized) + "\n"
