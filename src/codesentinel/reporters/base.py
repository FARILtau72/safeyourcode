"""Reporter protocol for rendering validated QualityReport instances."""

from __future__ import annotations

from typing import Protocol

from codesentinel.models.finding import QualityReport


class Reporter(Protocol):
    """Protocol implemented by all output formatters."""

    format_name: str

    def render(self, report: QualityReport, *, include_tool_status: bool = True) -> str:
        """Render a QualityReport into a string representation."""
