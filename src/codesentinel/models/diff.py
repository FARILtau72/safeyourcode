"""Models representing parsed Git diffs and scoped code changes."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class DiffLine(BaseModel):
    """Single line inside a unified diff hunk."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["added", "deleted", "context"]
    content: str
    old_line: int | None = None
    new_line: int | None = None


class DiffHunk(BaseModel):
    """Unified diff hunk with line ranges and parsed lines."""

    model_config = ConfigDict(extra="forbid")

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str = ""
    lines: list[DiffLine] = Field(default_factory=list)


class DiffFile(BaseModel):
    """Parsed diff information for a single file."""

    model_config = ConfigDict(extra="forbid")

    path: str
    old_path: str | None = None
    status: Literal["added", "modified", "deleted", "renamed"] = "modified"
    language: str | None = None
    hunks: list[DiffHunk] = Field(default_factory=list)
    is_binary: bool = False

    @property
    def added_lines(self) -> set[int]:
        """Line numbers (1-indexed in the new file) added or modified."""
        result: set[int] = set()
        for hunk in self.hunks:
            for line in hunk.lines:
                if line.kind == "added" and line.new_line is not None:
                    result.add(line.new_line)
        return result

    @property
    def lines_added_count(self) -> int:
        return sum(1 for h in self.hunks for line in h.lines if line.kind == "added")

    @property
    def lines_deleted_count(self) -> int:
        return sum(1 for h in self.hunks for line in h.lines if line.kind == "deleted")


class ChangeSet(BaseModel):
    """Collection of changed files representing a Git review scope."""

    model_config = ConfigDict(extra="forbid")

    base_ref: str | None = None
    head_ref: str | None = None
    snapshot_ref: str | None = None  # Git tree-ish to read file contents from ("" = index)
    raw_diff: str = ""
    files: list[DiffFile] = Field(default_factory=list)
    untracked_files: list[str] = Field(default_factory=list)

    @property
    def changed_line_map(self) -> dict[str, set[int]]:
        """Mapping from relative POSIX file path to added/modified line numbers."""
        return {f.path: f.added_lines for f in self.files if f.status != "deleted"}
