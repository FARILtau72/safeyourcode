"""Safe read-only Git CLI integration and unified diff parser."""

from __future__ import annotations

import codecs
import re
from pathlib import Path

from codesentinel.models.diff import ChangeSet, DiffFile, DiffHunk, DiffLine
from codesentinel.utils.fs import detect_language, is_binary_bytes, is_within_root
from codesentinel.utils.subprocess_safe import find_system_binary, run_safe_command

_DIFF_HEADER_UNQUOTED_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$")
_DIFF_HEADER_QUOTED_RE = re.compile(r'^diff --git "((?:\\.|[^"\\])+)" "((?:\\.|[^"\\])+)"$')
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/\-^~@{}]+$")


class GitError(RuntimeError):
    """Raised when a target is not a valid Git repository or a Git operation fails."""


def _validate_ref(ref: str) -> str:
    """Reject option-like, range, or unsafe Git ref strings to prevent argument injection."""
    cleaned = ref.strip()
    if not cleaned or cleaned.startswith("-") or ".." in cleaned or not _SAFE_REF_RE.match(cleaned):
        raise GitError(f"Invalid or unsafe Git ref: {ref!r}")
    return cleaned


def _unquote_git_path(raw: str) -> str:
    """Decode optional C-style quoted paths emitted by Git diff headers."""
    stripped = raw.strip()
    if stripped.startswith('"') and stripped.endswith('"') and len(stripped) >= 2:
        inner = stripped[1:-1]
        try:
            decoded = codecs.escape_decode(inner.encode("utf-8"))[0].decode(
                "utf-8", errors="replace"
            )
        except ValueError:
            decoded = inner
        return decoded
    return stripped


def _strip_prefix(path: str, prefix: str) -> str:
    return path.removeprefix(prefix) if path.startswith(prefix) else path


def parse_unified_diff(raw_diff: str) -> list[DiffFile]:
    """Parse unified Git diff output (including quoted paths with spaces) into DiffFile objects."""
    files: list[DiffFile] = []
    current_file: DiffFile | None = None
    current_hunk: DiffHunk | None = None
    old_line = 0
    new_line = 0

    for line in raw_diff.splitlines():
        if line.startswith("diff --git "):
            quoted_match = _DIFF_HEADER_QUOTED_RE.match(line)
            unquoted_match = _DIFF_HEADER_UNQUOTED_RE.match(line) if not quoted_match else None
            if quoted_match:
                old_path = _strip_prefix(_unquote_git_path(f'"{quoted_match.group(1)}"'), "a/")
                new_path = _strip_prefix(_unquote_git_path(f'"{quoted_match.group(2)}"'), "b/")
            elif unquoted_match:
                old_path, new_path = unquoted_match.group(1), unquoted_match.group(2)
            else:
                continue
            current_file = DiffFile(
                path=new_path,
                old_path=old_path if old_path != new_path else None,
                status="modified",
                language=detect_language(new_path),
            )
            files.append(current_file)
            current_hunk = None
            continue

        if current_file is None:
            continue

        if line.startswith("new file mode"):
            current_file.status = "added"
            continue
        if line.startswith("deleted file mode"):
            current_file.status = "deleted"
            continue
        if line.startswith("rename from "):
            current_file.status = "renamed"
            current_file.old_path = _unquote_git_path(line.removeprefix("rename from "))
            continue
        if line.startswith("rename to "):
            current_file.path = _unquote_git_path(line.removeprefix("rename to "))
            current_file.language = detect_language(current_file.path)
            continue
        if line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            current_file.is_binary = True
            continue
        if line.startswith(("--- ", "+++ ", "index ", "similarity index ", "dissimilarity index ")):
            continue

        hunk_match = _HUNK_HEADER_RE.match(line)
        if hunk_match:
            old_start = int(hunk_match.group(1))
            old_count = int(hunk_match.group(2) or "1")
            new_start = int(hunk_match.group(3))
            new_count = int(hunk_match.group(4) or "1")
            current_hunk = DiffHunk(
                old_start=old_start,
                old_count=old_count,
                new_start=new_start,
                new_count=new_count,
                header=hunk_match.group(5).strip(),
            )
            current_file.hunks.append(current_hunk)
            old_line = old_start
            new_line = new_start
            continue

        if current_hunk is None:
            continue

        if line.startswith("+"):
            current_hunk.lines.append(
                DiffLine(kind="added", content=line[1:], old_line=None, new_line=new_line)
            )
            new_line += 1
        elif line.startswith("-"):
            current_hunk.lines.append(
                DiffLine(kind="deleted", content=line[1:], old_line=old_line, new_line=None)
            )
            old_line += 1
        elif line.startswith(" "):
            current_hunk.lines.append(
                DiffLine(kind="context", content=line[1:], old_line=old_line, new_line=new_line)
            )
            old_line += 1
            new_line += 1

    return files


class GitRepository:
    """Read-only wrapper around the Git CLI."""

    def __init__(self, target_path: Path, *, timeout_seconds: int = 30) -> None:
        self.git_bin = find_system_binary("git")
        if not self.git_bin:
            raise GitError("Git executable was not found on system PATH.")
        self.target_path = target_path.resolve()
        if not self.target_path.exists():
            raise GitError(f"Target path does not exist: {target_path}")
        self.timeout_seconds = timeout_seconds
        self.cwd = self.target_path if self.target_path.is_dir() else self.target_path.parent
        self.root = self._discover_root()

    def _run_git(self, args: list[str]) -> str:
        if self.git_bin is None:
            raise GitError("Git executable was not found on system PATH.")
        # Disable repository pager, external diff drivers, textconv filters, quotepath, and fsmonitor hooks.
        cmd = [
            self.git_bin,
            "-c",
            "core.pager=cat",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.quotepath=false",
            "-c",
            "diff.external=",
            *args,
        ]
        result = run_safe_command(cmd, cwd=self.cwd, timeout_seconds=self.timeout_seconds)
        if result.error:
            raise GitError(result.error)
        if result.returncode != 0:
            raise GitError(result.stderr.strip() or f"git command failed ({result.returncode})")
        return result.stdout

    def _discover_root(self) -> Path:
        output = self._run_git(["rev-parse", "--show-toplevel"]).strip()
        if not output:
            raise GitError(f"Not a Git repository: {self.target_path}")
        return Path(output).resolve()

    def get_current_ref(self) -> str | None:
        try:
            ref = self._run_git(["rev-parse", "--abbrev-ref", "HEAD"]).strip()
            return ref or None
        except GitError:
            return None

    def get_untracked_files(self) -> list[str]:
        output = self._run_git(["ls-files", "--others", "--exclude-standard", "-z"])
        items: list[str] = []
        for rel in output.split("\x00"):
            if not rel:
                continue
            candidate = self.root / rel
            if is_within_root(candidate, self.root):
                items.append(rel.replace("\\", "/"))
        return sorted(items)

    def read_file_at_ref(
        self,
        ref: str,
        rel_path: str,
        *,
        max_bytes: int = 524_288,
    ) -> tuple[str | None, str | None]:
        """Read a file snapshot from a Git commit/branch ref (or index when ref=='') safely."""
        norm = rel_path.replace("\\", "/").lstrip("./")
        if not norm or norm.startswith("/") or ".." in Path(norm).parts or "\x00" in norm:
            return None, "invalid_snapshot_path"
        if ref == "":
            spec = f":{norm}"
        else:
            validated = _validate_ref(ref)
            spec = f"{validated}:{norm}"
        try:
            content = self._run_git(["show", spec])
        except GitError as exc:
            return None, f"git_show_error: {exc}"
        encoded = content.encode("utf-8", errors="replace")
        if len(encoded) > max_bytes:
            return None, f"exceeds_max_file_bytes ({len(encoded)} > {max_bytes})"
        if is_binary_bytes(encoded):
            return None, "binary_file"
        return content, None

    def get_changeset(
        self,
        *,
        base_ref: str | None = None,
        head_ref: str | None = None,
        staged_only: bool = False,
        include_untracked: bool = True,
        context_lines: int = 3,
    ) -> ChangeSet:
        """Compute a read-only ChangeSet for working tree, staged, or ref-range changes."""
        diff_args = [
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            f"-U{context_lines}",
            "--find-renames",
        ]
        resolved_base = _validate_ref(base_ref) if base_ref else None
        resolved_head = _validate_ref(head_ref) if head_ref else None

        snapshot_ref: str | None = None
        effective_base: str
        effective_head: str

        if staged_only:
            diff_args.append("--cached")
            effective_base = "HEAD"
            effective_head = "INDEX"
            snapshot_ref = ""
        elif resolved_base and resolved_head:
            diff_args.append(f"{resolved_base}...{resolved_head}")
            effective_base = resolved_base
            effective_head = resolved_head
            snapshot_ref = resolved_head
        elif resolved_base:
            diff_args.append(f"{resolved_base}...HEAD")
            effective_base = resolved_base
            effective_head = self.get_current_ref() or "HEAD"
            snapshot_ref = "HEAD"
        elif resolved_head:
            diff_args.append(f"HEAD...{resolved_head}")
            effective_base = self.get_current_ref() or "HEAD"
            effective_head = resolved_head
            snapshot_ref = resolved_head
        else:
            # Working tree vs HEAD when HEAD exists; fallback to unstaged diff on unborn branch.
            try:
                self._run_git(["rev-parse", "--verify", "HEAD"])
                diff_args.append("HEAD")
                effective_base = "HEAD"
            except GitError:
                effective_base = "EMPTY"
            effective_head = "WORKTREE"
            snapshot_ref = None

        diff_args.append("--")
        if self.target_path.is_file() and is_within_root(self.target_path, self.root):
            diff_args.append(self.target_path.relative_to(self.root).as_posix())

        raw_diff = self._run_git(diff_args)
        files = parse_unified_diff(raw_diff)
        untracked = (
            self.get_untracked_files()
            if (include_untracked and not staged_only and not resolved_base and not resolved_head)
            else []
        )

        return ChangeSet(
            base_ref=effective_base,
            head_ref=effective_head,
            snapshot_ref=snapshot_ref,
            raw_diff=raw_diff,
            files=files,
            untracked_files=untracked,
        )
