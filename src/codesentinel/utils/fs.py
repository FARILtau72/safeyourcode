"""Filesystem scope enforcement, language detection, and safe file reading."""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Iterable
from pathlib import Path

LANGUAGE_BY_EXTENSION: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "typescript",
}

ALWAYS_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "dist",
        "build",
    }
)


def detect_language(path: str | Path) -> str | None:
    """Map a file extension to a supported CodeSentinel language name."""
    suffix = Path(path).suffix.lower()
    return LANGUAGE_BY_EXTENSION.get(suffix)


def is_within_root(candidate: Path, root: Path) -> bool:
    """Return True if candidate resolves strictly inside root (blocking symlink escapes)."""
    try:
        resolved_root = root.resolve(strict=True)
        resolved_candidate = candidate.resolve(strict=False)
        return resolved_candidate.is_relative_to(resolved_root)
    except OSError:
        return False


def matches_exclude(rel_posix: str, patterns: Iterable[str]) -> bool:
    """Check whether a relative POSIX path matches any configured exclude glob."""
    parts = rel_posix.split("/")
    for pattern in patterns:
        norm = pattern.replace("\\", "/").lstrip("./")
        if fnmatch.fnmatch(rel_posix, norm):
            return True
        # Handle directory prefix globs like "dist/**" or "**/dist/**".
        if norm.endswith("/**"):
            prefix = norm[:-3]
            if prefix.startswith("**/"):
                inner = prefix[3:]
                if inner in parts:
                    return True
            elif rel_posix == prefix or rel_posix.startswith(prefix + "/"):
                return True
        if "/" not in norm and fnmatch.fnmatch(parts[-1], norm):
            return True
    return False


def is_binary_bytes(sample: bytes) -> bool:
    """Heuristic check for binary files using NUL byte detection."""
    return b"\x00" in sample[:8192]


def read_text_safe(
    path: Path,
    *,
    root: Path,
    max_bytes: int = 524_288,
) -> tuple[str | None, str | None]:
    """Safely read a UTF-8 text file within root scope.

    Returns (content, skip_reason). Exactly one of the two will normally be populated.
    """
    if not is_within_root(path, root):
        return None, "outside_repository_scope"
    try:
        stat = path.stat()
    except OSError as exc:
        return None, f"unreadable: {exc}"
    if not path.is_file():
        return None, "not_a_regular_file"
    if stat.st_size > max_bytes:
        return None, f"exceeds_max_file_bytes ({stat.st_size} > {max_bytes})"

    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"read_error: {exc}"

    if is_binary_bytes(raw):
        return None, "binary_file"

    return raw.decode("utf-8", errors="replace"), None


def iter_scoped_files(
    target: Path,
    *,
    root: Path,
    allowed_languages: set[str],
    exclude_paths: Iterable[str],
    max_files: int = 500,
    max_file_bytes: int = 524_288,
) -> tuple[list[tuple[Path, str, str]], list[str]]:
    """Collect supported source files within root scope.

    Returns (files, warnings), where each file tuple is (abs_path, rel_posix, language).
    """
    warnings: list[str] = []
    results: list[tuple[Path, str, str]] = []
    resolved_root = root.resolve()
    resolved_target = target.resolve()

    if not is_within_root(resolved_target, resolved_root):
        warnings.append(f"Target path is outside repository root and was skipped: {target}")
        return results, warnings

    if resolved_target.is_file():
        lang = detect_language(resolved_target)
        if lang and lang in allowed_languages:
            rel = resolved_target.relative_to(resolved_root).as_posix()
            if resolved_target.stat().st_size <= max_file_bytes:
                results.append((resolved_target, rel, lang))
            else:
                warnings.append(f"Skipped oversized file: {rel}")
        return results, warnings

    exclude_list = list(exclude_paths)
    for dirpath, dirnames, filenames in os.walk(resolved_target, followlinks=False):
        current_dir = Path(dirpath)
        # Prune excluded directories in-place for speed.
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in ALWAYS_EXCLUDED_DIRS:
                continue
            child = current_dir / d
            if child.is_symlink():
                continue
            rel_dir = child.relative_to(resolved_root).as_posix()
            if matches_exclude(rel_dir, exclude_list) or matches_exclude(
                rel_dir + "/x", exclude_list
            ):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if len(results) >= max_files:
                warnings.append(
                    f"Reached max_files limit ({max_files}); remaining files were not scanned."
                )
                return results, warnings
            candidate = current_dir / filename
            if candidate.is_symlink() and not is_within_root(candidate, resolved_root):
                warnings.append(f"Skipped symlink pointing outside repository: {filename}")
                continue
            lang = detect_language(candidate)
            if not lang or lang not in allowed_languages:
                continue
            rel = candidate.relative_to(resolved_root).as_posix()
            if matches_exclude(rel, exclude_list):
                continue
            try:
                size = candidate.stat().st_size
            except OSError:
                continue
            if size > max_file_bytes:
                warnings.append(f"Skipped oversized file ({size} bytes): {rel}")
                continue
            results.append((candidate, rel, lang))

    return results, warnings


def extract_snippet(content: str, line: int, context_lines: int = 2) -> str:
    """Extract a bounded line-numbered context snippet around a 1-indexed line."""
    lines = content.splitlines()
    if not lines:
        return ""
    idx = max(0, min(line - 1, len(lines) - 1))
    start = max(0, idx - context_lines)
    end = min(len(lines), idx + context_lines + 1)
    snippet_lines = [f"{n}: {lines[n - 1]}" for n in range(start + 1, end + 1)]
    return "\n".join(snippet_lines)
