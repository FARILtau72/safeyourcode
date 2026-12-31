"""Safe subprocess execution helpers preventing shell injection and secret leakage."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

_SAFE_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
        "USER",
        "LOGNAME",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "NODE_PATH",
        "VIRTUAL_ENV",
        "SYSTEMROOT",  # Windows compatibility
        "WINDIR",
        "PATHEXT",
        "APPDATA",
        "LOCALAPPDATA",
        "USERPROFILE",
    }
)


@dataclass(frozen=True)
class CommandResult:
    """Result of executing an external command safely."""

    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    error: str | None = None


def find_system_binary(name: str) -> str | None:
    """Locate an executable on system PATH, ignoring relative repo directories."""
    if not name or os.sep in name or (os.altsep and os.altsep in name):
        return None
    raw_path = os.environ.get("PATH", "")
    # Strip empty/relative PATH segments (like "." or "./node_modules/.bin").
    safe_entries = [entry for entry in raw_path.split(os.pathsep) if entry and os.path.isabs(entry)]
    if not safe_entries:
        return None
    return shutil.which(name, path=os.pathsep.join(safe_entries))


def build_minimal_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build a stripped subprocess environment without API keys or tokens."""
    env = {k: v for k, v in os.environ.items() if k in _SAFE_ENV_KEYS}
    if extra:
        env.update(extra)
    return env


def run_safe_command(
    args: Sequence[str],
    *,
    cwd: Path,
    timeout_seconds: int = 30,
    extra_env: dict[str, str] | None = None,
) -> CommandResult:
    """Execute a command strictly with shell=False and a scrubbed environment."""
    if not args:
        return CommandResult(
            args=(),
            returncode=-1,
            stdout="",
            stderr="",
            error="Refusing to run empty command arguments.",
        )

    cmd_list = [str(a) for a in args]
    # Reject NUL bytes in any argument.
    if any("\x00" in part for part in cmd_list):
        return CommandResult(
            args=tuple(cmd_list),
            returncode=-1,
            stdout="",
            stderr="",
            error="Refusing to execute command containing NUL byte.",
        )

    env = build_minimal_env(extra_env)
    try:
        completed = subprocess.run(
            cmd_list,
            cwd=str(cwd),
            env=env,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
        return CommandResult(
            args=tuple(cmd_list),
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        return CommandResult(
            args=tuple(cmd_list),
            returncode=-1,
            stdout=stdout,
            stderr=stderr,
            timed_out=True,
            error=f"Command timed out after {timeout_seconds}s.",
        )
    except OSError as exc:
        return CommandResult(
            args=tuple(cmd_list),
            returncode=-1,
            stdout="",
            stderr="",
            error=f"Failed to execute command: {exc}",
        )
