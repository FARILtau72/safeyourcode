"""Safety, filesystem, Git, redaction, and prompt-defense utilities."""

from codesentinel.utils.fs import (
    detect_language,
    is_within_root,
    iter_scoped_files,
    read_text_safe,
)
from codesentinel.utils.git import GitError, GitRepository
from codesentinel.utils.prompt_safety import (
    PromptInjectionHit,
    detect_prompt_injection,
    wrap_untrusted_content,
)
from codesentinel.utils.redaction import SecretMatch, redact_secrets, scan_for_secrets
from codesentinel.utils.subprocess_safe import CommandResult, find_system_binary, run_safe_command

__all__ = [
    "CommandResult",
    "GitError",
    "GitRepository",
    "PromptInjectionHit",
    "SecretMatch",
    "detect_language",
    "detect_prompt_injection",
    "find_system_binary",
    "is_within_root",
    "iter_scoped_files",
    "read_text_safe",
    "redact_secrets",
    "run_safe_command",
    "scan_for_secrets",
    "wrap_untrusted_content",
]
