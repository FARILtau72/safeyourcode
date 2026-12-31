# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes (best-effort OSS maintenance) |

## Security Model & Boundaries

CodeSentinel is designed to inspect potentially untrusted repositories safely:

- **Read-only by default:** No automatic edits, commits, pushes, or `--fix` flags.
- **No repository code execution:** Does not import target Python modules, run untrusted tests, resolve `./node_modules/.bin`, or load repo ESLint/`tsconfig.json` plugins unless the user explicitly passes `--allow-repo-config`.
- **Safe subprocess handling:** Uses `shell=False`, strips relative `PATH` entries, rejects NUL bytes, validates Git refs, passes `--no-ext-diff` and `--no-textconv`, and strips API keys from child environments.
- **External AI opt-in:** Disabled by default. When explicitly enabled, secrets are redacted, non-local plain HTTP endpoints are refused, payloads are bounded and wrapped in nonce-delimited `<untrusted_repository_data>` tags, and a disclosure notice is emitted.
- **Secret redaction:** Credential patterns are masked in findings, evidence snippets, warnings, and reports.

Note: Automated secret scanning and prompt-injection filtering are defense-in-depth measures and cannot guarantee detection of every obfuscated secret or novel jailbreak payload.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for suspected security vulnerabilities (such as command injection, path traversal, symlink escape, secret leakage, or unintended code execution).

Instead, use GitHub's **Private Vulnerability Reporting** feature on the repository Security tab (`Security -> Report a vulnerability`), or contact the repository maintainer privately via GitHub.

Include:
1. A concise description of the vulnerability and impact.
2. Minimal reproduction steps (using synthetic data only — never real secrets).
3. Affected version and environment (OS, Python version, installed external tools).

We aim to acknowledge reports promptly, validate the issue, and coordinate a fix before public disclosure.
