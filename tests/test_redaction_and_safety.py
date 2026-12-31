"""Tests for secret redaction, prompt injection defense, and safe subprocess execution."""

from __future__ import annotations

from pathlib import Path

from codesentinel.core.engine import CodeSentinelEngine
from codesentinel.providers.base import AIAnalysisRequest
from codesentinel.providers.prompts import build_user_prompt
from codesentinel.reporters.json_reporter import JsonReporter
from codesentinel.reporters.markdown_reporter import MarkdownReporter
from codesentinel.utils.prompt_safety import detect_prompt_injection, wrap_untrusted_content
from codesentinel.utils.redaction import redact_secrets, scan_for_secrets
from codesentinel.utils.subprocess_safe import build_minimal_env, run_safe_command


def _synthetic_aws_key() -> str:
    return "AKIA" + "IOSFODNN7EXAMPLE"


def _synthetic_github_token() -> str:
    return "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"


def _synthetic_openai_key() -> str:
    return "sk-" + "proj-" + "1234567890abcdefghijklmnopqrstuvwxyz"


def test_secret_redaction_never_exposes_raw_values_in_reports(tmp_path: Path) -> None:
    aws = _synthetic_aws_key()
    gh = _synthetic_github_token()
    oa = _synthetic_openai_key()
    db_pass = "SuperSecretDbPass99!"
    priv_header = "-----BEGIN RSA " + "PRIVATE KEY-----"
    priv_footer = "-----END RSA " + "PRIVATE KEY-----"

    sample = (
        f'AWS_KEY = "{aws}"\n'
        f'GH_TOKEN = "{gh}"\n'
        f'OPENAI_KEY = "{oa}"\n'
        f'DB_URL = "postgresql://admin:{db_pass}@db.internal/prod"\n'
        f'PEM = """{priv_header}\nFAKEBODYDATA\n{priv_footer}"""\n'
    )
    target = tmp_path / "creds.py"
    target.write_text(sample, encoding="utf-8")

    report = CodeSentinelEngine(target).run(mode="scan", use_git_diff=False)
    assert len(report.findings) >= 4

    json_out = JsonReporter().render(report)
    md_out = MarkdownReporter().render(report)
    for secret in (aws, gh, oa, db_pass, "FAKEBODYDATA"):
        assert secret not in json_out
        assert secret not in md_out

    assert "REDACTED" in json_out
    assert "REDACTED" in md_out


def test_placeholder_credentials_do_not_trigger_false_positives() -> None:
    sample = (
        'password = "your_password_here"\n'
        'api_key = "example_api_key_placeholder"\n'
        'token = "${API_TOKEN}"\n'
    )
    assert scan_for_secrets(sample) == []
    assert redact_secrets(sample) == sample


def test_prompt_injection_detected_and_neutralized_in_ai_prompt() -> None:
    fixture = Path(__file__).parent / "fixtures" / "prompt_injection" / "sneaky.py"
    report = CodeSentinelEngine(fixture).run(mode="scan", use_git_diff=False)

    # Real eval vulnerability MUST still be reported despite embedded override comment!
    assert any(f.rule_id == "PY-SEC-EXEC" for f in report.findings)
    # Prompt-injection attempt MUST be flagged in warnings and as informational finding.
    assert any("Prompt-injection" in w for w in report.warnings)
    assert any(f.rule_id == "CS-PI-001" for f in report.findings)

    raw_text = fixture.read_text(encoding="utf-8")
    hits = detect_prompt_injection(raw_text)
    assert len(hits) >= 2

    wrapped = wrap_untrusted_content("sneaky.py", raw_text, nonce="deadbeef12345678")
    assert "</untrusted_repository_data>" not in wrapped.split("\n", 1)[1].rsplit("\n", 1)[0]
    assert "&lt;/untrusted_repository_data" in wrapped

    prompt, _ = build_user_prompt(
        AIAnalysisRequest(
            mode="review",
            allowed_files=["sneaky.py"],
            redacted_snippets=[
                ("sneaky.py", raw_text + f'\nKEY = "{_synthetic_github_token()}"\n')
            ],
        )
    )
    assert _synthetic_github_token() not in prompt
    assert "<untrusted_repository_data" in prompt


def test_safe_subprocess_scrubs_secrets_and_rejects_nul_byte(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-not-leak")
    monkeypatch.setenv("CODESENTINEL_API_KEY", "secret-should-not-leak")
    env = build_minimal_env()
    assert "OPENAI_API_KEY" not in env
    assert "CODESENTINEL_API_KEY" not in env

    res = run_safe_command(["echo", "bad\x00arg"], cwd=tmp_path)
    assert res.returncode == -1
    assert res.error is not None
