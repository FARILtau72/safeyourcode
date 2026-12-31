"""Typer CLI entry point for CodeSentinel OSS."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Literal

import typer

from codesentinel import __version__
from codesentinel.analyzers.registry import discover_external_tools
from codesentinel.analyzers.rule_engine import default_rules_dir, load_rules_from_dirs
from codesentinel.core.config_loader import ConfigError, load_config
from codesentinel.core.engine import CodeSentinelEngine, EngineError, ReportMode
from codesentinel.models.finding import SEVERITY_ORDER, QualityReport, Severity
from codesentinel.reporters.json_reporter import JsonReporter
from codesentinel.reporters.markdown_reporter import MarkdownReporter
from codesentinel.utils.git import GitError

app = typer.Typer(
    name="codesentinel",
    help=(
        "CodeSentinel OSS — read-only code review, bug detection, security analysis, "
        "PR explanation, and regression test planning toolkit."
    ),
    no_args_is_help=True,
    add_completion=False,
)

OutputFormat = Literal["markdown", "json"]


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"CodeSentinel {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = False,
) -> None:
    """CodeSentinel CLI root options."""


def _prepare_engine(
    target: Path,
    *,
    config_path: Path | None,
    ai: bool | None,
    provider: str | None,
    model: str | None,
    allow_repo_config: bool,
    trust_repo_config: bool,
) -> CodeSentinelEngine:
    resolved_target = target.resolve()
    if not resolved_target.exists():
        typer.echo(f"Error: Target path does not exist: {target}", err=True)
        raise typer.Exit(code=2)

    engine = CodeSentinelEngine(
        resolved_target,
        config_path=config_path,
        trust_repo_config=trust_repo_config,
    )
    cfg = engine.config
    if ai is True:
        cfg.ai.enabled = True
        if cfg.ai.provider == "none":
            cfg.ai.provider = "openai_compat"
    elif ai is False:
        cfg.ai.enabled = False
    if provider is not None:
        normalized_provider = provider.strip().lower()
        if normalized_provider not in {"none", "openai_compat", "anthropic"}:
            typer.echo(
                f"Error: Unsupported provider '{provider}'. Choose none, openai_compat, or anthropic.",
                err=True,
            )
            raise typer.Exit(code=2)
        cfg.ai.provider = normalized_provider  # type: ignore[assignment]
        if normalized_provider == "anthropic" and cfg.ai.api_key_env == "CODESENTINEL_API_KEY":
            cfg.ai.api_key_env = "ANTHROPIC_API_KEY"
        if normalized_provider != "none" and ai is not False:
            cfg.ai.enabled = True
    if model is not None:
        cfg.ai.model = model
    if allow_repo_config:
        cfg.analyzers.allow_repo_config = True

    return engine


def _emit_report(
    report: QualityReport,
    *,
    output_format: OutputFormat | None,
    output_file: Path | None,
    include_tool_status: bool,
    fail_on: Severity | None,
) -> None:
    fmt = output_format or "markdown"
    reporter = JsonReporter() if fmt == "json" else MarkdownReporter()
    rendered = reporter.render(report, include_tool_status=include_tool_status)

    if output_file is not None:
        try:
            output_file.parent.mkdir(parents=True, exist_ok=True)
            output_file.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            typer.echo(f"Error: Failed to write report to {output_file}: {exc}", err=True)
            raise typer.Exit(code=2) from exc
        typer.echo(f"Report written to {output_file}", err=True)
    else:
        typer.echo(rendered, nl=False)

    if report.ai_disclosure:
        typer.echo(f"[privacy] {report.ai_disclosure}", err=True)

    if fail_on is not None:
        threshold = SEVERITY_ORDER[fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in report.findings):
            raise typer.Exit(code=1)


def _execute_command(
    *,
    target: Path,
    mode: ReportMode,
    use_git_diff: bool,
    base_ref: str | None = None,
    head_ref: str | None = None,
    staged: bool = False,
    diff_only: bool = True,
    security_only: bool = False,
    include_pr_summary: bool = False,
    include_test_plan: bool = False,
    output_format: OutputFormat | None = None,
    output_file: Path | None = None,
    config_path: Path | None = None,
    ai: bool | None = None,
    provider: str | None = None,
    model: str | None = None,
    fail_on: Severity | None = None,
    allow_repo_config: bool = False,
    trust_repo_config: bool = False,
    ack_ai_disclosure: bool = False,
) -> None:
    try:
        engine = _prepare_engine(
            target,
            config_path=config_path,
            ai=ai,
            provider=provider,
            model=model,
            allow_repo_config=allow_repo_config,
            trust_repo_config=trust_repo_config,
        )
        effective_format: OutputFormat = output_format or engine.config.report.format
        effective_fail_on = fail_on if fail_on is not None else engine.config.analysis.fail_on
        report = engine.run(
            mode=mode,
            use_git_diff=use_git_diff,
            base_ref=base_ref,
            head_ref=head_ref,
            staged_only=staged,
            diff_only=diff_only,
            security_only=security_only,
            include_pr_summary=include_pr_summary,
            include_test_plan=include_test_plan,
            ack_ai_disclosure=ack_ai_disclosure,
        )
    except (ConfigError, EngineError, GitError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    _emit_report(
        report,
        output_format=effective_format,
        output_file=output_file,
        include_tool_status=engine.config.report.include_tool_status,
        fail_on=effective_fail_on,
    )


@app.command()
def review(
    path: Annotated[Path, typer.Argument(help="Repository directory or file to review.")] = Path(
        "."
    ),
    base: Annotated[
        str | None,
        typer.Option("--base", help="Base Git ref for branch/PR comparison (e.g. main)."),
    ] = None,
    head: Annotated[
        str | None, typer.Option("--head", help="Head Git ref for branch/PR comparison.")
    ] = None,
    staged: Annotated[
        bool, typer.Option("--staged", help="Review only staged Git changes.")
    ] = False,
    full_file: Annotated[
        bool,
        typer.Option(
            "--full-file", help="Report issues across entire changed files, not only added lines."
        ),
    ] = False,
    output_format: Annotated[
        OutputFormat | None, typer.Option("--format", "-f", help="Output format: markdown or json.")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write report to a file path.")
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Path to a YAML configuration file.")
    ] = None,
    ai: Annotated[
        bool | None,
        typer.Option("--ai/--no-ai", help="Opt in to or disable optional external AI review."),
    ] = None,
    provider: Annotated[
        str | None,
        typer.Option("--provider", help="AI provider: none, openai_compat, or anthropic."),
    ] = None,
    model: Annotated[
        str | None, typer.Option("--model", help="Optional AI model override.")
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option("--fail-on", help="Exit 1 if any finding meets or exceeds severity."),
    ] = None,
    allow_repo_config: Annotated[
        bool,
        typer.Option(
            "--allow-repo-config",
            help="Allow loading repo ESLint/TS/Ruff configs (off by default for safety).",
        ),
    ] = False,
    trust_repo_config: Annotated[
        bool,
        typer.Option(
            "--trust-repo-config",
            help="Trust sensitive keys (ai, allow_repo_config, custom_rule_dirs) in auto-loaded repo .codesentinel.yaml.",
        ),
    ] = False,
    ack_ai_disclosure: Annotated[
        bool,
        typer.Option(
            "--ack-ai-disclosure",
            help="Acknowledge external AI data-flow disclosure when require_disclosure_ack is enabled.",
        ),
    ] = False,
) -> None:
    """Review Git changes (working tree, staged, or ref range) in read-only mode."""
    _execute_command(
        target=path,
        mode="review",
        use_git_diff=True,
        base_ref=base,
        head_ref=head,
        staged=staged,
        diff_only=not full_file,
        output_format=output_format,
        output_file=output,
        config_path=config,
        ai=ai,
        provider=provider,
        model=model,
        fail_on=fail_on,
        allow_repo_config=allow_repo_config,
        trust_repo_config=trust_repo_config,
        ack_ai_disclosure=ack_ai_disclosure,
    )


@app.command()
def scan(
    path: Annotated[
        Path, typer.Argument(help="Directory or file to scan (does not require Git).")
    ] = Path("."),
    security_only: Annotated[
        bool, typer.Option("--security-only", help="Report only security findings.")
    ] = False,
    output_format: Annotated[
        OutputFormat | None, typer.Option("--format", "-f", help="Output format: markdown or json.")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write report to a file path.")
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Path to a YAML configuration file.")
    ] = None,
    ai: Annotated[
        bool | None,
        typer.Option("--ai/--no-ai", help="Opt in to or disable optional external AI review."),
    ] = None,
    provider: Annotated[
        str | None,
        typer.Option("--provider", help="AI provider: none, openai_compat, or anthropic."),
    ] = None,
    model: Annotated[
        str | None, typer.Option("--model", help="Optional AI model override.")
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option("--fail-on", help="Exit 1 if any finding meets or exceeds severity."),
    ] = None,
    allow_repo_config: Annotated[
        bool, typer.Option("--allow-repo-config", help="Allow loading repo ESLint/TS/Ruff configs.")
    ] = False,
    trust_repo_config: Annotated[
        bool,
        typer.Option(
            "--trust-repo-config",
            help="Trust sensitive keys in auto-loaded repo .codesentinel.yaml.",
        ),
    ] = False,
    ack_ai_disclosure: Annotated[
        bool,
        typer.Option(
            "--ack-ai-disclosure",
            help="Acknowledge external AI data-flow disclosure when require_disclosure_ack is enabled.",
        ),
    ] = False,
) -> None:
    """Scan all scoped Python, JavaScript, and TypeScript files statically."""
    _execute_command(
        target=path,
        mode="security" if security_only else "scan",
        use_git_diff=False,
        diff_only=False,
        security_only=security_only,
        output_format=output_format,
        output_file=output,
        config_path=config,
        ai=ai,
        provider=provider,
        model=model,
        fail_on=fail_on,
        allow_repo_config=allow_repo_config,
        trust_repo_config=trust_repo_config,
        ack_ai_disclosure=ack_ai_disclosure,
    )


@app.command()
def security(
    path: Annotated[
        Path, typer.Argument(help="Repository directory or file to inspect for security issues.")
    ] = Path("."),
    diff: Annotated[
        bool,
        typer.Option("--diff", help="Restrict analysis to Git diff changes instead of full scan."),
    ] = False,
    base: Annotated[
        str | None, typer.Option("--base", help="Base Git ref (when using --diff).")
    ] = None,
    head: Annotated[
        str | None, typer.Option("--head", help="Head Git ref (when using --diff).")
    ] = None,
    output_format: Annotated[
        OutputFormat | None, typer.Option("--format", "-f", help="Output format: markdown or json.")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write report to a file path.")
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Path to a YAML configuration file.")
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option("--fail-on", help="Exit 1 if any finding meets or exceeds severity."),
    ] = None,
    allow_repo_config: Annotated[
        bool, typer.Option("--allow-repo-config", help="Allow loading repo ESLint/TS/Ruff configs.")
    ] = False,
    trust_repo_config: Annotated[
        bool,
        typer.Option(
            "--trust-repo-config",
            help="Trust sensitive keys in auto-loaded repo .codesentinel.yaml.",
        ),
    ] = False,
) -> None:
    """Run focused security checks (secrets, injection, unsafe APIs, weak crypto)."""
    _execute_command(
        target=path,
        mode="security",
        use_git_diff=diff,
        base_ref=base,
        head_ref=head,
        diff_only=diff,
        security_only=True,
        output_format=output_format,
        output_file=output,
        config_path=config,
        fail_on=fail_on,
        allow_repo_config=allow_repo_config,
        trust_repo_config=trust_repo_config,
    )


@app.command(name="explain-pr")
def explain_pr(
    path: Annotated[Path, typer.Argument(help="Git repository directory.")] = Path("."),
    base: Annotated[
        str | None, typer.Option("--base", help="Base Git ref for PR comparison (e.g. main).")
    ] = None,
    head: Annotated[
        str | None, typer.Option("--head", help="Head Git ref for PR comparison.")
    ] = None,
    staged: Annotated[bool, typer.Option("--staged", help="Analyze staged Git changes.")] = False,
    output_format: Annotated[
        OutputFormat | None, typer.Option("--format", "-f", help="Output format: markdown or json.")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write report to a file path.")
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Path to a YAML configuration file.")
    ] = None,
    trust_repo_config: Annotated[
        bool,
        typer.Option(
            "--trust-repo-config",
            help="Trust sensitive keys in auto-loaded repo .codesentinel.yaml.",
        ),
    ] = False,
) -> None:
    """Summarize Git diff changes, affected components, regression risks, and test ideas."""
    _execute_command(
        target=path,
        mode="explain_pr",
        use_git_diff=True,
        base_ref=base,
        head_ref=head,
        staged=staged,
        diff_only=True,
        include_pr_summary=True,
        include_test_plan=True,
        output_format=output_format,
        output_file=output,
        config_path=config,
        trust_repo_config=trust_repo_config,
    )


@app.command(name="test-plan")
def test_plan(
    path: Annotated[Path, typer.Argument(help="Repository directory or file.")] = Path("."),
    full: Annotated[
        bool,
        typer.Option("--full", help="Plan tests across all scoped files instead of only Git diff."),
    ] = False,
    base: Annotated[
        str | None, typer.Option("--base", help="Base Git ref for diff-based planning.")
    ] = None,
    head: Annotated[
        str | None, typer.Option("--head", help="Head Git ref for diff-based planning.")
    ] = None,
    output_format: Annotated[
        OutputFormat | None, typer.Option("--format", "-f", help="Output format: markdown or json.")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write report to a file path.")
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Path to a YAML configuration file.")
    ] = None,
    trust_repo_config: Annotated[
        bool,
        typer.Option(
            "--trust-repo-config",
            help="Trust sensitive keys in auto-loaded repo .codesentinel.yaml.",
        ),
    ] = False,
) -> None:
    """Generate a read-only regression test plan without executing untrusted tests."""
    _execute_command(
        target=path,
        mode="test_plan",
        use_git_diff=not full,
        base_ref=base,
        head_ref=head,
        diff_only=not full,
        include_test_plan=True,
        output_format=output_format,
        output_file=output,
        config_path=config,
        trust_repo_config=trust_repo_config,
    )


@app.command()
def report(
    path: Annotated[Path, typer.Argument(help="Repository directory or file.")] = Path("."),
    full: Annotated[
        bool, typer.Option("--full", help="Run a full repository scan instead of Git diff mode.")
    ] = False,
    base: Annotated[
        str | None, typer.Option("--base", help="Base Git ref when running in diff mode.")
    ] = None,
    head: Annotated[
        str | None, typer.Option("--head", help="Head Git ref when running in diff mode.")
    ] = None,
    staged: Annotated[
        bool, typer.Option("--staged", help="Analyze staged Git changes when in diff mode.")
    ] = False,
    output_format: Annotated[
        OutputFormat | None, typer.Option("--format", "-f", help="Output format: markdown or json.")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write report to a file path.")
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Path to a YAML configuration file.")
    ] = None,
    ai: Annotated[
        bool | None,
        typer.Option("--ai/--no-ai", help="Opt in to or disable optional external AI review."),
    ] = None,
    provider: Annotated[
        str | None,
        typer.Option("--provider", help="AI provider: none, openai_compat, or anthropic."),
    ] = None,
    model: Annotated[
        str | None, typer.Option("--model", help="Optional AI model override.")
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option("--fail-on", help="Exit 1 if any finding meets or exceeds severity."),
    ] = None,
    allow_repo_config: Annotated[
        bool, typer.Option("--allow-repo-config", help="Allow loading repo ESLint/TS/Ruff configs.")
    ] = False,
    trust_repo_config: Annotated[
        bool,
        typer.Option(
            "--trust-repo-config",
            help="Trust sensitive keys in auto-loaded repo .codesentinel.yaml.",
        ),
    ] = False,
    ack_ai_disclosure: Annotated[
        bool,
        typer.Option(
            "--ack-ai-disclosure",
            help="Acknowledge external AI data-flow disclosure when require_disclosure_ack is enabled.",
        ),
    ] = False,
) -> None:
    """Generate a consolidated CodeSentinel quality report (summary, findings, test plan, tool status)."""
    _execute_command(
        target=path,
        mode="report",
        use_git_diff=not full,
        base_ref=base,
        head_ref=head,
        staged=staged,
        diff_only=not full,
        include_pr_summary=not full,
        include_test_plan=True,
        output_format=output_format,
        output_file=output,
        config_path=config,
        ai=ai,
        provider=provider,
        model=model,
        fail_on=fail_on,
        allow_repo_config=allow_repo_config,
        trust_repo_config=trust_repo_config,
        ack_ai_disclosure=ack_ai_disclosure,
    )


@app.command()
def tools(
    as_json: Annotated[
        bool, typer.Option("--json", help="Emit tool availability as JSON.")
    ] = False,
) -> None:
    """Inspect installed optional static analyzers and display installation hints."""
    statuses = discover_external_tools()
    if as_json:
        typer.echo(json.dumps([s.model_dump(mode="json") for s in statuses], indent=2))
        return
    typer.echo("CodeSentinel External Analyzer Status:")
    for st in statuses:
        marker = "INSTALLED" if st.available else "MISSING  "
        typer.echo(f"  - {st.name:<10} [{marker}] {st.message}")


@app.command()
def rules(
    path: Annotated[
        Path,
        typer.Argument(help="Repository root (used to include custom_rule_dirs if configured)."),
    ] = Path("."),
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Path to a YAML configuration file.")
    ] = None,
    trust_repo_config: Annotated[
        bool,
        typer.Option(
            "--trust-repo-config",
            help="Trust custom_rule_dirs in auto-loaded repo .codesentinel.yaml.",
        ),
    ] = False,
    as_json: Annotated[
        bool, typer.Option("--json", help="Emit loaded rule catalog as JSON.")
    ] = False,
) -> None:
    """List built-in and configured declarative YAML rules."""
    dirs: list[Path] = []
    warnings: list[str] = []
    bundled = default_rules_dir()
    if bundled:
        dirs.append(bundled)
    else:
        warnings.append("Bundled YAML rules directory was not found.")
    search_root = path.resolve() if path.is_dir() else path.resolve().parent
    if search_root.is_dir():
        try:
            cfg, _, cfg_warnings = load_config(
                search_root,
                config,
                trust_repo_config=trust_repo_config,
            )
            warnings.extend(cfg_warnings)
            for custom in cfg.analysis.custom_rule_dirs:
                cp = Path(custom)
                dirs.append(cp if cp.is_absolute() else (search_root / cp))
        except ConfigError as exc:
            msg = f"Could not load repo config ({exc}); showing bundled rules only."
            warnings.append(msg)
            if not as_json:
                typer.echo(f"Warning: {msg}", err=True)

    loaded, load_warnings = load_rules_from_dirs(dirs)
    warnings.extend(load_warnings)
    if as_json:
        data = [r.model_dump(mode="json") for r, _ in loaded]
        typer.echo(json.dumps({"rules": data, "warnings": warnings}, indent=2))
        return
    typer.echo(f"Loaded {len(loaded)} declarative YAML rule(s):")
    for rule, _ in loaded:
        langs = ",".join(rule.languages)
        typer.echo(f"  - {rule.id:<20} [{rule.severity.value:<13}] ({langs}) {rule.title}")
    for w in warnings:
        typer.echo(f"Warning: {w}", err=True)
