"""Finding normalization, deduplication, redaction enforcement, and ID assignment."""

from __future__ import annotations

from collections import Counter

from codesentinel.models.finding import (
    CONFIDENCE_ORDER,
    SEVERITY_ORDER,
    Category,
    Finding,
)
from codesentinel.utils.redaction import redact_secrets

_CATEGORY_PREFIX: dict[Category, str] = {
    Category.BUG: "BUG",
    Category.SECURITY: "SEC",
    Category.LOGIC: "LOG",
    Category.ERROR_HANDLING: "ERR",
    Category.PERFORMANCE: "PRF",
    Category.MAINTAINABILITY: "MNT",
    Category.CODE_SMELL: "SML",
    Category.STYLE: "STY",
}


def _dedup_fingerprint(finding: Finding) -> tuple[str, int, str]:
    """Compute a semantic fingerprint so overlapping tools don't spam identical line alerts."""
    title_l = finding.title.lower()
    rule_l = (finding.rule_id or "").lower()

    groups: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("eval", ("eval(", "eval()", "b307", "no-eval", "py-sec-exec", "js-sec-eval", "s307")),
        ("exec", ("exec(", "exec()", "s102", "b102")),
        ("shell_true", ("shell=true", "b602", "s602", "py-sec-shell-true")),
        ("os_system", ("os.system", "os.popen", "b605", "s605")),
        ("pickle", ("pickle", "b301", "b403", "s301")),
        ("yaml_load", ("yaml.load", "yaml_load", "py-sec-yaml", "unsafe yaml", "b506", "s506")),
        ("sqli", ("sql injection", "b608", "s608", "sqli")),
        ("md5_sha1", ("md5", "sha1", "sha-1", "b324", "s324")),
        ("mktemp", ("mktemp", "b306", "s306")),
        (
            "swallow_except",
            (
                "py-err-swallow-except",
                "broad exception silently swallowed",
                "try-except-pass",
                "b110",
                "s110",
            ),
        ),
        ("bare_except", ("bare except", "e722", "py-err-bare-except")),
        ("mutable_default", ("mutable default", "b006")),
        ("assign_cond", ("assignment inside conditional", "no-cond-assign")),
        ("self_compare", ("self-comparison", "no-self-compare")),
        ("empty_catch", ("empty catch", "no-empty")),
        ("unreachable", ("unreachable", "no-unreachable")),
    )
    combined = f"{rule_l} {title_l}"
    for group_name, markers in groups:
        if any(m in combined for m in markers):
            return (finding.file, finding.line, group_name)
    return (finding.file, finding.line, f"{finding.category.value}:{title_l[:48]}")


def _redact_finding(finding: Finding, *, redact: bool) -> Finding:
    if not redact:
        return finding
    return finding.model_copy(
        update={
            "title": redact_secrets(finding.title),
            "description": redact_secrets(finding.description),
            "evidence": redact_secrets(finding.evidence),
            "recommendation": redact_secrets(finding.recommendation),
        }
    )


def normalize_findings(
    raw_findings: list[Finding],
    *,
    redact: bool = True,
) -> list[Finding]:
    """Redact, deduplicate, sort deterministically, and assign stable CodeSentinel IDs."""
    # Prefer higher confidence, then higher severity, then built-in/AST rules when deduplicating.
    best_by_key: dict[tuple[str, int, str], Finding] = {}
    for raw in raw_findings:
        cleaned = _redact_finding(raw, redact=redact)
        # Re-validate schema before including in reports.
        validated = Finding.model_validate(cleaned.model_dump())
        fp = _dedup_fingerprint(validated)
        existing = best_by_key.get(fp)
        if existing is None:
            best_by_key[fp] = validated
            continue
        new_rank = (
            CONFIDENCE_ORDER[validated.confidence],
            SEVERITY_ORDER[validated.severity],
            1 if validated.source in {"python-ast", "secret-scanner", "js-ts-builtin"} else 0,
        )
        old_rank = (
            CONFIDENCE_ORDER[existing.confidence],
            SEVERITY_ORDER[existing.severity],
            1 if existing.source in {"python-ast", "secret-scanner", "js-ts-builtin"} else 0,
        )
        if new_rank > old_rank:
            # Preserve unique reference links from the replaced finding.
            merged_refs = list(dict.fromkeys([*validated.references, *existing.references]))[:10]
            best_by_key[fp] = validated.model_copy(update={"references": merged_refs})
        else:
            merged_refs = list(dict.fromkeys([*existing.references, *validated.references]))[:10]
            best_by_key[fp] = existing.model_copy(update={"references": merged_refs})

    ordered = sorted(
        best_by_key.values(),
        key=lambda f: (
            -SEVERITY_ORDER[f.severity],
            -CONFIDENCE_ORDER[f.confidence],
            f.file,
            f.line,
            f.title,
        ),
    )

    counters: Counter[str] = Counter()
    finalized: list[Finding] = []
    for item in ordered:
        prefix = _CATEGORY_PREFIX.get(item.category, "GEN")
        counters[prefix] += 1
        finalized.append(item.model_copy(update={"id": f"CS-{prefix}-{counters[prefix]:03d}"}))
    return finalized
