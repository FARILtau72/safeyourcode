# Contributing to CodeSentinel OSS

Thank you for helping improve CodeSentinel! We welcome bug reports, false-positive cases, new YAML rules, language analyzers, documentation improvements, and test fixtures.

## Development Setup

```bash
git clone https://github.com/FARILtau72/safeyourcode.git
cd safeyourcode
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Running Checks

Before opening a pull request, run:

```bash
ruff check src tests
ruff format --check src tests
pytest -v
codesentinel scan examples/
```

## Contribution Guidelines

1. **Preserve read-only safety:** Never add code that executes target repository scripts, modifies analyzed source files, or uploads code externally without explicit opt-in and disclosure.
2. **Keep false positives low:** Every new rule or analyzer check must ship with both a positive fixture (should trigger) and a negative fixture (clean code that must NOT trigger).
3. **Separate severity and confidence:** Do not inflate confidence to match severity or label speculative findings as `confirmed`.
4. **Redact secrets:** Never commit real credentials or emit unredacted secrets in test assertions, logs, or reports. Construct synthetic token shapes dynamically inside tests.
5. **Small, focused PRs:** Avoid bundling unrelated refactors or unnecessary dependencies.
6. **Honest documentation:** Only document features and agent integrations that are actually implemented and verified.

## Adding a YAML Rule

1. Add a rule entry under `rules/general/`, `rules/python/`, `rules/javascript/`, or `rules/typescript/`.
2. Validate it with `codesentinel rules`.
3. Add positive and negative test coverage in `tests/` and update `tests/test_accuracy_benchmark.py` if adding a benchmarked fixture.

See [docs/rules.md](docs/rules.md) for the rule schema.

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0.
