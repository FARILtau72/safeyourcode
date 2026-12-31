"""Clean Python fixture with zero intentional issues."""

from __future__ import annotations


def compute_average(values: list[float]) -> float:
    """Compute arithmetic mean, rejecting empty sequences."""
    if not values:
        raise ValueError("values must not be empty")
    return sum(values) / len(values)


def safe_lookup(mapping: dict[str, int] | None, key: str) -> int:
    """Return mapped value or 0 when mapping or key is absent."""
    if mapping is None:
        return 0
    return mapping.get(key, 0)
