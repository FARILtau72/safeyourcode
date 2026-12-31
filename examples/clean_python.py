"""Example clean Python module that should produce zero CodeSentinel findings."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Item:
    name: str
    price_cents: int
    quantity: int


def calculate_total_cents(items: list[Item] | None = None) -> int:
    """Return total cost in cents for a sequence of items."""
    if not items:
        return 0
    total = 0
    for item in items:
        if item.price_cents < 0 or item.quantity < 0:
            raise ValueError("Item price and quantity must be non-negative.")
        total += item.price_cents * item.quantity
    return total
