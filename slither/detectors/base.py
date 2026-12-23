"""Detector contract.

A detector reads one line of text and emits zero or more Signals. A Signal is a
piece of evidence, not a verdict: the scorer fuses signals into a single
confidence. ``reinforcement`` signals (entropy) only count when a base signal is
also present.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..model import Category


@dataclass(frozen=True)
class Signal:
    kind: str  # "keyword" | "pattern" | "structure" | "entropy"
    rule_id: str
    category: Category
    weight: float  # 0..1 contribution to the score
    start: int  # char offset of the sensitive value in the line
    end: int
    reinforcement: bool = False  # entropy-style: only counts beside a base signal
