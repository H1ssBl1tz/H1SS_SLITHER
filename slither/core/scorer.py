"""Unified scorer.

Fuses the signals of one line into a single confidence (0..1). Base signals
(keyword, pattern, structure) combine by noisy-or; reinforcement signals
(entropy) only nudge a score that already has a base. Below the floor, nothing
is emitted, so a keyword alone or a lone high-entropy token produces no finding.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import reduce
from typing import Optional

from ..detectors.base import Signal
from ..model import Category, Confidence

FLOOR = 0.25
HIGH_AT = 0.80
MEDIUM_AT = 0.50


@dataclass(frozen=True)
class ScoredFinding:
    category: Category
    score: float
    confidence: Confidence
    rule_id: str
    value_start: int
    value_end: int
    evidence: tuple[str, ...] = ()  # signals that fired, e.g. "pattern:aws-...=0.85"


def _noisy_or(weights: list[float]) -> float:
    return 1.0 - reduce(lambda acc, w: acc * (1.0 - w), weights, 1.0)


def _confidence(score: float) -> Confidence:
    if score >= HIGH_AT:
        return Confidence.HIGH
    if score >= MEDIUM_AT:
        return Confidence.MEDIUM
    return Confidence.LOW


def score(signals: list[Signal]) -> Optional[ScoredFinding]:
    base = [s for s in signals if not s.reinforcement]
    if not base:
        return None

    p = _noisy_or([s.weight for s in base])
    reinforce = [s for s in signals if s.reinforcement]
    if reinforce:
        r = _noisy_or([s.weight for s in reinforce])
        p = 1.0 - (1.0 - p) * (1.0 - r)

    if p < FLOOR:
        return None

    primary = max(base, key=lambda s: s.weight)
    evidence = tuple(
        f"{s.kind}:{s.rule_id}={s.weight:.2f}"
        for s in sorted(signals, key=lambda s: s.weight, reverse=True)
    )
    return ScoredFinding(
        category=primary.category,
        score=round(p, 4),
        confidence=_confidence(p),
        rule_id=primary.rule_id,
        value_start=primary.start,
        value_end=primary.end,
        evidence=evidence,
    )
