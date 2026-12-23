"""Entropy detector.

Shannon entropy over candidate tokens. Reinforcement only: a high-entropy token
on its own is not a finding (UUIDs, hashes, session ids are high-entropy and
benign), so these signals count only when a base signal is present.
"""

from __future__ import annotations

import math
import re

from ..model import Category
from .base import Signal
from .loader import Ruleset

_TOKEN = re.compile(r"[A-Za-z0-9+/_\-=.]{12,256}")
_MIN_ENTROPY = 3.5  # bits per char
_WEIGHT = 0.15


def shannon(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _mixed(s: str) -> bool:
    return any(c.isalpha() for c in s) and any(c.isdigit() for c in s)


def is_high_entropy(s: str) -> bool:
    return _mixed(s) and shannon(s) >= _MIN_ENTROPY


# Backwards-compatible alias (private name kept for internal callers).
_shannon = shannon


def detect(line: str, rules: Ruleset) -> list[Signal]:
    signals = []
    for m in _TOKEN.finditer(line):
        tok = m.group(0)
        if not _mixed(tok):
            continue
        if _shannon(tok) < _MIN_ENTROPY:
            continue
        signals.append(
            Signal(
                kind="entropy",
                rule_id="high-entropy",
                category=Category.GENERIC_SECRET,
                weight=_WEIGHT,
                start=m.start(0),
                end=m.end(0),
                reinforcement=True,
            )
        )
    return signals
