"""Keyword detector.

Flags suspicious field names. Weak on its own: a keyword with no populated value
never reaches the finding floor in the scorer. It exists to reinforce structure
and pattern hits.
"""

from __future__ import annotations

import re

from .base import Signal
from .loader import Ruleset


def detect(line: str, rules: Ruleset) -> list[Signal]:
    if not rules.keywords:
        return []
    names = sorted(rules.keywords, key=len, reverse=True)
    pattern = re.compile(r"\b(" + "|".join(re.escape(n) for n in names) + r")\b", re.IGNORECASE)
    signals = []
    for m in pattern.finditer(line):
        name = m.group(1).lower()
        category = rules.keywords.get(name)
        if category is None:
            continue
        signals.append(
            Signal(
                kind="keyword",
                rule_id=f"kw-{name}",
                category=category,
                weight=rules.keyword_weight,
                start=m.start(1),
                end=m.end(1),
            )
        )
    return signals
