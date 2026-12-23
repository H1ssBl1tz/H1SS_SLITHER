"""Structure detector.

Looks for real assignments: a secret-ish key name, a separator (= or :), and a
populated, non-placeholder value. This is what separates "DEBUG: password=x" (a
leak) from "authentication failed" or "password reset email" (log prose).
"""

from __future__ import annotations

import re

from ._value import is_credible_secret_value
from .base import Signal
from .loader import Ruleset

# key <sep> value; value is the token up to whitespace. Bounded, no backtracking.
_ASSIGN = r"(?i)\b({name})\b\s*[=:]\s*(\S+)"


def detect(line: str, rules: Ruleset) -> list[Signal]:
    if not rules.structure_keys:
        return []
    names = sorted(rules.structure_keys, key=len, reverse=True)
    pattern = re.compile(_ASSIGN.format(name="|".join(re.escape(n) for n in names)))
    signals = []
    for m in pattern.finditer(line):
        name = m.group(1).lower()
        spec = rules.structure_keys.get(name)
        if spec is None:
            continue
        value = m.group(2)
        if not is_credible_secret_value(value, rules.placeholders):
            continue
        category, weight = spec
        # value span: strip leading quote for a tighter mask target
        vstart = m.start(2)
        vend = m.end(2)
        signals.append(
            Signal(
                kind="structure",
                rule_id=f"assign-{name}",
                category=category,
                weight=weight,
                start=vstart,
                end=vend,
            )
        )
    return signals
