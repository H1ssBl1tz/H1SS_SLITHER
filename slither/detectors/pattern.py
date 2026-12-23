"""Pattern detector.

Regex rules for well-known secret structures (AWS keys, PEM markers, DB URIs,
JWTs). Each hit is a strong, standalone signal. The value span used for masking
is the configured capture group (or the whole match).
"""

from __future__ import annotations

from .base import Signal
from .loader import Ruleset


def detect(line: str, rules: Ruleset) -> list[Signal]:
    signals = []
    for rule in rules.patterns:
        for m in rule.regex.finditer(line):
            grp = rule.value_group
            if grp and grp <= m.re.groups:
                start, end = m.span(grp)
                if start == -1:  # group did not participate
                    start, end = m.span(0)
            else:
                start, end = m.span(0)
            signals.append(
                Signal(
                    kind="pattern",
                    rule_id=rule.id,
                    category=rule.category,
                    weight=rule.weight,
                    start=start,
                    end=end,
                )
            )
    return signals
