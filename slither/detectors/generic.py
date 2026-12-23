"""Exploratory detectors (enabled by --explore).

Casts a wider net at MEDIUM confidence to surface more candidates for the
operator, without touching HIGH precision:

- Generic assignment: any key whose name contains a secret-ish token
  (pass, pwd, secret, token, key, auth, cred, ...) with a populated value.
- Entropy assignment: any key = high-entropy value, even if the key name is
  unremarkable.

Both require a real "name <sep> value" structure, so log prose like
"password reset email" or a bare UUID never triggers them.
"""

from __future__ import annotations

import re

from ..model import Category
from ._value import is_credible_secret_value
from .base import Signal
from .entropy import is_high_entropy
from .loader import Ruleset

_SECRETISH = re.compile(
    r"(?i)(pass|pwd|secret|token|api[_-]?key|apikey|auth|cred|passphrase"
    r"|private[_-]?key|access[_-]?key|session[_-]?key|client[_-]?secret)"
)

# key <sep> value; value is the token up to whitespace. Bounded, no backtracking.
_ASSIGN = re.compile(r"(?i)\b([A-Za-z][A-Za-z0-9_.\-]{0,64})\b\s*[=:]\s*(\S+)")

_GENERIC_WEIGHT = 0.5
_ENTROPY_ASSIGN_WEIGHT = 0.45


def _category_for(name: str) -> Category:
    low = name.lower()
    if "pass" in low or "pwd" in low or "passphrase" in low:
        return Category.PASSWORD
    if "token" in low:
        return Category.ACCESS_TOKEN
    if "apikey" in low or "api_key" in low or "api-key" in low:
        return Category.API_KEY
    if "private" in low:
        return Category.PRIVATE_KEY
    return Category.GENERIC_SECRET


def detect(line: str, rules: Ruleset) -> list[Signal]:
    signals = []
    for m in _ASSIGN.finditer(line):
        name = m.group(1)
        value = m.group(2)
        if not is_credible_secret_value(value, rules.placeholders):
            continue
        vstart, vend = m.start(2), m.end(2)
        token = value.strip().strip("\"'").split()[0] if value.strip() else ""

        if _SECRETISH.search(name):
            signals.append(
                Signal(
                    kind="generic",
                    rule_id=f"generic-assign-{name.lower()}",
                    category=_category_for(name),
                    weight=_GENERIC_WEIGHT,
                    start=vstart,
                    end=vend,
                )
            )
        elif len(token) >= 20 and is_high_entropy(token):
            signals.append(
                Signal(
                    kind="generic",
                    rule_id="generic-entropy-assign",
                    category=Category.GENERIC_SECRET,
                    weight=_ENTROPY_ASSIGN_WEIGHT,
                    start=vstart,
                    end=vend,
                )
            )
    return signals
