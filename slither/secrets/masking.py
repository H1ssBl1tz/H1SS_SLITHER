"""Masking.

Never emits a complete credential. Reveals a short prefix so an operator can
tell what kind of secret it is (AKIA..., eyJ..., postgres://...) without
disclosing the value.
"""

from __future__ import annotations

_PREFIX = 3
_MAX_STARS = 12


def mask(value: str) -> str:
    v = value.strip().strip("\"'")
    if len(v) <= 4:
        return "*" * max(len(v), 4)
    stars = min(len(v) - _PREFIX, _MAX_STARS)
    return v[:_PREFIX] + ("*" * stars)
