"""Fingerprinting for dedup and correlation, without storing the raw secret.

HMAC-SHA256 over the value. The key decides the trade-off:

- Default: an ephemeral per-run key (``os.urandom``). Writes nothing to disk,
  keeps the field footprint at zero, dedups within a single run.
- Stable: set ``SLITHER_FP_KEY`` (hex) in the environment. Fingerprints are then
  comparable across runs, which is what a persistent baseline needs. Persistence,
  rotation and recovery of that key are left to the operator (Phase 1 decision 5,
  still open).

A raw hash (no key) is deliberately not offered: it would let a low-entropy
secret be confirmed by brute force from the report alone.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

_ENV_KEY = "SLITHER_FP_KEY"


@dataclass(frozen=True)
class KeyInfo:
    key: bytes
    persistent: bool


def resolve_key() -> KeyInfo:
    raw = os.environ.get(_ENV_KEY)
    if raw:
        try:
            return KeyInfo(bytes.fromhex(raw), persistent=True)
        except ValueError:
            return KeyInfo(raw.encode("utf-8"), persistent=True)
    return KeyInfo(os.urandom(32), persistent=False)


def fingerprint(value: str, key: bytes, *, length: int = 16) -> str:
    digest = hmac.new(key, value.encode("utf-8", errors="surrogatepass"), hashlib.sha256)
    return digest.hexdigest()[:length]
