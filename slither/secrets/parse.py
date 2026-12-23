"""Extract the usable parts of a credential.

Turns a found value into username/password when they are embedded, so the
operator does not have to decode it by hand:

- Docker/registry ``"auth"`` base64 decodes to ``user:pass``.
- URLs and DB URIs (``scheme://user:pass@host``) carry the pair inline.

Local only; nothing is transmitted.
"""

from __future__ import annotations

import base64
import re
from typing import Optional

_URL_CREDS = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://([^:/\s@]+):([^@/\s]+)@")


def split_user_pass(rule_id: str, value: str) -> tuple[Optional[str], Optional[str]]:
    """Return (username, password) when the value embeds them, else (None, None)."""

    if rule_id == "docker-registry-auth":
        try:
            pad = value + "=" * (-len(value) % 4)
            decoded = base64.b64decode(pad, validate=False).decode("utf-8", "replace")
        except (ValueError, UnicodeError):
            return None, None
        if ":" in decoded:
            user, pwd = decoded.split(":", 1)
            if user and pwd:
                return user, pwd
        return None, None

    m = _URL_CREDS.search(value)
    if m:
        return m.group(1), m.group(2)
    return None, None
