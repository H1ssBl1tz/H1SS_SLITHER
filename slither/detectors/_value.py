"""Value credibility gate for assignment-based detection.

A `name = value` match is only a credible secret if the VALUE could plausibly be
one. This drops the common journald/log noise that otherwise scores as a
password: trivial numbers (123), filesystem paths (/home/user), the field word
echoed as a value (password, credentials, authorization) and auth-outcome
fragments (…F=Invalid, "failed"). It never hides a finding from the report; it
keeps a non-credible value from being treated as a leaked secret in the first
place, so confidence stays meaningful.
"""

from __future__ import annotations

# Whole-value matches that are not secrets (field names echoed as values,
# booleans, status words).
_EXACT_NONSECRET = frozenset(
    {
        "success", "error", "unknown", "missing", "none", "null", "nil",
        "true", "false", "yes", "no", "ok", "enabled", "disabled",
        "required", "optional", "default", "root", "admin", "user", "guest",
        "password", "passwd", "pwd", "secret", "token", "credentials",
        "credential", "authorization", "authentication", "apikey", "api_key",
        "key", "auth", "bearer", "login", "logout", "session", "value",
    }
)

# Substrings that mark an auth-outcome / status line, not a secret.
_STATUS_SUBSTR = (
    "invalid", "failed", "failure", "denied", "succeeded", "expired",
    "timeout", "unauthorized", "forbidden",
)


def _is_path_like(s: str) -> bool:
    return s.startswith(("/", "~/", "./", "../"))


def is_credible_secret_value(value: str, placeholders: frozenset[str]) -> bool:
    s = value.strip().strip("\"'").strip()
    if len(s) < 4:
        return False
    low = s.lower()
    if low in placeholders or low in _EXACT_NONSECRET:
        return False
    if _is_path_like(s):
        return False
    if s.isdigit() and len(s) < 8:
        return False
    return not any(w in low for w in _STATUS_SUBSTR)
