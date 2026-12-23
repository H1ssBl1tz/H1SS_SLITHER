"""Embedded default ruleset.

This is the source of truth that ships inside the single-file artifact, so the
field tool needs no YAML parser and no external file (condition 3 of the
single-file plan). The repository mirror in ``rules/*.yaml`` is the
human-editable copy; ``scripts/gen_rules.py`` regenerates this module from it.

Keep patterns anchored and bounded (no unbounded nested quantifiers) to avoid
catastrophic backtracking; the scanner also caps line length as a second guard.
"""

from __future__ import annotations

from ..model import Category

# Regex rules. "value_group" (1-based) marks the capture that holds the secret
# for masking; 0 means the whole match is the value.
PATTERN_RULES: list[dict] = [
    {
        "id": "aws-access-key-id",
        "category": Category.CLOUD_CREDENTIAL,
        "regex": r"\bAKIA[0-9A-Z]{16}\b",
        "weight": 0.85,
        "value_group": 0,
    },
    {
        "id": "aws-secret-access-key",
        "category": Category.CLOUD_CREDENTIAL,
        "regex": r"(?i)aws_secret_access_key\s*[=:]\s*([A-Za-z0-9/+]{40})",
        "weight": 0.85,
        "value_group": 1,
    },
    {
        "id": "pem-private-key",
        "category": Category.PRIVATE_KEY,
        "regex": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
        "weight": 0.9,
        "value_group": 0,
    },
    {
        "id": "db-connection-uri",
        "category": Category.DATABASE_CREDENTIAL,
        "regex": r"(?i)\b(?:postgres|postgresql|mysql|mongodb|redis|amqp)://[^:\s/@]+:[^@\s/]+@",
        "weight": 0.85,
        "value_group": 0,
    },
    {
        "id": "jwt",
        "category": Category.ACCESS_TOKEN,
        "regex": r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b",
        "weight": 0.8,
        "value_group": 0,
    },
    {
        "id": "bearer-token",
        "category": Category.ACCESS_TOKEN,
        "regex": r"(?i)bearer\s+([A-Za-z0-9\-._~+/]{20,})",
        "weight": 0.7,
        "value_group": 1,
    },
    {
        "id": "github-token",
        "category": Category.ACCESS_TOKEN,
        "regex": r"\bgh[pousr]_[A-Za-z0-9]{36}\b",
        "weight": 0.85,
        "value_group": 0,
    },
    {
        "id": "github-pat",
        "category": Category.ACCESS_TOKEN,
        "regex": r"\bgithub_pat_[0-9a-zA-Z_]{22,}\b",
        "weight": 0.85,
        "value_group": 0,
    },
    {
        "id": "slack-token",
        "category": Category.ACCESS_TOKEN,
        "regex": r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
        "weight": 0.85,
        "value_group": 0,
    },
    {
        "id": "google-api-key",
        "category": Category.API_KEY,
        "regex": r"\bAIza[0-9A-Za-z_\-]{35}\b",
        "weight": 0.8,
        "value_group": 0,
    },
    {
        "id": "stripe-secret-key",
        "category": Category.API_KEY,
        "regex": r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b",
        "weight": 0.9,
        "value_group": 0,
    },
    {
        "id": "slack-webhook",
        "category": Category.GENERIC_SECRET,
        "regex": r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+",
        "weight": 0.75,
        "value_group": 0,
    },
    {
        "id": "url-basic-auth",
        "category": Category.GENERIC_SECRET,
        "regex": r"(?i)\bhttps?://[^:\s/@]+:[^@\s/]+@",
        "weight": 0.7,
        "value_group": 0,
    },
    {
        "id": "authorization-basic",
        "category": Category.ACCESS_TOKEN,
        "regex": r"(?i)authorization:\s*basic\s+([A-Za-z0-9+/=]{8,})",
        "weight": 0.7,
        "value_group": 1,
    },
    {
        "id": "pgp-private-key",
        "category": Category.PRIVATE_KEY,
        "regex": r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "weight": 0.9,
        "value_group": 0,
    },
    {
        # Unix crypt hashes (md5crypt $1$, bcrypt $2a/b/y$, sha256crypt $5$,
        # sha512crypt $6$, scrypt $7$, yescrypt $y$/$gy$). Crackable offline loot.
        "id": "unix-crypt-hash",
        "category": Category.PASSWORD_HASH,
        "regex": r"\$(?:1|2[abxy]?|5|6|7|y|gy)\$[A-Za-z0-9./+=]{1,64}\$[A-Za-z0-9./+=]{16,}",
        "weight": 0.9,
        "value_group": 0,
    },
    {
        # Inline credential on a command line (shell history loot).
        "id": "sshpass-password",
        "category": Category.PASSWORD,
        "regex": r"(?i)\bsshpass\s+-p\s*['\"]?([^'\"\s]{3,})",
        "weight": 0.85,
        "value_group": 1,
    },
    {
        "id": "cli-password-flag",
        "category": Category.PASSWORD,
        "regex": r"(?i)--password[= ]['\"]?([^'\"\s]{4,})",
        "weight": 0.7,
        "value_group": 1,
    },
    {
        "id": "mysql-password-flag",
        "category": Category.PASSWORD,
        "regex": r"(?i)\b(?:mysql|mysqldump|mariadb)\b[^\n]{0,60}?-p([^\s'\"]{4,})",
        "weight": 0.8,
        "value_group": 1,
    },
    {
        # Docker/registry config: "auth": "<base64 user:pass>".
        "id": "docker-registry-auth",
        "category": Category.CLOUD_CREDENTIAL,
        "regex": r"(?i)\"auth\"\s*:\s*\"([A-Za-z0-9+/=]{20,})\"",
        "weight": 0.75,
        "value_group": 1,
    },
    {
        # npm / registry auth token.
        "id": "npm-auth-token",
        "category": Category.ACCESS_TOKEN,
        "regex": r"(?i)_authtoken=([A-Za-z0-9\-_.=]{8,})",
        "weight": 0.8,
        "value_group": 1,
    },
    {
        # Azure Storage account key (connection string).
        "id": "azure-storage-key",
        "category": Category.CLOUD_CREDENTIAL,
        "regex": r"(?i)AccountKey=([A-Za-z0-9+/=]{40,})",
        "weight": 0.85,
        "value_group": 1,
    },
    {
        # Google OAuth refresh token.
        "id": "gcp-oauth-refresh",
        "category": Category.ACCESS_TOKEN,
        "regex": r"\b1//[0-9A-Za-z_-]{30,}",
        "weight": 0.7,
        "value_group": 0,
    },
    {
        "id": "twilio-api-key",
        "category": Category.API_KEY,
        "regex": r"\bSK[0-9a-fA-F]{32}\b",
        "weight": 0.8,
        "value_group": 0,
    },
    {
        "id": "sendgrid-key",
        "category": Category.API_KEY,
        "regex": r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b",
        "weight": 0.85,
        "value_group": 0,
    },
    {
        "id": "mailgun-key",
        "category": Category.API_KEY,
        "regex": r"(?i)\bkey-[0-9a-f]{32}\b",
        "weight": 0.7,
        "value_group": 0,
    },
    {
        "id": "openai-key",
        "category": Category.API_KEY,
        "regex": r"\bsk-[A-Za-z0-9_-]{32,}\b",
        "weight": 0.75,
        "value_group": 0,
    },
]

# Keyword -> category. Weak on their own (keyword-only never reaches a finding;
# it reinforces structure and patterns).
KEYWORDS: dict[str, Category] = {
    "password": Category.PASSWORD,
    "passwd": Category.PASSWORD,
    "pwd": Category.PASSWORD,
    "secret": Category.GENERIC_SECRET,
    "api_key": Category.API_KEY,
    "apikey": Category.API_KEY,
    "access_token": Category.ACCESS_TOKEN,
    "refresh_token": Category.ACCESS_TOKEN,
    "auth_token": Category.ACCESS_TOKEN,
    "authorization": Category.ACCESS_TOKEN,
    "client_secret": Category.API_KEY,
    "private_key": Category.PRIVATE_KEY,
    "database_url": Category.DATABASE_CREDENTIAL,
    "connection_string": Category.DATABASE_CREDENTIAL,
    "credentials": Category.GENERIC_SECRET,
}
KEYWORD_WEIGHT = 0.2

# Assignment key names -> (category, weight). High-signal names score strongly;
# generic ones are moderate. Matched only in a real "name <sep> value" structure.
STRUCTURE_KEYS: dict[str, tuple[Category, float]] = {
    "password": (Category.PASSWORD, 0.8),
    "passwd": (Category.PASSWORD, 0.8),
    "pwd": (Category.PASSWORD, 0.7),
    "passphrase": (Category.PASSWORD, 0.8),
    "secret": (Category.GENERIC_SECRET, 0.7),
    "client_secret": (Category.API_KEY, 0.8),
    "secret_key": (Category.API_KEY, 0.8),
    "api_key": (Category.API_KEY, 0.8),
    "apikey": (Category.API_KEY, 0.8),
    "api_token": (Category.ACCESS_TOKEN, 0.8),
    "access_token": (Category.ACCESS_TOKEN, 0.8),
    "refresh_token": (Category.ACCESS_TOKEN, 0.8),
    "auth_token": (Category.ACCESS_TOKEN, 0.8),
    "token": (Category.ACCESS_TOKEN, 0.55),
    "authorization": (Category.ACCESS_TOKEN, 0.6),
    "private_key": (Category.PRIVATE_KEY, 0.8),
    "database_url": (Category.DATABASE_CREDENTIAL, 0.8),
    "db_password": (Category.DATABASE_CREDENTIAL, 0.8),
    "connection_string": (Category.DATABASE_CREDENTIAL, 0.7),
    "credentials": (Category.GENERIC_SECRET, 0.6),
    "aws_access_key_id": (Category.CLOUD_CREDENTIAL, 0.55),
    "aws_secret_access_key": (Category.CLOUD_CREDENTIAL, 0.8),
}

# Values that mean "no secret here" even inside an assignment.
PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "",
        "null",
        "none",
        "nil",
        "redacted",
        "masked",
        "xxx",
        "xxxx",
        "changeme",
        "example",
        "placeholder",
        "your_password_here",
        "***",
        "****",
        "********",
    }
)
