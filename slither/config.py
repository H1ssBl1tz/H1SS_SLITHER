"""Execution configuration.

Immutable per run, no global state. Built once from CLI args and passed down.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

# Default discovery roots when the user passes no --path.
DEFAULT_SCOPE: tuple[str, ...] = ("/var/log",)

# Wider default scope used by --explore when no --path is given: more places a
# credential tends to land on a real host.
EXPLORE_SCOPE: tuple[str, ...] = (
    "/var/log",
    "/etc",
    "/home",
    "/opt",
    "/srv",
    "/var/lib",
    "/usr/local",
    "/tmp",
)

# File extensions treated as candidate log sources (non-deep mode).
LOG_EXTENSIONS: frozenset[str] = frozenset(
    {".log", ".txt", ".json", ".jsonl", ".conf", ".out", ".err"}
)

# Well-known log file names without a telltale extension.
LOG_NAMES: frozenset[str] = frozenset(
    {"syslog", "messages", "secure", "auth.log", "dmesg", "kern.log", "boot.log"}
)

# Files that notoriously carry credentials; treated as candidates even without
# --deep, so a normal scan still catches them.
SECRET_FILENAMES: frozenset[str] = frozenset(
    {
        ".netrc",
        ".pgpass",
        ".git-credentials",
        ".htpasswd",
        ".npmrc",
        ".pypirc",
        ".dockercfg",
        "credentials",
        "wp-config.php",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        # shell / client history, where inline credentials end up
        ".bash_history",
        ".zsh_history",
        ".sh_history",
        ".history",
        ".python_history",
        ".mysql_history",
        ".psql_history",
        ".rediscli_history",
    }
)

# Path suffixes that identify a credential file even when its basename is generic
# (config, credentials.json). Matched against the absolute path.
SECRET_PATH_SUFFIXES: tuple[str, ...] = (
    ".aws/credentials",
    ".aws/config",
    ".kube/config",
    ".docker/config.json",
    ".config/gcloud/application_default_credentials.json",
)

# 512 MiB default ceiling for a single file.
DEFAULT_MAX_FILE_SIZE: int = 512 * 1024 * 1024
# 2 GiB default ceiling for decompressed output per file (bomb guard).
DEFAULT_MAX_DECOMPRESSED: int = 2 * 1024 * 1024 * 1024
# Guard against runaway recursion.
DEFAULT_MAX_DEPTH: int = 40


@dataclass(frozen=True)
class Config:
    scope: list[str] = field(default_factory=lambda: list(DEFAULT_SCOPE))
    deep: bool = False
    user_only: bool = False
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    output_format: str = "terminal"  # terminal | json | sarif
    output_path: str | None = None
    min_severity: str | None = None  # LOW | MEDIUM | HIGH
    rules_path: str | None = None  # optional external YAML ruleset
    no_color: bool = False
    quiet: bool = False
    verbose: bool = False
    max_file_size: int = DEFAULT_MAX_FILE_SIZE
    max_decompressed: int = DEFAULT_MAX_DECOMPRESSED
    max_depth: int = DEFAULT_MAX_DEPTH
    explore: bool = False  # wider net: generic detectors, deep, wider scope
    include_journal: bool = True  # read systemd journald when available
    mask: bool = False  # mask secret values in output; default is full visibility
    context_max: int = 1000  # max chars of line context kept per finding

    def with_scope(self, scope: list[str]) -> Config:
        return replace(self, scope=scope)
