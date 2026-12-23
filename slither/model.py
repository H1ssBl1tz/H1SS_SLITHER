"""Data contracts for H1SS SLITHER.

Immutable dataclasses shared across the pipeline. The ``Finding`` and
``ScanResult`` schemas are already the final shape: in Phase 0 the findings
list is always empty, but the JSON contract does not change later.

``score`` (0..1, from the Phase 1 scorer) and ``confidence`` (a derived
level) are kept as separate fields on purpose: a high-confidence key is not
necessarily high severity.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class ReadReason(Enum):
    """Why the scanner can or cannot read a discovered file."""

    OK = "ok"
    PERMISSION = "permission"
    TOO_LARGE = "too_large"
    BINARY = "binary"
    ERROR = "error"


class SourceKind(Enum):
    """Where a discovered item comes from."""

    FILE = "file"
    JOURNAL = "journal"  # Phase 3


class Category(Enum):
    """Finding categories (used from Phase 1 onward)."""

    PASSWORD = "PASSWORD"
    API_KEY = "API_KEY"
    ACCESS_TOKEN = "ACCESS_TOKEN"
    PRIVATE_KEY = "PRIVATE_KEY"
    DATABASE_CREDENTIAL = "DATABASE_CREDENTIAL"
    CLOUD_CREDENTIAL = "CLOUD_CREDENTIAL"
    PASSWORD_HASH = "PASSWORD_HASH"
    GENERIC_SECRET = "GENERIC_SECRET"


class Confidence(Enum):
    """Confidence level derived from the scorer's score."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


@dataclass(frozen=True)
class AccessInfo:
    """Accessibility of a file for the current assessment user.

    Phase 0 fills the permission-bit view; Phase 2 adds the reachability and ACL
    fields (who can actually reach and read the file).
    """

    uid: int
    gid: int
    mode: int  # permission bits only (S_IMODE)
    readable_by_current_user: bool
    world_readable: bool
    via_group: bool
    # Phase 2 reachability / ACL
    acl_present: bool = False
    acl_read_grants: tuple[str, ...] = ()
    current_user_via_acl: bool = False
    dir_chain_world_traversable: bool = True
    world_reachable: bool = False


@dataclass(frozen=True)
class DiscoveredFile:
    """A file found by the crawler, with metadata and readability."""

    path: str
    source_root: str
    source_kind: SourceKind
    size: int
    mtime: float
    is_symlink: bool
    symlink_target: str | None
    readable: bool
    read_reason: ReadReason
    access: AccessInfo
    discovered_at: float
    read_format: str = "text"  # text | gz | bz2 | xz | zst


@dataclass(frozen=True)
class Finding:
    """A potential secret exposure. Empty list in Phase 0; schema is final."""

    id: str  # LS-0001
    source_path: str
    line_no: int
    byte_offset: int
    category: Category
    score: float  # 0..1 (Phase 1)
    confidence: Confidence
    masked_value: str
    fingerprint: str | None  # HMAC (Phase 1)
    rule_id: str
    access: AccessInfo
    obtained_privileged: bool
    context: str = ""  # the full line of the occurrence (raw)
    raw_value: str | None = None  # the actual secret value found
    evidence: tuple[str, ...] = ()  # signals behind the score, for justification
    username: str | None = None  # extracted when the value embeds user:pass
    password: str | None = None  # extracted when the value embeds user:pass
    occurrences: tuple[str, ...] = ()  # all "path:line" where this secret appears


@dataclass(frozen=True)
class ScanResult:
    """Summary of one scan execution."""

    tool_version: str
    scope: list[str]
    privileged: bool
    started_at: float
    finished_at: float
    files_discovered: int
    files_readable: int
    files_skipped: dict[str, int]
    findings: list[Finding] = field(default_factory=list)


def _jsonify(value: Any) -> Any:
    """Recursively turn dataclasses and enums into JSON-serialisable data."""

    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {k: _jsonify(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonify(v) for v in value]
    return value


def to_json_dict(obj: Any) -> Any:
    """Serialise a dataclass instance (or container) to JSON-ready data."""

    if hasattr(obj, "__dataclass_fields__"):
        return _jsonify(asdict(obj))
    return _jsonify(obj)
