"""systemd-journald reader.

On modern systemd hosts the journal is the primary log store; plain files in
/var/log are often sparse. Reading it is essential coverage. Access is governed
by group membership (systemd-journal, adm); journalctl enforces it, so this reads
exactly what the current user is allowed to see.

Uses ``journalctl -o json`` over subprocess: structured output, no libsystemd
dependency, portable across distros. Distinguishes unavailable (no journalctl),
no-access/empty, and populated.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from typing import Iterator, Optional

from ._lines import ReaderUnavailable

OUTPUT_FIELDS = [
    "MESSAGE",
    "SYSLOG_IDENTIFIER",
    "_SYSTEMD_UNIT",
    "_PID",
    "PRIORITY",
    "_HOSTNAME",
]


@dataclass(frozen=True)
class JournalLine:
    line_no: int
    text: str
    identifier: str
    unit: str
    pid: str
    priority: str


def available() -> bool:
    return shutil.which("journalctl") is not None


def accessible() -> bool:
    """True if journalctl runs and returns without an access error."""

    if not available():
        return False
    try:
        proc = subprocess.run(
            ["journalctl", "-n", "0", "--no-pager"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def _message_text(value: object) -> str:
    # MESSAGE is a string, or an array of byte values when it is not valid UTF-8.
    if isinstance(value, list):
        try:
            return bytes(int(b) & 0xFF for b in value).decode("latin-1", errors="replace")
        except (TypeError, ValueError):
            return ""
    if isinstance(value, str):
        return value
    return "" if value is None else str(value)


def _field(entry: dict, key: str) -> str:
    v = entry.get(key, "")
    return _message_text(v) if isinstance(v, list) else ("" if v is None else str(v))


def iter_lines(extra_args: Optional[list[str]] = None) -> Iterator[JournalLine]:
    """Stream journal entries as lines. Raises ReaderUnavailable if no journalctl."""

    if not available():
        raise ReaderUnavailable("journalctl not found on host")

    cmd = [
        "journalctl",
        "-o",
        "json",
        "--no-pager",
        "--output-fields=" + ",".join(OUTPUT_FIELDS),
    ]
    if extra_args:
        cmd.extend(extra_args)

    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1
    )
    assert proc.stdout is not None
    line_no = 0
    try:
        for raw in proc.stdout:
            raw = raw.strip()
            if not raw:
                continue
            try:
                entry = json.loads(raw)
            except json.JSONDecodeError:
                continue
            message = _message_text(entry.get("MESSAGE"))
            if not message:
                continue
            line_no += 1
            yield JournalLine(
                line_no=line_no,
                text=message,
                identifier=_field(entry, "SYSLOG_IDENTIFIER"),
                unit=_field(entry, "_SYSTEMD_UNIT"),
                pid=_field(entry, "_PID"),
                priority=_field(entry, "PRIORITY"),
            )
    finally:
        try:
            proc.stdout.close()
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=5)
