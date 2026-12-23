"""Filesystem scanner.

Phase 0 responsibility: given a readable file, open it safely and deliver its
lines in streaming, applying the size and line-length limits. It does not detect
anything yet; it only validates that a file can be read as text and exposes the
line stream that the Phase 1 detectors will consume.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from ..config import Config
from ..model import ReadReason
from ..readers import text
from ..readers.text import ScanLine


@dataclass(frozen=True)
class FileStats:
    reason: ReadReason
    lines: int
    bytes_read: int
    truncations: int


def scan_lines(path: str, config: Config) -> Iterator[ScanLine]:
    """Stream the lines of a text file. May raise reader errors."""

    yield from text.iter_lines(
        path,
        max_file_size=config.max_file_size,
    )


def file_stats(path: str, config: Config) -> FileStats:
    """Read a file fully in streaming and summarise it, mapping errors to a reason.

    Never raises for an expected condition (binary, too large, permission); it
    records the reason instead, so one bad file never aborts a scan.
    """

    lines = 0
    truncations = 0
    bytes_read = 0
    try:
        for line in scan_lines(path, config):
            lines += 1
            bytes_read += len(line.text.encode("utf-8", errors="ignore"))
            if line.truncated:
                truncations += 1
    except text.BinaryFileError:
        return FileStats(ReadReason.BINARY, 0, 0, 0)
    except text.FileTooLargeError:
        return FileStats(ReadReason.TOO_LARGE, 0, 0, 0)
    except PermissionError:
        return FileStats(ReadReason.PERMISSION, 0, 0, 0)
    except OSError:
        return FileStats(ReadReason.ERROR, 0, 0, 0)
    return FileStats(ReadReason.OK, lines, bytes_read, truncations)
