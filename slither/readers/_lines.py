"""Shared line-streaming core.

Turns any byte-producing read callable into a stream of lines with correct byte
offsets and bounded memory (a pathological single huge line is truncated, never
buffered whole). Used by both the plain-text reader and the compressed reader.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterator, Optional

DEFAULT_BLOCK_SIZE = 1 << 20  # 1 MiB
DEFAULT_MAX_LINE_LEN = 64 * 1024  # 64 KiB


class BinaryFileError(Exception):
    """The content sniffs as binary and should not be read as text."""


class FileTooLargeError(Exception):
    """The input exceeds the configured size ceiling."""


class DecompressionBombError(Exception):
    """Decompressed output exceeded the safety budget."""


class ReaderUnavailable(Exception):
    """A helper needed to read this format is not available on the host."""


@dataclass(frozen=True)
class ScanLine:
    line_no: int
    text: str
    byte_offset: int
    truncated: bool


def decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def looks_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk


def _append_capped(pending: bytearray, dropped: int, seg: bytes, cap: int) -> int:
    space = cap - len(pending)
    if space > 0:
        pending.extend(seg[:space])
        extra = len(seg) - space if len(seg) > space else 0
    else:
        extra = len(seg)
    return dropped + extra


def iter_lines_from_reader(
    read: Callable[[int], bytes],
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    max_line_len: int = DEFAULT_MAX_LINE_LEN,
    byte_budget: Optional[int] = None,
    sniff_binary: bool = True,
) -> Iterator[ScanLine]:
    """Yield ScanLine from a read(n)->bytes callable.

    byte_budget caps total bytes consumed (decompressed output); exceeding it
    raises DecompressionBombError. If sniff_binary, a NUL byte in the first block
    raises BinaryFileError before any line is yielded.
    """

    line_no = 0
    pending = bytearray()
    pending_start = 0
    dropped = 0
    chunk_base = 0
    total = 0
    first = True

    while True:
        chunk = read(block_size)
        if not chunk:
            break
        if first:
            if sniff_binary and looks_binary(chunk):
                raise BinaryFileError("binary content")
            first = False
        total += len(chunk)
        if byte_budget is not None and total > byte_budget:
            raise DecompressionBombError(f"decompressed output exceeded {byte_budget} bytes")

        i = 0
        n = len(chunk)
        while i < n:
            nl = chunk.find(b"\n", i)
            if nl == -1:
                dropped = _append_capped(pending, dropped, chunk[i:], max_line_len)
                break
            dropped = _append_capped(pending, dropped, chunk[i:nl], max_line_len)
            line_no += 1
            yield ScanLine(line_no, decode(bytes(pending)), pending_start, dropped > 0)
            pending = bytearray()
            dropped = 0
            pending_start = chunk_base + nl + 1
            i = nl + 1
        chunk_base += n

    if pending:
        line_no += 1
        yield ScanLine(line_no, decode(bytes(pending)), pending_start, dropped > 0)
