"""Streaming text reader.

Opens a file without following symlinks, validates it, and streams its lines via
the shared line core. Byte offsets are canonical; the decoded string may contain
lossy replacements.
"""

from __future__ import annotations

import os
from typing import Iterator

from ..utils import fs
from ._lines import (
    DEFAULT_BLOCK_SIZE,
    DEFAULT_MAX_LINE_LEN,
    BinaryFileError,
    FileTooLargeError,
    ScanLine,
    iter_lines_from_reader,
)

__all__ = [
    "ScanLine",
    "BinaryFileError",
    "FileTooLargeError",
    "iter_lines",
    "DEFAULT_BLOCK_SIZE",
    "DEFAULT_MAX_LINE_LEN",
]


def iter_lines(
    path: str,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    max_line_len: int = DEFAULT_MAX_LINE_LEN,
    max_file_size: int | None = None,
) -> Iterator[ScanLine]:
    fd = fs.open_file_fd(path)
    try:
        st = os.fstat(fd)
        if not fs.is_regular(st):
            raise BinaryFileError(f"not a regular file: {path}")
        if max_file_size is not None and st.st_size > max_file_size:
            raise FileTooLargeError(f"{st.st_size} bytes exceeds limit {max_file_size}")
        yield from iter_lines_from_reader(
            lambda n: os.read(fd, n),
            block_size=block_size,
            max_line_len=max_line_len,
        )
    finally:
        os.close(fd)
