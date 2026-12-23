"""Compressed log reader.

Reads gzip, bzip2 and xz with the standard library, and zstd via the system
``zstd``/``unzstd`` binary (no Python dependency, so the single-file artifact
stays stdlib-only). Decompression is streamed with a size budget, so a
decompression bomb is aborted mid-stream instead of filling memory or disk.

Rotated history is where credentials that were "fixed" still live, so this is
core coverage, not an extra.
"""

from __future__ import annotations

import bz2
import gzip
import lzma
import os
import shutil
import subprocess
from typing import IO, Iterator, Optional, cast

from ..utils import fs
from ._lines import (
    DEFAULT_BLOCK_SIZE,
    DEFAULT_MAX_LINE_LEN,
    FileTooLargeError,
    ReaderUnavailable,
    ScanLine,
    iter_lines_from_reader,
)

# Extension -> format. Longer/compound suffixes checked first.
COMPRESSION_EXT = {
    ".gz": "gz",
    ".tgz": "gz",
    ".bz2": "bz2",
    ".xz": "xz",
    ".zst": "zst",
    ".zstd": "zst",
}

# Default ceiling for decompressed output per file (2 GiB).
DEFAULT_MAX_DECOMPRESSED = 2 * 1024 * 1024 * 1024


def compression_of(name: str) -> Optional[str]:
    lower = name.lower()
    for ext, fmt in COMPRESSION_EXT.items():
        if lower.endswith(ext):
            return fmt
    return None


def _open_stdlib(path: str, fmt: str) -> IO[bytes]:
    fd = fs.open_file_fd(path)  # O_NOFOLLOW: never follow a symlink
    raw = os.fdopen(fd, "rb")
    if fmt == "gz":
        return cast("IO[bytes]", gzip.GzipFile(fileobj=raw))
    if fmt == "bz2":
        return cast("IO[bytes]", bz2.BZ2File(raw))
    if fmt == "xz":
        return cast("IO[bytes]", lzma.open(raw))
    raw.close()
    raise ValueError(f"not a stdlib format: {fmt}")


def _zstd_binary() -> Optional[list[str]]:
    if shutil.which("zstd"):
        return ["zstd", "-dcq", "--"]
    if shutil.which("unzstd"):
        return ["unzstd", "-cq", "--"]
    return None


def iter_lines(
    path: str,
    fmt: Optional[str] = None,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    max_line_len: int = DEFAULT_MAX_LINE_LEN,
    max_file_size: Optional[int] = None,
    max_decompressed: int = DEFAULT_MAX_DECOMPRESSED,
) -> Iterator[ScanLine]:
    fmt = fmt or compression_of(path)
    if fmt is None:
        raise ValueError(f"unknown compression for {path}")

    # On-disk size guard before decompressing.
    st = os.lstat(path)
    if max_file_size is not None and st.st_size > max_file_size:
        raise FileTooLargeError(f"{st.st_size} compressed bytes exceeds limit {max_file_size}")

    if fmt == "zst":
        yield from _iter_zst(path, block_size, max_line_len, max_decompressed)
        return

    stream = _open_stdlib(path, fmt)
    try:
        yield from iter_lines_from_reader(
            stream.read,
            block_size=block_size,
            max_line_len=max_line_len,
            byte_budget=max_decompressed,
        )
    finally:
        stream.close()


def _iter_zst(
    path: str, block_size: int, max_line_len: int, max_decompressed: int
) -> Iterator[ScanLine]:
    cmd = _zstd_binary()
    if cmd is None:
        raise ReaderUnavailable("zstd/unzstd not found on host; cannot read .zst")
    proc = subprocess.Popen(cmd + [path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert proc.stdout is not None
    try:
        yield from iter_lines_from_reader(
            proc.stdout.read,
            block_size=block_size,
            max_line_len=max_line_len,
            byte_budget=max_decompressed,
        )
    finally:
        try:
            proc.stdout.close()
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=5)
