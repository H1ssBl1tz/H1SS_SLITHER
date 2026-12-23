"""Safe filesystem primitives.

Everything here is Linux-first and treats files as hostile input: they can be
huge, malformed, or swapped under us via a symlink. The open flags and the
fstat-on-fd pattern close the classic TOCTOU window.
"""

from __future__ import annotations

import os
import stat

# Open a regular file without following a final-component symlink.
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
# Open a directory without following a symlink; O_DIRECTORY fails on non-dirs.
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

# Bytes sampled from the head of a file to decide whether it is binary.
_SNIFF_BYTES = 8192


def open_file_fd(name: str, *, dir_fd: int | None = None) -> int:
    """Open a file for reading, never following a symlink.

    Raises OSError (PermissionError, etc.) which the caller maps to a reason.
    """

    return os.open(name, FILE_FLAGS, dir_fd=dir_fd)


def open_dir_fd(name: str, *, dir_fd: int | None = None) -> int:
    """Open a directory for scanning, never following a symlink."""

    return os.open(name, DIR_FLAGS, dir_fd=dir_fd)


def is_regular(st: os.stat_result) -> bool:
    return stat.S_ISREG(st.st_mode)


def looks_binary(fd: int) -> bool:
    """Heuristic: a NUL byte in the head means the file is not text.

    Uses pread so the file offset is left untouched for the real reader.
    """

    try:
        chunk = os.pread(fd, _SNIFF_BYTES, 0)
    except OSError:
        return False
    return b"\x00" in chunk


def current_identity() -> tuple[int, set[int]]:
    """Return (uid, set of gids) for the current process."""

    gids = set(os.getgroups())
    gids.add(os.getgid())
    return os.getuid(), gids


def build_access_info(
    st: os.stat_result,
    uid: int,
    gids: set[int],
) -> tuple[int, int, int, bool, bool, bool]:
    """Compute the permission-bit view of accessibility.

    Returns a tuple matching AccessInfo's fields:
    (owner_uid, owner_gid, mode, readable_by_current_user, world_readable, via_group).

    This is the heuristic view. When the caller actually opened the fd, real
    readability is already known; this adds the "why" and the world/group flags.
    ACLs and the directory permission chain are Phase 2.
    """

    mode = stat.S_IMODE(st.st_mode)
    owner_uid = st.st_uid
    owner_gid = st.st_gid

    world_readable = bool(mode & stat.S_IROTH)
    owner_readable = uid == owner_uid and bool(mode & stat.S_IRUSR)
    group_readable = owner_gid in gids and bool(mode & stat.S_IRGRP)
    via_group = group_readable and not owner_readable
    readable = uid == 0 or owner_readable or group_readable or world_readable

    return (owner_uid, owner_gid, mode, readable, world_readable, via_group)
