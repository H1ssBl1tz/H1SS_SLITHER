"""Discovery engine.

Walks each scope root and, for every entry, passes a sequence of security
guards before emitting a DiscoveredFile. Directories recurse; any failed guard
discards the entry without reading its content.

Traversal uses dir_fd-relative opens (openat semantics) so that a symlink in an
intermediate path component cannot redirect the walk outside the scope. Symlinks
are never followed in Phase 0 (conservative; following safe symlinks is a later
refinement).
"""

from __future__ import annotations

import fnmatch
import os
import stat
import time
from collections import Counter
from dataclasses import dataclass

from ..config import (
    LOG_EXTENSIONS,
    LOG_NAMES,
    SECRET_FILENAMES,
    SECRET_PATH_SUFFIXES,
    Config,
)
from ..model import AccessInfo, DiscoveredFile, ReadReason, SourceKind
from ..readers.compressed import compression_of
from ..utils import fs
from . import exposure

# Virtual filesystems that are never descended into.
VIRTUAL_PREFIXES: tuple[str, ...] = ("/proc", "/sys", "/dev")

# Rotated-log suffixes recognised in non-deep mode (discovered, not parsed here).
_ROTATED_SUFFIXES = (".gz", ".zst", ".xz", ".bz2")


@dataclass
class CrawlOutput:
    files: list[DiscoveredFile]
    skipped: Counter[str]


def _is_virtual(path: str) -> bool:
    for prefix in VIRTUAL_PREFIXES:
        if path == prefix or path.startswith(prefix + "/"):
            return True
    return False


def _is_candidate(name: str) -> bool:
    lower = name.lower()
    if lower in LOG_NAMES:
        return True
    if lower in SECRET_FILENAMES or lower.startswith(".env"):
        return True
    _, ext = os.path.splitext(lower)
    if ext in LOG_EXTENSIONS:
        return True
    # Rotated logs: app.log.1 / app.log.1.gz / messages-20260101.gz
    if any(lower.endswith(suf) for suf in _ROTATED_SUFFIXES):
        return True
    # Numeric rotation: foo.log.1, foo.1
    stem, _, tail = lower.rpartition(".")
    if tail.isdigit() and ("log" in stem or stem.endswith((".log",))):
        return True
    return False


def _is_secret_path(path: str) -> bool:
    return path.endswith(SECRET_PATH_SUFFIXES)


def _excluded(path: str, config: Config) -> bool:
    return any(fnmatch.fnmatch(path, pat) for pat in config.exclude)


def _included(name: str, config: Config) -> bool:
    if not config.include:
        return True
    return any(fnmatch.fnmatch(name, pat) for pat in config.include)


class _Crawler:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.uid, self.gids = fs.current_identity()
        self.visited: set[tuple[int, int]] = set()
        self.files: list[DiscoveredFile] = []
        self.skipped: Counter[str] = Counter()
        self.dir_cache: dict[str, bool] = {}

    def run(self, roots: list[str]) -> CrawlOutput:
        for raw_root in roots:
            root = os.path.abspath(raw_root)
            self._enter_root(root)
        return CrawlOutput(self.files, self.skipped)

    def _enter_root(self, root: str) -> None:
        if _is_virtual(root):
            self.skipped["virtual_fs"] += 1
            return
        try:
            lst = os.lstat(root)
        except OSError:
            self.skipped["error"] += 1
            return
        if stat.S_ISLNK(lst.st_mode):
            self.skipped["symlink"] += 1
            return
        if stat.S_ISDIR(lst.st_mode):
            try:
                dir_fd = fs.open_dir_fd(root)
            except OSError:
                self.skipped["error"] += 1
                return
            try:
                self._walk(dir_fd, root, root, 0)
            finally:
                os.close(dir_fd)
        elif stat.S_ISREG(lst.st_mode):
            # Explicit file target: process directly, bypassing candidate match.
            self._process_file(None, root, root, root, candidate_checked=True)
        else:
            self.skipped["not_regular"] += 1

    def _walk(self, dir_fd: int, dir_path: str, root: str, depth: int) -> None:
        try:
            st = os.fstat(dir_fd)
        except OSError:
            self.skipped["error"] += 1
            return
        key = (st.st_dev, st.st_ino)
        if key in self.visited:
            self.skipped["loop"] += 1
            return
        self.visited.add(key)
        if depth > self.config.max_depth:
            self.skipped["depth_exceeded"] += 1
            return

        try:
            entries = list(os.scandir(dir_fd))
        except OSError:
            self.skipped["error"] += 1
            return

        for entry in entries:
            full = os.path.join(dir_path, entry.name)
            if _is_virtual(full):
                self.skipped["virtual_fs"] += 1
                continue
            try:
                est = entry.stat(follow_symlinks=False)
            except OSError:
                self.skipped["error"] += 1
                continue

            if stat.S_ISLNK(est.st_mode):
                self.skipped["symlink"] += 1
                continue
            if stat.S_ISDIR(est.st_mode):
                self._descend(dir_fd, entry.name, full, root, depth)
                continue
            if not stat.S_ISREG(est.st_mode):
                self.skipped["not_regular"] += 1
                continue
            if _excluded(full, self.config):
                self.skipped["excluded"] += 1
                continue
            if (
                not self.config.deep
                and not _is_candidate(entry.name)
                and not _is_secret_path(full)
            ):
                self.skipped["not_candidate"] += 1
                continue
            if not _included(entry.name, self.config):
                self.skipped["not_included"] += 1
                continue
            self._process_file(dir_fd, entry.name, full, root, candidate_checked=True)

    def _descend(self, parent_fd: int, name: str, full: str, root: str, depth: int) -> None:
        try:
            sub_fd = fs.open_dir_fd(name, dir_fd=parent_fd)
        except OSError:
            # ELOOP (symlink raced in), EACCES, etc. Count and move on.
            self.skipped["error"] += 1
            return
        try:
            self._walk(sub_fd, full, root, depth + 1)
        finally:
            os.close(sub_fd)

    def _process_file(
        self,
        dir_fd: int | None,
        name: str,
        full: str,
        root: str,
        *,
        candidate_checked: bool,
    ) -> None:
        now = time.time()
        try:
            file_fd = fs.open_file_fd(name, dir_fd=dir_fd)
        except PermissionError:
            self._emit_unreadable(full, root, now, ReadReason.PERMISSION)
            return
        except OSError:
            self._emit_unreadable(full, root, now, ReadReason.ERROR)
            return

        try:
            st = os.fstat(file_fd)
            if not fs.is_regular(st):
                self.skipped["not_regular"] += 1
                return
            owner_uid, owner_gid, mode, readable, world, via_group = fs.build_access_info(
                st, self.uid, self.gids
            )
            if self.config.user_only and not readable:
                self.skipped["not_user_readable"] += 1
                return

            fmt = compression_of(name)
            if st.st_size > self.config.max_file_size:
                reason = ReadReason.TOO_LARGE
            elif fmt is None and fs.looks_binary(file_fd):
                # compressed files sniff as binary; route them to the right reader
                reason = ReadReason.BINARY
            else:
                reason = ReadReason.OK

            access = AccessInfo(
                uid=owner_uid,
                gid=owner_gid,
                mode=mode,
                readable_by_current_user=readable,
                world_readable=world,
                via_group=via_group,
            )
            access = exposure.assess(full, access, self.uid, self.gids, self.dir_cache)
            self.files.append(
                DiscoveredFile(
                    path=full,
                    source_root=root,
                    source_kind=SourceKind.FILE,
                    size=st.st_size,
                    mtime=st.st_mtime,
                    is_symlink=False,
                    symlink_target=None,
                    readable=True,
                    read_reason=reason,
                    access=access,
                    discovered_at=now,
                    read_format=fmt or "text",
                )
            )
        finally:
            os.close(file_fd)

    def _emit_unreadable(
        self, full: str, root: str, now: float, reason: ReadReason
    ) -> None:
        # We could not open the file; try an lstat for metadata, best effort.
        try:
            st = os.lstat(full)
            owner_uid, owner_gid = st.st_uid, st.st_gid
            mode = stat.S_IMODE(st.st_mode)
            size = st.st_size
            mtime = st.st_mtime
            world = bool(mode & stat.S_IROTH)
        except OSError:
            owner_uid = owner_gid = mode = size = 0
            mtime = now
            world = False
        access = AccessInfo(
            uid=owner_uid,
            gid=owner_gid,
            mode=mode,
            readable_by_current_user=False,
            world_readable=world,
            via_group=False,
        )
        access = exposure.assess(full, access, self.uid, self.gids, self.dir_cache)
        self.files.append(
            DiscoveredFile(
                path=full,
                source_root=root,
                source_kind=SourceKind.FILE,
                size=size,
                mtime=mtime,
                is_symlink=False,
                symlink_target=None,
                readable=False,
                read_reason=reason,
                access=access,
                discovered_at=now,
            )
        )


def crawl(config: Config) -> CrawlOutput:
    """Discover files across the configured scope. Pure, no printing."""

    return _Crawler(config).run(config.scope)
