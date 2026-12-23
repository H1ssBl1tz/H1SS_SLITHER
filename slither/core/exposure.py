"""Exposure assessment: who can actually read this secret.

Phase 0 gave the permission-bit view. This phase answers the attacker's real
question, which the mode bits alone do not: can any unprivileged user on this box
reach and read the file, and do POSIX ACLs grant read beyond the mode bits.

Two signals that matter in the field:

- Reachability: a file can be mode 0644 yet unreachable to other users if a
  parent directory lacks o+x; conversely, if every parent directory is o+x and
  the file is o+r, any local user can read it. That "world reachable" verdict is
  the strongest exposure a log leak can have.
- ACLs: getfacl-style grants can hand read to a specific user or group that the
  mode bits do not show. Detected cheaply via an xattr probe, with grants parsed
  when getfacl is available.

Deliberately NOT assessed: file capabilities. They govern privileged execution,
not who can read a log, so they are noise for a log-exposure scanner.
"""

from __future__ import annotations

import grp
import os
import pwd
import shutil
import stat
import subprocess
from dataclasses import dataclass

from ..model import AccessInfo

# Exposure labels, strongest first.
WORLD_REACHABLE = "world_reachable"  # any local user can reach and read it
WORLD_READABLE_FILE = "world_readable_file"  # o+r but path not fully traversable
VIA_ACL = "readable_via_acl"
GROUP = "group_readable"
USER = "readable_by_current_user"
ACL_REVIEW = "acl_review"  # extra ACL grants; manual review
PRIVILEGE = "readable_only_with_privilege"
NOT_READABLE = "not_readable"


@dataclass
class _AclInfo:
    present: bool
    read_grants: tuple[str, ...]
    current_user: bool


def dir_world_traversable(path: str, cache: dict[str, bool]) -> bool:
    """True if every parent directory of path is world-executable (o+x)."""

    d = os.path.dirname(os.path.abspath(path))
    chain = []
    while True:
        chain.append(d)
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent

    for d in chain:
        if d in cache:
            if not cache[d]:
                return False
            continue
        try:
            ok = bool(stat.S_IMODE(os.stat(d).st_mode) & stat.S_IXOTH)
        except OSError:
            ok = False
        cache[d] = ok
        if not ok:
            return False
    return True


def _acl(path: str, uid: int, gids: set[int]) -> _AclInfo:
    try:
        attrs = os.listxattr(path, follow_symlinks=False)
    except OSError:
        return _AclInfo(False, (), False)
    if "system.posix_acl_access" not in attrs:
        return _AclInfo(False, (), False)

    grants: list[str] = []
    current = False
    if shutil.which("getfacl"):
        try:
            out = subprocess.run(
                ["getfacl", "-pE", "--", path],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=10,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            out = ""
        try:
            my_name = pwd.getpwuid(uid).pw_name
        except KeyError:
            my_name = ""
        my_groups = set()
        for g in gids:
            try:
                my_groups.add(grp.getgrgid(g).gr_name)
            except KeyError:
                pass
        for line in out.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            # named entries: user:name:perms  group:name:perms
            if len(parts) == 3 and parts[0] in ("user", "group") and parts[1]:
                perms = parts[2]
                if "r" in perms:
                    grants.append(f"{parts[0]}:{parts[1]}")
                    if parts[0] == "user" and parts[1] == my_name:
                        current = True
                    if parts[0] == "group" and parts[1] in my_groups:
                        current = True
    return _AclInfo(True, tuple(grants), current)


def assess(
    path: str,
    base: AccessInfo,
    uid: int,
    gids: set[int],
    dir_cache: dict[str, bool],
) -> AccessInfo:
    """Return a copy of base enriched with reachability and ACL fields."""

    traversable = dir_world_traversable(path, dir_cache)
    world_reachable = base.world_readable and traversable
    acl = _acl(path, uid, gids)

    return AccessInfo(
        uid=base.uid,
        gid=base.gid,
        mode=base.mode,
        readable_by_current_user=base.readable_by_current_user or acl.current_user,
        world_readable=base.world_readable,
        via_group=base.via_group,
        acl_present=acl.present,
        acl_read_grants=acl.read_grants,
        current_user_via_acl=acl.current_user,
        dir_chain_world_traversable=traversable,
        world_reachable=world_reachable,
    )


def exposure_label(access: AccessInfo, *, privileged_run: bool) -> str:
    if access.world_reachable:
        return WORLD_REACHABLE
    if access.readable_by_current_user:
        if access.current_user_via_acl and not (
            access.world_readable or access.via_group
        ):
            return VIA_ACL
        if access.world_readable:
            return WORLD_READABLE_FILE
        if access.via_group:
            return GROUP
        return USER
    if access.acl_present:
        return ACL_REVIEW
    if privileged_run:
        return PRIVILEGE
    return NOT_READABLE
