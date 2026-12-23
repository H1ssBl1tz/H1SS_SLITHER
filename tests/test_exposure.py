import os

from slither.core import exposure
from slither.model import AccessInfo


def _access(**kw) -> AccessInfo:
    base = dict(
        uid=0, gid=0, mode=0o644,
        readable_by_current_user=True, world_readable=False, via_group=False,
    )
    base.update(kw)
    return AccessInfo(**base)


def test_exposure_label_ordering():
    assert exposure.exposure_label(_access(world_reachable=True), privileged_run=False) == (
        exposure.WORLD_REACHABLE
    )
    assert exposure.exposure_label(
        _access(world_readable=True, world_reachable=False), privileged_run=False
    ) == exposure.WORLD_READABLE_FILE
    assert exposure.exposure_label(
        _access(via_group=True), privileged_run=False
    ) == exposure.GROUP
    assert exposure.exposure_label(
        _access(current_user_via_acl=True), privileged_run=False
    ) == exposure.VIA_ACL
    assert exposure.exposure_label(_access(), privileged_run=False) == exposure.USER
    assert exposure.exposure_label(
        _access(readable_by_current_user=False), privileged_run=False
    ) == exposure.NOT_READABLE
    assert exposure.exposure_label(
        _access(readable_by_current_user=False), privileged_run=True
    ) == exposure.PRIVILEGE


def test_blocked_parent_dir_is_not_world_reachable(tmp_path):
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    os.chmod(blocked, 0o750)  # no o+x: others cannot traverse
    f = blocked / "secret.log"
    f.write_bytes(b"password=x\n")
    os.chmod(f, 0o644)

    base = _access(mode=0o644, world_readable=True)
    enriched = exposure.assess(str(f), base, os.getuid(), set(os.getgroups()), {})
    assert enriched.dir_chain_world_traversable is False
    assert enriched.world_reachable is False


def test_plain_file_has_no_acl(tmp_path):
    f = tmp_path / "a.log"
    f.write_bytes(b"x\n")
    base = _access()
    enriched = exposure.assess(str(f), base, os.getuid(), set(os.getgroups()), {})
    assert enriched.acl_present is False
    assert enriched.acl_read_grants == ()
