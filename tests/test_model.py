import json

from slither.model import (
    AccessInfo,
    Category,
    Confidence,
    DiscoveredFile,
    Finding,
    ReadReason,
    ScanResult,
    SourceKind,
    to_json_dict,
)


def _access() -> AccessInfo:
    return AccessInfo(
        uid=0,
        gid=0,
        mode=0o644,
        readable_by_current_user=True,
        world_readable=True,
        via_group=False,
    )


def test_discovered_file_serializes_to_json():
    df = DiscoveredFile(
        path="/var/log/app.log",
        source_root="/var/log",
        source_kind=SourceKind.FILE,
        size=123,
        mtime=1.0,
        is_symlink=False,
        symlink_target=None,
        readable=True,
        read_reason=ReadReason.OK,
        access=_access(),
        discovered_at=2.0,
    )
    data = to_json_dict(df)
    # enums become their string values
    assert data["source_kind"] == "file"
    assert data["read_reason"] == "ok"
    # fully json-serialisable
    assert json.loads(json.dumps(data))["path"] == "/var/log/app.log"


def test_scan_result_serializes_with_empty_findings():
    result = ScanResult(
        tool_version="0.0.1",
        scope=["/var/log"],
        privileged=False,
        started_at=1.0,
        finished_at=2.0,
        files_discovered=5,
        files_readable=4,
        files_skipped={"symlink": 1},
    )
    data = to_json_dict(result)
    assert data["findings"] == []
    assert data["files_skipped"] == {"symlink": 1}
    assert json.dumps(data)


def test_finding_schema_is_serialisable():
    finding = Finding(
        id="LS-0001",
        source_path="/var/log/app.log",
        line_no=4,
        byte_offset=42,
        category=Category.PASSWORD,
        score=0.91,
        confidence=Confidence.HIGH,
        masked_value="********",
        fingerprint=None,
        rule_id="pw-assign",
        access=_access(),
        obtained_privileged=False,
    )
    data = to_json_dict(finding)
    assert data["category"] == "PASSWORD"
    assert data["confidence"] == "HIGH"
    assert json.dumps(data)
