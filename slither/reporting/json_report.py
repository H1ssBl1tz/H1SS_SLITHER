"""JSON inventory and findings report.

Full visibility by default: findings carry the real value and the full line of
context, plus the evidence behind the score and the accessibility. Masking is an
explicit opt-in (for a report you intend to hand off), applied only here, never
in the engine.
"""

from __future__ import annotations

from typing import Any

from ..core.exposure import exposure_label
from ..model import DiscoveredFile, Finding, ScanResult, to_json_dict
from ..secrets.masking import mask as mask_fn

SCHEMA_VERSION = "2"
TOOL_NAME = "H1SS SLITHER"


def confidence_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.confidence.value] += 1
    return counts


def category_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.category.value] = counts.get(f.category.value, 0) + 1
    return counts


def exposure_counts(findings: list[Finding], privileged: bool) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        label = exposure_label(f.access, privileged_run=privileged)
        counts[label] = counts.get(label, 0) + 1
    return counts


def source_counts(findings: list[Finding], top: int = 20) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.source_path] = counts.get(f.source_path, 0) + 1
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return dict(ordered[:top])


def _display_value(f: Finding, mask: bool) -> str:
    return f.masked_value if mask else (f.raw_value or "")


def _display_context(f: Finding, mask: bool) -> str:
    if not mask:
        return f.context
    if f.raw_value:
        return f.context.replace(f.raw_value, f.masked_value)
    return f.context


def finding_dict(f: Finding, mask: bool, privileged: bool) -> dict[str, Any]:
    pw = f.password
    if mask and pw:
        pw = mask_fn(pw)
    occ = list(f.occurrences)
    return {
        "id": f.id,
        "source_path": f.source_path,
        "line": f.line_no,
        "byte_offset": f.byte_offset,
        "type": f.category.value,
        "score": f.score,
        "confidence": f.confidence.value,
        "value": _display_value(f, mask),
        "context": _display_context(f, mask),
        "username": f.username,
        "password": pw,
        "rule_id": f.rule_id,
        "evidence": list(f.evidence),
        "exposure": exposure_label(f.access, privileged_run=privileged),
        "access": to_json_dict(f.access),
        "obtained_privileged": f.obtained_privileged,
        "fingerprint": f.fingerprint,
        "occurrence_count": len(occ) if occ else 1,
        "occurrences": occ,
    }


def build_inventory(
    result: ScanResult,
    files: list[DiscoveredFile],
    findings: list[Finding],
    files_analyzed: int,
    journal_status: str = "disabled",
    journal_entries: int = 0,
    mask: bool = False,
) -> dict[str, Any]:
    return {
        "tool": TOOL_NAME,
        "version": result.tool_version,
        "schema": SCHEMA_VERSION,
        "masked": mask,
        "scope": result.scope,
        "privileged": result.privileged,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "summary": {
            "files_discovered": result.files_discovered,
            "files_analyzed": files_analyzed,
            "files_readable": result.files_readable,
            "files_skipped": result.files_skipped,
            "journal_status": journal_status,
            "journal_entries": journal_entries,
            "findings_total": len(findings),
            "findings_by_type": category_counts(findings),
            "findings_by_confidence": confidence_counts(findings),
            "findings_by_exposure": exposure_counts(findings, result.privileged),
            "findings_by_source": source_counts(findings),
        },
        "files": [to_json_dict(f) for f in files],
        "findings": [finding_dict(f, mask, result.privileged) for f in findings],
    }
