"""Terminal presentation: findings plus a scan summary.

Full visibility by default: the real value and the full line of context are
shown. Pass mask=True for a sanitized report. Paths and values are sanitised
against terminal control sequences (report-injection guard), which strips escape
bytes but never the secret itself.
"""

from __future__ import annotations

from ..core.exposure import exposure_label
from ..model import DiscoveredFile, Finding, ScanResult
from ..secrets.masking import mask as mask_fn
from ..utils.logging import sanitize_for_output
from .json_report import (
    _display_context,
    _display_value,
    category_counts,
    confidence_counts,
    exposure_counts,
    source_counts,
)

_BANNER = (
    "==================================\n"
    "           H1SS SLITHER\n"
    "    Linux Log Exposure Scanner\n"
    "=================================="
)


def render(
    result: ScanResult,
    files: list[DiscoveredFile],
    findings: list[Finding],
    files_analyzed: int,
    journal_status: str = "disabled",
    journal_entries: int = 0,
    mask: bool = False,
) -> str:
    out = [_BANNER, ""]
    out.append(f"[+] Scope: {', '.join(sanitize_for_output(s) for s in result.scope)}")
    out.append(f"[+] Privileged run: {'yes' if result.privileged else 'no'}")
    if mask:
        out.append("[+] Values masked (sanitized report)")
    out.append("")

    for f in findings:
        out.append("[!] Potential exposure")
        out.append(f"    ID:         {f.id}")
        out.append(f"    File:       {sanitize_for_output(f.source_path)}")
        out.append(f"    Line:       {f.line_no}")
        out.append(f"    Type:       {f.category.value}")
        out.append(f"    Confidence: {f.confidence.value} ({f.score:.2f})")
        out.append(f"    Access:     {exposure_label(f.access, privileged_run=result.privileged)}")
        if f.access.acl_present and f.access.acl_read_grants:
            grants = ", ".join(sanitize_for_output(g) for g in f.access.acl_read_grants)
            out.append(f"    ACL read:   {grants}")
        out.append(f"    Value:      {sanitize_for_output(_display_value(f, mask))}")
        if f.username or f.password:
            pw = mask_fn(f.password) if (mask and f.password) else (f.password or "")
            u = sanitize_for_output(f.username or "")
            out.append(f"    User/Pass:  {u} / {sanitize_for_output(pw)}")
        out.append(f"    Context:    {sanitize_for_output(_display_context(f, mask))}")
        if f.evidence:
            out.append(f"    Evidence:   {sanitize_for_output(', '.join(f.evidence))}")
        if len(f.occurrences) > 1:
            out.append(f"    Also in:    {len(f.occurrences)} locations (reused secret)")
        out.append("")

    out.append("---------- SCAN SUMMARY ----------")
    out.append(f"Files discovered: {result.files_discovered}")
    out.append(f"Files analyzed:   {files_analyzed}")
    out.append(f"Files readable:   {result.files_readable}")
    out.append(f"Journald:         {journal_status} ({journal_entries} entries)")
    skipped = result.files_skipped
    if skipped:
        out.append("Skipped: " + ", ".join(f"{k}={v}" for k, v in sorted(skipped.items())))
    out.append("")

    counts = confidence_counts(findings)
    out.append(f"Findings:         {len(findings)}")
    out.append(f"  HIGH:           {counts['HIGH']}")
    out.append(f"  MEDIUM:         {counts['MEDIUM']}")
    out.append(f"  LOW:            {counts['LOW']}")

    by_type = category_counts(findings)
    if by_type:
        out.append("By type:")
        for t, n in sorted(by_type.items(), key=lambda kv: (-kv[1], kv[0])):
            out.append(f"  {t}: {n}")

    exp = exposure_counts(findings, result.privileged)
    if exp:
        out.append("Exposure:")
        for label, n in sorted(exp.items(), key=lambda kv: (-kv[1], kv[0])):
            out.append(f"  {label}: {n}")

    by_source = source_counts(findings, top=10)
    if len(by_source) > 1:
        out.append("By source (top):")
        for src, n in by_source.items():
            out.append(f"  {sanitize_for_output(src)}: {n}")
    return "\n".join(out)
