"""Scan session orchestration.

The only place that knows the whole flow: load rules, crawl, detect, aggregate,
and hand back the result plus the discovered files and the detection stats.
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass

from . import __version__
from .config import Config
from .core import crawler
from .core.detect import detect_all
from .detectors import loader
from .model import DiscoveredFile, Finding, ReadReason, ScanResult


@dataclass
class ScanOutput:
    result: ScanResult
    files: list[DiscoveredFile]
    findings: list[Finding]
    files_analyzed: int
    journal_status: str = "disabled"
    journal_entries: int = 0
    mask: bool = False


def run_scan(config: Config) -> ScanOutput:
    log = logging.getLogger("slither")
    started = time.time()

    rules = loader.load(config.rules_path)
    log.debug(
        "ruleset: %d patterns, %d keywords, %d structure keys%s",
        len(rules.patterns), len(rules.keywords), len(rules.structure_keys),
        " (+generic, explore)" if config.explore else "",
    )

    crawl_out = crawler.crawl(config)
    files = crawl_out.files
    log.info(
        "Discovered %d files; skipped %s",
        len(files), dict(crawl_out.skipped) or "none",
    )

    detection = detect_all(files, rules, config)
    finished = time.time()

    log.info(
        "Analyzed %d files; journald %s (%d entries); %d findings in %.2fs",
        detection.files_analyzed, detection.journal_status,
        detection.journal_entries, len(detection.findings), finished - started,
    )

    readable_ok = sum(1 for f in files if f.readable and f.read_reason is ReadReason.OK)
    result = ScanResult(
        tool_version=__version__,
        scope=list(config.scope),
        privileged=os.geteuid() == 0,
        started_at=started,
        finished_at=finished,
        files_discovered=len(files),
        files_readable=readable_ok,
        files_skipped=dict(crawl_out.skipped),
        findings=detection.findings,
    )
    return ScanOutput(
        result=result,
        files=files,
        findings=detection.findings,
        files_analyzed=detection.files_analyzed,
        journal_status=detection.journal_status,
        journal_entries=detection.journal_entries,
        mask=config.mask,
    )
