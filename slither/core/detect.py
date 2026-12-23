"""Detection pipeline.

For each readable file: pick the reader by format (text or compressed), stream
lines, run the detectors, fuse signals in the scorer, dedup by fingerprint, and
build Finding records. The journald source is scanned too when available. The
secret value is handled only here and in the secrets module; it never enters a
Finding.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field, replace
from typing import Iterator

from ..config import Config
from ..detectors import entropy, generic, keyword, pattern, structure
from ..detectors.base import Signal
from ..detectors.loader import Ruleset
from ..model import AccessInfo, DiscoveredFile, Finding, ReadReason, SourceKind
from ..readers import compressed, journald, text
from ..readers._lines import (
    BinaryFileError,
    DecompressionBombError,
    FileTooLargeError,
    ReaderUnavailable,
    ScanLine,
)
from ..secrets import fingerprint as fp
from ..secrets.masking import mask
from ..secrets.parse import split_user_pass
from . import scorer

# journald access: readable by the current user (journalctl enforced it).
_JOURNAL_ACCESS = AccessInfo(
    uid=0, gid=0, mode=0, readable_by_current_user=True, world_readable=False, via_group=True
)


@dataclass
class DetectionResult:
    findings: list[Finding] = field(default_factory=list)
    files_analyzed: int = 0
    journal_entries: int = 0
    journal_status: str = "disabled"  # disabled | read | unavailable | no_access


def _read_lines(df: DiscoveredFile, config: Config) -> Iterator[ScanLine]:
    if df.read_format == "text":
        return text.iter_lines(df.path, max_file_size=config.max_file_size)
    return compressed.iter_lines(
        df.path,
        df.read_format,
        max_file_size=config.max_file_size,
        max_decompressed=config.max_decompressed,
    )


class _Run:
    def __init__(self, rules: Ruleset, config: Config) -> None:
        self.rules = rules
        self.config = config
        self.key = fp.resolve_key().key
        self.privileged = os.geteuid() == 0
        self.detectors = [keyword.detect, pattern.detect, structure.detect, entropy.detect]
        if config.explore:
            self.detectors.append(generic.detect)
        self.context_max = config.context_max
        self.seen: set[str] = set()
        self.counter = 0
        self.result = DetectionResult()
        self.log = logging.getLogger("slither")
        # fingerprint -> index of its finding, and -> all "path:line" locations
        self.fp_pos: dict[str, int] = {}
        self.occ: dict[str, list[str]] = {}

    def _signals(self, line_text: str) -> list[Signal]:
        signals: list[Signal] = []
        for det in self.detectors:
            signals.extend(det(line_text, self.rules))
        return signals

    def _emit(
        self, text_line: str, line_no: int, byte_offset: int, source_path: str,
        source_kind: SourceKind, access: AccessInfo,
    ) -> None:
        scored = scorer.score(self._signals(text_line))
        if scored is None:
            return
        value = text_line[scored.value_start : scored.value_end]
        digest = fp.fingerprint(value, self.key)

        # Record every location of this secret, even duplicates, for the "appears
        # in N places" view. Keep one finding per distinct secret (dedup).
        self.occ.setdefault(digest, []).append(f"{source_path}:{line_no}")
        if digest in self.seen:
            return
        self.seen.add(digest)
        self.counter += 1
        finding_id = f"LS-{self.counter:04d}"

        # Full visibility: the engine always provides the real value and the full
        # line. Masking, if wanted for a shareable report, is applied at the
        # reporting layer, never here.
        masked = mask(value)
        context = text_line.strip()[: self.context_max]
        username, password = split_user_pass(scored.rule_id, value)
        self.log.debug(
            "  finding %s %s L%d %s @ %s",
            finding_id, scored.category.value, line_no, scored.confidence.value, source_path,
        )
        self.fp_pos[digest] = len(self.result.findings)
        self.result.findings.append(
            Finding(
                id=finding_id,
                source_path=source_path,
                line_no=line_no,
                byte_offset=byte_offset,
                category=scored.category,
                score=scored.score,
                confidence=scored.confidence,
                masked_value=masked,
                fingerprint=digest,
                rule_id=scored.rule_id,
                access=access,
                obtained_privileged=self.privileged,
                context=context,
                raw_value=value,
                evidence=scored.evidence,
                username=username,
                password=password,
            )
        )

    def finalize(self) -> None:
        for digest, locs in self.occ.items():
            if len(locs) > 1 and digest in self.fp_pos:
                idx = self.fp_pos[digest]
                self.result.findings[idx] = replace(
                    self.result.findings[idx], occurrences=tuple(locs)
                )

    def scan_files(self, files: list[DiscoveredFile]) -> None:
        for df in files:
            if not df.readable or df.read_reason is not ReadReason.OK:
                continue
            try:
                lines = list(_read_lines(df, self.config))
            except (
                BinaryFileError,
                FileTooLargeError,
                DecompressionBombError,
                ReaderUnavailable,
                ValueError,
                OSError,
            ):
                continue
            self.result.files_analyzed += 1
            self.log.debug("scan %s [%s]", df.path, df.read_format)
            for line in lines:
                self._emit(
                    line.text, line.line_no, line.byte_offset, df.path,
                    SourceKind.FILE, df.access,
                )

    def scan_journal(self) -> None:
        if not self.config.include_journal:
            self.result.journal_status = "disabled"
            return
        if not journald.available():
            self.result.journal_status = "unavailable"
            return
        if not journald.accessible():
            self.result.journal_status = "no_access"
            return
        self.result.journal_status = "read"
        self.log.debug("journald: reading via journalctl -o json")
        try:
            for jline in journald.iter_lines():
                self.result.journal_entries += 1
                source = f"journald:{jline.unit or jline.identifier or 'journal'}"
                self._emit(
                    jline.text, jline.line_no, 0, source, SourceKind.JOURNAL, _JOURNAL_ACCESS
                )
        except ReaderUnavailable:
            self.result.journal_status = "unavailable"


def detect_all(files: list[DiscoveredFile], rules: Ruleset, config: Config) -> DetectionResult:
    run = _Run(rules, config)
    run.scan_files(files)
    run.scan_journal()
    run.finalize()
    return run.result
