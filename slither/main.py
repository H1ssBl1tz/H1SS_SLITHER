"""Entry point for the ``slither`` command."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .cli import build_parser, config_from_args
from .model import Confidence, Finding
from .reporting import json_report, sarif_report, terminal
from .session import run_scan
from .utils.logging import get_logger

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

_SEVERITY_ORDER = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


def _filter_by_severity(findings: list[Finding], min_severity: str | None) -> list[Finding]:
    if not min_severity:
        return findings
    try:
        threshold = _SEVERITY_ORDER[Confidence(min_severity.upper())]
    except (KeyError, ValueError):
        return findings
    return [f for f in findings if _SEVERITY_ORDER[f.confidence] >= threshold]


def _write(text: str, path: str | None) -> None:
    if path:
        # Restrictive permissions: the report may name sensitive paths.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text)


def _run_scan(args: argparse.Namespace) -> int:
    config = config_from_args(args)
    logger = get_logger(quiet=config.quiet, verbose=config.verbose)
    logger.info("Starting scan over: %s", ", ".join(config.scope))

    out = run_scan(config)
    findings = _filter_by_severity(out.findings, config.min_severity)

    if config.output_format == "json":
        text = json.dumps(
            json_report.build_inventory(
                out.result, out.files, findings, out.files_analyzed,
                out.journal_status, out.journal_entries, config.mask,
            ),
            indent=2,
            ensure_ascii=False,
        )
    elif config.output_format == "sarif":
        text = json.dumps(sarif_report.build_sarif(findings), indent=2, ensure_ascii=False)
    else:
        text = terminal.render(
            out.result, out.files, findings, out.files_analyzed,
            out.journal_status, out.journal_entries, config.mask,
        )

    _write(text, config.output_path)
    if config.output_path:
        logger.info("Report written to %s", config.output_path)

    return EXIT_FINDINGS if findings else EXIT_CLEAN


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else argv
    if not raw:
        # No arguments: open the interactive interface.
        from .tui import run_tui

        return run_tui()

    parser = build_parser()
    args = parser.parse_args(raw)

    if args.command == "version":
        print(f"H1SS SLITHER {__version__}")
        return EXIT_CLEAN
    if args.command == "scan":
        try:
            return _run_scan(args)
        except KeyboardInterrupt:
            print("Interrupted.", file=sys.stderr)
            return EXIT_ERROR
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
