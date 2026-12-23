"""Command-line interface (argparse, zero dependencies)."""

from __future__ import annotations

import argparse

from . import __version__
from .config import (
    DEFAULT_MAX_DECOMPRESSED,
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_FILE_SIZE,
    DEFAULT_SCOPE,
    EXPLORE_SCOPE,
    Config,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="slither",
        description="H1SS SLITHER - Linux log exposure scanner for offensive security assessment.",
    )
    parser.add_argument("--version", action="version", version=f"H1SS SLITHER {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a scope for exposed credentials and report findings.")
    scan.add_argument(
        "--path",
        action="append",
        dest="paths",
        metavar="PATH",
        help=f"Scanning target (repeatable). Defaults to {', '.join(DEFAULT_SCOPE)}.",
    )
    scan.add_argument(
        "--deep", action="store_true", help="Discover all files, not just log candidates."
    )
    scan.add_argument(
        "--user-only", action="store_true", help="Only files readable by the current user."
    )
    scan.add_argument(
        "--include", action="append", default=[], metavar="GLOB",
        help="Extra filename patterns to include.",
    )
    scan.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB",
        help="Path patterns to exclude.",
    )
    scan.add_argument(
        "--format", choices=["terminal", "json", "sarif"], default="terminal",
        help="Report format.",
    )
    scan.add_argument(
        "--rules", metavar="FILE", help="External YAML ruleset (merged with the embedded defaults)."
    )
    scan.add_argument(
        "--output", metavar="FILE", help="Write the report to a file instead of stdout."
    )
    scan.add_argument(
        "--min-severity", metavar="LEVEL", help="Filter findings by minimum confidence (LOW, MEDIUM, HIGH)."
    )
    scan.add_argument(
        "--explore", action="store_true",
        help="Widest net: generic detectors, scan all files, and a wider default scope.",
    )
    scan.add_argument(
        "--no-journal", action="store_true", help="Do not read the systemd journal."
    )
    scan.add_argument(
        "--mask", action="store_true",
        help="Mask values in the output (for a shareable report); default shows them in full.",
    )
    scan.add_argument(
        "--max-decompressed", type=int, default=DEFAULT_MAX_DECOMPRESSED, metavar="BYTES",
        help="Decompressed-output ceiling per file (bomb guard).",
    )
    scan.add_argument("--no-color", action="store_true", help="Disable terminal colours.")
    scan.add_argument("--quiet", action="store_true", help="Reduce logging.")
    scan.add_argument("--verbose", action="store_true", help="More execution detail.")
    scan.add_argument(
        "--max-file-size", type=int, default=DEFAULT_MAX_FILE_SIZE, metavar="BYTES",
        help="Per-file size ceiling.",
    )
    scan.add_argument(
        "--max-depth", type=int, default=DEFAULT_MAX_DEPTH, metavar="N",
        help="Recursion depth limit.",
    )

    sub.add_parser("version", help="Print the version and exit.")
    return parser


def config_from_args(args: argparse.Namespace) -> Config:
    explore = args.explore
    if args.paths:
        scope = list(args.paths)
    else:
        scope = list(EXPLORE_SCOPE if explore else DEFAULT_SCOPE)
    return Config(
        scope=scope,
        deep=args.deep or explore,
        user_only=args.user_only,
        include=list(args.include),
        exclude=list(args.exclude),
        output_format=args.format,
        output_path=args.output,
        min_severity=args.min_severity,
        rules_path=args.rules,
        no_color=args.no_color,
        quiet=args.quiet,
        verbose=args.verbose,
        max_file_size=args.max_file_size,
        max_decompressed=args.max_decompressed,
        max_depth=args.max_depth,
        explore=explore,
        include_journal=not args.no_journal,
        mask=args.mask,
    )
