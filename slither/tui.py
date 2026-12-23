"""Interactive interface: a findings visualizer.

Wizard-first. The operator opens the tool, starts an assessment, and inspects the
findings directly: overview, then an explorer (filter, sort), then full detail per
finding with the real value, the line context, the score justification, the access
condition and related findings. Nothing is masked or hidden by default; masking is
an explicit opt-in for a shareable report.

The flag CLI (`slither scan ...`) stays the path for automation; the wizard is
never required.
"""

from __future__ import annotations

import json
import sys

from . import __version__
from .config import DEFAULT_SCOPE, EXPLORE_SCOPE, Config
from .core.exposure import exposure_label
from .model import Confidence, Finding
from .readers import compressed, text
from .readers._lines import ScanLine
from .reporting import json_report, sarif_report
from .reporting.json_report import (
    category_counts,
    confidence_counts,
    exposure_counts,
    source_counts,
)
from .secrets.masking import mask as mask_fn
from .session import ScanOutput, run_scan
from .utils.logging import sanitize_for_output

_USE_COLOR = sys.stdout.isatty()


class C:
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    WHITE = "\033[97m"
    DIM = "\033[2m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def c(color: str, t: str) -> str:
    return t if not _USE_COLOR else f"{color}{t}{C.RESET}"


def info(m: str) -> None:
    print(f"{c(C.CYAN, '[*]')} {m}")


def success(m: str) -> None:
    print(f"{c(C.GREEN, '[+]')} {m}")


def error(m: str) -> None:
    print(f"{c(C.RED, '[-]')} {m}")


def warning(m: str) -> None:
    print(f"{c(C.YELLOW, '[!]')} {m}")


_W = 64


def _top() -> str:
    return "┌" + "─" * _W + "┐"


def _mid() -> str:
    return "├" + "─" * _W + "┤"


def _bot() -> str:
    return "└" + "─" * _W + "┘"


def _row(t: str) -> str:
    clean = sanitize_for_output(t)
    if len(clean) > _W - 2:
        clean = clean[: _W - 5] + "..."
    return f"│ {clean}{' ' * (_W - 2 - len(clean))} │"


def _title(t: str) -> str:
    pad = _W - len(t)
    left = pad // 2
    return f"│{' ' * left}{t}{' ' * (pad - left)}│"


_BANNER = r"""
 @@@@@@   @@@       @@@  @@@@@@@  @@@  @@@  @@@@@@@@  @@@@@@@   
@@@@@@@   @@@       @@@  @@@@@@@  @@@  @@@  @@@@@@@@  @@@@@@@@  
!@@       @@!       @@!    @@!    @@!  @@@  @@!       @@!  @@@  
!@!       !@!       !@!    !@!    !@!  @!@  !@!       !@!  @!@  
!!@@!!    @!!       !!@    @!!    @!@!@!@!  @!!!:!    @!@!!@!   
 !!@!!!   !!!       !!!    !!!    !!!@!!!!  !!!!!:    !!@!@!    
     !:!  !!:       !!:    !!:    !!:  !!!  !!:       !!: :!!   
    !:!    :!:      :!:    :!:    :!:  !:!  :!:       :!:  !:!  
:::: ::    :: ::::   ::     ::    ::   :::   :: ::::  ::   :::  
:: : :    : :: : :  :       :      :   : :  : :: ::    :   : :  
"""


def print_banner() -> None:
    print(c(C.RED, _BANNER))
    print(f"  {c(C.BOLD, 'H1SS SLITHER')}  |  Linux Log Exposure  |  v{__version__}")
    print(c(C.DIM, "  Full visibility. Authorized assessment only."))
    print()


def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        v = input(f"  {label}{hint}: ").strip()
    except EOFError:
        return default
    return v or default


def _yes_no(label: str, default: bool = False) -> bool:
    ans = _prompt(f"{label} ({'Y/n' if default else 'y/N'})").lower()
    return default if not ans else ans in ("y", "yes", "s", "sim")


# ---------------------------------------------------------------- configuration


def _status_panel(cfg: Config) -> None:
    rows = [
        ("Scope", ", ".join(cfg.scope)),
        ("Mode", "explore (wide net)" if cfg.explore else "focused"),
        ("User-only", "yes" if cfg.user_only else "no"),
        ("Journald", "on" if cfg.include_journal else "off"),
        ("Values", "MASKED" if cfg.mask else "full (visible)"),
    ]
    print(_top())
    print(_title("SCAN CONFIGURATION"))
    print(_mid())
    for k, v in rows:
        print(_row(f"{k:<11}: {v}"))
    print(_bot())
    print()


def _configure() -> Config:
    print()
    info("Leave blank to accept the [default].")
    raw = _prompt("Paths to scan, comma-separated", "/var/log")
    scope = [p.strip() for p in raw.split(",") if p.strip()] or list(DEFAULT_SCOPE)

    explore = _yes_no("Explore mode (wider scope + generic detectors)", False)
    if explore and raw.strip() in ("", "/var/log"):
        if _yes_no("Use the wide explore scope (/etc, /home, ...)", True):
            scope = list(EXPLORE_SCOPE)

    user_only = _yes_no("Only files the current user can read", False)
    include_journal = _yes_no("Read the systemd journal", True)
    mask = _yes_no("Mask values (only for a report you will hand off)", False)

    return Config(
        scope=scope,
        deep=explore,
        user_only=user_only,
        explore=explore,
        include_journal=include_journal,
        mask=mask,
    )


# -------------------------------------------------------------------- overview


def _overview(out: ScanOutput) -> None:
    r = out.result
    print(_top())
    print(_title("OVERVIEW"))
    print(_mid())
    print(_row(f"Files discovered : {r.files_discovered}"))
    print(_row(f"Files analyzed   : {out.files_analyzed}"))
    print(_row(f"Files readable   : {r.files_readable}"))
    print(_row(f"Journald         : {out.journal_status} ({out.journal_entries} entries)"))
    if r.files_skipped:
        print(_row("Skipped / errors :"))
        for k, v in sorted(r.files_skipped.items()):
            print(_row(f"   {k}: {v}"))
    print(_mid())
    print(_row(f"Findings         : {len(out.findings)}"))
    for label, counts in (
        ("By confidence", confidence_counts(out.findings)),
        ("By type", category_counts(out.findings)),
        ("By exposure", exposure_counts(out.findings, r.privileged)),
    ):
        items = [(k, v) for k, v in counts.items() if v]
        if items:
            print(_row(f"{label}:"))
            for k, v in sorted(items, key=lambda kv: (-kv[1], kv[0])):
                print(_row(f"   {k}: {v}"))
    by_src = source_counts(out.findings, top=8)
    if len(by_src) > 1:
        print(_row("By source:"))
        for src, n in by_src.items():
            print(_row(f"   {src.split('/')[-1]}: {n}"))
    print(_bot())
    print()


# -------------------------------------------------------------------- explorer


def _conf_color(conf: Confidence) -> str:
    return {Confidence.HIGH: C.RED, Confidence.MEDIUM: C.YELLOW, Confidence.LOW: C.DIM}[conf]


def _short(value: str, n: int = 40) -> str:
    v = sanitize_for_output(value.replace("\n", " "))
    return v if len(v) <= n else v[: n - 3] + "..."


def _list(findings: list[Finding], mask: bool) -> None:
    if not findings:
        warning("No findings match the current filter.")
        return
    for i, f in enumerate(findings, 1):
        val = f.masked_value if mask else (f.raw_value or "")
        name = f.source_path.split("/")[-1]
        conf = c(_conf_color(f.confidence), f"{f.confidence.value:<6}")
        print(
            f"  {c(C.GREEN, f'{i:>3}')}  {conf} {f.category.value:<20} "
            f"{name}:{f.line_no}  {_short(val)}"
        )
    print()


def _file_window(f: Finding, radius: int = 3) -> list[ScanLine]:
    if f.source_path.startswith("journald:"):
        return []
    try:
        fmt = compressed.compression_of(f.source_path)
        if fmt:
            lines = list(compressed.iter_lines(f.source_path, fmt))
        else:
            lines = list(text.iter_lines(f.source_path))
    except Exception:
        return []
    lo = max(0, f.line_no - 1 - radius)
    hi = min(len(lines), f.line_no + radius)
    return lines[lo:hi]


def _detail(out: ScanOutput, f: Finding, mask: bool) -> None:
    priv = out.result.privileged
    value = f.masked_value if mask else (f.raw_value or "")
    ctx = f.context
    if mask and f.raw_value:
        ctx = ctx.replace(f.raw_value, f.masked_value)

    print()
    print(_top())
    print(_title(f"FINDING {f.id}"))
    print(_bot())
    print(f"  {c(C.BOLD, 'Type')}        : {f.category.value}")
    print(f"  {c(C.BOLD, 'Confidence')}  : "
          f"{c(_conf_color(f.confidence), f.confidence.value)} (score {f.score:.2f})")
    print(f"  {c(C.BOLD, 'Value')}       : {c(C.RED, sanitize_for_output(value))}")
    if f.username or f.password:
        pw = mask_fn(f.password) if (mask and f.password) else (f.password or "")
        print(f"  {c(C.BOLD, 'User / Pass')} : "
              f"{sanitize_for_output(f.username or '')} / {c(C.RED, sanitize_for_output(pw))}")
    print(f"  {c(C.BOLD, 'Context')}     : {sanitize_for_output(ctx)}")
    print(f"  {c(C.BOLD, 'File')}        : {sanitize_for_output(f.source_path)}")
    print(f"  {c(C.BOLD, 'Line/offset')} : {f.line_no} / byte {f.byte_offset}")
    print(f"  {c(C.BOLD, 'Rule')}        : {f.rule_id}")
    print(f"  {c(C.BOLD, 'Why (score)')} : {sanitize_for_output(', '.join(f.evidence) or 'n/a')}")

    acc = f.access
    cond = [
        f"exposure={exposure_label(acc, privileged_run=priv)}",
        f"mode={acc.mode:04o}",
        f"uid={acc.uid}", f"gid={acc.gid}",
        f"world_readable={acc.world_readable}",
        f"world_reachable={acc.world_reachable}",
    ]
    if acc.acl_present:
        cond.append(f"acl={','.join(acc.acl_read_grants) or 'present'}")
    print(f"  {c(C.BOLD, 'Access')}      : {sanitize_for_output('; '.join(cond))}")

    if len(f.occurrences) > 1:
        print(f"  {c(C.BOLD, 'Also in')}     : {len(f.occurrences)} locations (reused secret)")
        for loc in f.occurrences[:8]:
            print(f"      {sanitize_for_output(loc)}")

    related = [
        g for g in out.findings
        if g is not f and (g.source_path == f.source_path or g.category == f.category)
    ][:5]
    if related:
        print(f"  {c(C.BOLD, 'Related')}     :")
        for g in related:
            print(f"      {g.id} {g.category.value} {g.source_path.split('/')[-1]}:{g.line_no}")

    window = _file_window(f)
    if window:
        print(f"  {c(C.BOLD, 'File context')}:")
        for ln in window:
            marker = c(C.RED, ">>") if ln.line_no == f.line_no else "  "
            shown = ln.text if not mask else ln.text.replace(f.raw_value or "\x00", f.masked_value)
            print(f"    {marker} {ln.line_no:>5}: {sanitize_for_output(_short(shown, 80))}")
    print()


def _apply_filter(findings: list[Finding]) -> list[Finding]:
    print("  Filter by: [t]ype  [c]onfidence  [e]xposure  [enter]=cancel")
    k = _prompt("  field").lower()
    if k == "t":
        val = _prompt("  type contains").upper()
        return [f for f in findings if val in f.category.value]
    if k == "c":
        val = _prompt("  confidence (LOW/MEDIUM/HIGH)").upper()
        return [f for f in findings if f.confidence.value == val]
    if k == "e":
        val = _prompt("  exposure contains").lower()
        return [f for f in findings if val in exposure_label(f.access, privileged_run=False)]
    return findings


def _sort(findings: list[Finding]) -> list[Finding]:
    print("  Sort by: [s]core  [t]ype  [f]ile  [enter]=cancel")
    k = _prompt("  key").lower()
    if k == "s":
        return sorted(findings, key=lambda f: f.score, reverse=True)
    if k == "t":
        return sorted(findings, key=lambda f: f.category.value)
    if k == "f":
        return sorted(findings, key=lambda f: (f.source_path, f.line_no))
    return findings


def _grouped(findings: list[Finding], mask: bool) -> None:
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.source_path, []).append(f)
    for src in sorted(groups, key=lambda s: (-len(groups[s]), s)):
        items = groups[src]
        print(f"  {c(C.CYAN, src)}  ({len(items)})")
        for f in items:
            val = f.masked_value if mask else (f.raw_value or "")
            conf = c(_conf_color(f.confidence), f"{f.confidence.value:<6}")
            print(f"      {conf} {f.category.value:<20} L{f.line_no}  {_short(val)}")
    print()


def _explore(out: ScanOutput) -> None:
    mask = out.mask
    view = list(out.findings)
    while True:
        print(c(C.DIM, f"  {len(view)} finding(s) shown"
                       f"{'' if len(view) == len(out.findings) else ' (filtered)'}"))
        _list(view, mask)
        print(c(C.DIM, "  <n>=detail  f=filter  s=sort  g=group  a=all  x=export  b=back"))
        cmd = _prompt("  >").lower()
        if cmd in ("b", "q", "", "back"):
            return
        if cmd == "f":
            view = _apply_filter(view)
        elif cmd == "s":
            view = _sort(view)
        elif cmd == "g":
            _grouped(view, mask)
        elif cmd == "a":
            view = list(out.findings)
        elif cmd == "x":
            _export(out, view, mask)
        elif cmd.isdigit():
            idx = int(cmd)
            if 1 <= idx <= len(view):
                _detail(out, view[idx - 1], mask)
            else:
                error("Out of range.")
        else:
            error("Unknown command.")


def _export(out: ScanOutput, findings: list[Finding], mask: bool) -> None:
    fmt = _prompt("Export format (json/sarif)", "json").lower()
    path = _prompt("Save to file", "slither-report.json" if fmt == "json" else "slither.sarif")
    if not path:
        warning("Cancelled.")
        return
    import os

    if fmt == "sarif":
        data = sarif_report.build_sarif(findings)
    else:
        data = json_report.build_inventory(
            out.result, out.files, findings, out.files_analyzed,
            out.journal_status, out.journal_entries, mask,
        )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(data, indent=2, ensure_ascii=False))
    success(f"Saved {len(findings)} finding(s) to {path} (mode 0600)")


# ------------------------------------------------------------------------ run


def _run(cfg: Config) -> None:
    _status_panel(cfg)
    if cfg.mask:
        info("Values will be masked in this run.")
    if not _yes_no("Start scan", True):
        warning("Cancelled.")
        return
    print()
    info("Scanning...")
    out = run_scan(cfg)
    print()
    _overview(out)
    if out.findings:
        _explore(out)
    else:
        success("No exposures found.")


def _menu() -> str:
    print(_top())
    print(_title("MENU"))
    print(_mid())
    print(_row("1  Quick scan   (/var/log)"))
    print(_row("2  Configure and scan"))
    print(_row("3  Explore scan  (widest net)"))
    print(_row("q  Quit"))
    print(_bot())
    try:
        return input("  Select: ").strip().lower()
    except EOFError:
        return "q"


def run_tui() -> int:
    print_banner()
    warning("Use only on systems you are authorized to assess.")
    while True:
        print()
        try:
            choice = _menu()
            if choice == "1":
                _run(Config(scope=list(DEFAULT_SCOPE)))
            elif choice == "2":
                _run(_configure())
            elif choice == "3":
                _run(Config(scope=list(EXPLORE_SCOPE), deep=True, explore=True))
            elif choice in ("q", "quit", "exit", "0"):
                print(c(C.DIM, "  bye."))
                return 0
            else:
                error("Unknown option.")
        except KeyboardInterrupt:
            print()
            warning("Back to menu (Ctrl-C again at the menu to quit).")
        except Exception as exc:  # keep the wizard alive on any single-scan failure
            error(f"Operation failed: {exc}")
