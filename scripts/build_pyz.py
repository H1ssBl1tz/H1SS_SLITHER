#!/usr/bin/env python3
"""Build the single-file field artifact: dist/slither.pyz.

The result runs with the target's own python3 (``python3 slither.pyz scan ...``),
is stdlib-only, and carries the embedded default ruleset, so it needs no install
and no external files. Source stays modular; this is only the build output.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]


def main() -> int:
    src = ROOT / "slither"
    out = ROOT / "dist" / "slither.pyz"
    out.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        shutil.copytree(
            src,
            pathlib.Path(tmp) / "slither",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        # Top-level entry that propagates the exit code. zipapp's own "-m" stub
        # calls main() without sys.exit, so the field artifact would always exit
        # 0 and never signal findings (exit code 1) to CI. Write our own instead.
        (pathlib.Path(tmp) / "__main__.py").write_text(
            "import sys\nfrom slither.main import main\nsys.exit(main())\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                sys.executable, "-m", "zipapp", tmp,
                "-o", str(out),
                "-p", "/usr/bin/env python3",
            ],
            check=True,
        )
    os.chmod(out, 0o755)
    print(f"built {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
