"""Logging for the tool itself.

Two rules that hold from Phase 0, even before there is any secret to leak:

1. The tool never logs a raw secret value.
2. Any path or name that reaches output or the log is sanitised against
   terminal control sequences (defence against report injection).
"""

from __future__ import annotations

import logging
import re
import sys

_ANSI_AND_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x1b]")


def sanitize_for_output(text: str) -> str:
    """Strip terminal control and ANSI escape bytes from untrusted text.

    Log lines and file paths may contain attacker-controlled bytes; a crafted
    escape sequence could rewrite the operator's terminal or a report. We
    replace every control byte (including ESC) with a visible placeholder.
    """

    return _ANSI_AND_CONTROL.sub("\ufffd", text)


def get_logger(*, quiet: bool = False, verbose: bool = False) -> logging.Logger:
    """Return the tool logger, configured once per process."""

    logger = logging.getLogger("slither")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        logger.addHandler(handler)
    if quiet:
        logger.setLevel(logging.ERROR)
    elif verbose:
        logger.setLevel(logging.DEBUG)
    else:
        logger.setLevel(logging.INFO)
    return logger
