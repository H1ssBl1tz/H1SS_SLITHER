"""Precision/recall gate against the labelled corpus (Phase 1 acceptance).

Decision 2: precision >= 0.90 on HIGH findings, recall measured too.
"""

import os
from pathlib import Path

import pytest

from slither.config import Config
from slither.core import crawler
from slither.core.detect import detect_all
from slither.detectors.loader import load_default
from slither.model import Confidence

yaml = pytest.importorskip("yaml")

CORPUS = Path(__file__).resolve().parents[1] / "corpus"


def _manifest():
    with open(CORPUS / "manifest.yaml", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _run():
    out = crawler.crawl(Config(scope=[str(CORPUS / "cases")]))
    det = detect_all(out.files, load_default(), Config())
    findings = []
    for f in det.findings:
        rel = os.path.relpath(f.source_path, CORPUS)
        findings.append((rel, f.line_no, f.confidence))
    return findings


def test_precision_and_recall_meet_the_gate():
    findings = _run()
    found_lines = {(rel, ln) for rel, ln, _ in findings}
    high_lines = {(rel, ln) for rel, ln, conf in findings if conf is Confidence.HIGH}

    expected_true = set()
    expected_false = set()
    for case in _manifest():
        rel = case["file"]
        for exp in case["expected"]:
            key = (rel, exp["line"])
            (expected_true if exp["is_secret"] else expected_false).add(key)

    # Recall over the labelled secrets
    tp = found_lines & expected_true
    recall = len(tp) / len(expected_true)
    assert recall >= 0.90, f"recall {recall:.2f} below gate; missed {expected_true - found_lines}"

    # Precision on HIGH findings
    high_tp = high_lines & expected_true
    precision_high = len(high_tp) / len(high_lines) if high_lines else 1.0
    assert precision_high >= 0.90, f"HIGH precision {precision_high:.2f} below gate"

    # No finding of any confidence on a deliberately negative line
    assert not (found_lines & expected_false), f"false positives: {found_lines & expected_false}"
