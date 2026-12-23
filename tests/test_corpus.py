import os
from pathlib import Path

import pytest

from slither.config import Config
from slither.core import crawler, scanner
from slither.model import ReadReason
from slither.readers import compressed

yaml = pytest.importorskip("yaml")

CORPUS = Path(__file__).resolve().parents[1] / "corpus"


def _load_manifest():
    with open(CORPUS / "manifest.yaml", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_manifest_loads_and_is_well_formed():
    cases = _load_manifest()
    assert isinstance(cases, list) and cases
    seen_ids = set()
    for case in cases:
        assert case["id"] not in seen_ids
        seen_ids.add(case["id"])
        assert "file" in case
        assert "expected" in case and isinstance(case["expected"], list)
        for exp in case["expected"]:
            assert "line" in exp
            assert "is_secret" in exp


def test_every_case_file_exists():
    for case in _load_manifest():
        path = CORPUS / case["file"]
        assert path.is_file(), f"missing corpus file: {case['file']}"


def test_crawler_discovers_all_cases():
    out = crawler.crawl(Config(scope=[str(CORPUS / "cases")]))
    discovered = {os.path.relpath(f.path, CORPUS) for f in out.files}
    for case in _load_manifest():
        assert case["file"] in discovered


def test_scanner_reads_every_case_and_covers_expected_lines():
    for case in _load_manifest():
        path = CORPUS / case["file"]
        max_expected = max(exp["line"] for exp in case["expected"])
        fmt = compressed.compression_of(str(path))
        if fmt:
            lines = list(compressed.iter_lines(str(path), fmt))
            assert len(lines) >= max_expected
        else:
            stats = scanner.file_stats(str(path), Config())
            assert stats.reason is ReadReason.OK, f"{case['file']} not readable as text"
            assert stats.lines >= max_expected


def test_corpus_has_positive_and_negative_labels():
    pos = neg = 0
    for case in _load_manifest():
        for exp in case["expected"]:
            if exp["is_secret"]:
                pos += 1
            else:
                neg += 1
    # the differentiator is precision, so we deliberately carry negatives
    assert pos >= 1
    assert neg >= 1
