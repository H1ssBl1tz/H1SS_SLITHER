"""Full-visibility by default; masking only at the reporting layer."""

from slither.config import Config
from slither.core import crawler
from slither.core.detect import detect_all
from slither.detectors.loader import load_default
from slither.reporting import json_report


def _finding(tmp_path):
    (tmp_path / "app.log").write_bytes(b"DEBUG: password=supersecret123 used\n")
    files = crawler.crawl(Config(scope=[str(tmp_path)])).files
    findings = detect_all(files, load_default(), Config(scope=[str(tmp_path)])).findings
    return next(f for f in findings if f.category.value == "PASSWORD")


def test_engine_always_has_real_value_and_context(tmp_path):
    f = _finding(tmp_path)
    assert f.raw_value == "supersecret123"
    assert "password=supersecret123" in f.context
    assert f.evidence  # score justification is populated


def test_report_default_shows_real_value(tmp_path):
    f = _finding(tmp_path)
    d = json_report.finding_dict(f, mask=False, privileged=False)
    assert d["value"] == "supersecret123"
    assert "supersecret123" in d["context"]


def test_report_mask_hides_value(tmp_path):
    f = _finding(tmp_path)
    d = json_report.finding_dict(f, mask=True, privileged=False)
    assert "supersecret123" not in d["value"]
    assert "supersecret123" not in d["context"]
    assert d["value"] == f.masked_value
