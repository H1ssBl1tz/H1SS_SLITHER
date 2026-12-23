import json
from pathlib import Path

from slither.main import main

CORPUS_CASES = str(Path(__file__).resolve().parents[1] / "corpus" / "cases")


def test_scan_json_full_visibility(capsys):
    code = main(["scan", "--path", CORPUS_CASES, "--no-journal", "--format", "json"])
    assert code == 1  # findings present -> non-zero exit
    raw = capsys.readouterr().out
    data = json.loads(raw)
    assert data["tool"] == "H1SS SLITHER"
    assert data["schema"] == "2"
    assert data["masked"] is False
    assert data["summary"]["findings_total"] >= 5
    assert data["summary"]["findings_by_type"]
    # full visibility: the real secret is present by default
    assert "AKIAIOSFODNN7EXAMPLE" in raw
    sample = data["findings"][0]
    for key in ("id", "source_path", "line", "type", "confidence", "value", "context", "evidence"):
        assert key in sample


def test_scan_json_masked(capsys):
    code = main(["scan", "--path", CORPUS_CASES, "--no-journal", "--format", "json", "--mask"])
    assert code == 1
    raw = capsys.readouterr().out
    data = json.loads(raw)
    assert data["masked"] is True
    assert "AKIAIOSFODNN7EXAMPLE" not in raw


def test_min_severity_filter(capsys):
    main([
        "scan", "--path", CORPUS_CASES, "--no-journal",
        "--format", "json", "--min-severity", "HIGH",
    ])
    data = json.loads(capsys.readouterr().out)
    assert all(f["confidence"] == "HIGH" for f in data["findings"])


def test_scan_terminal(capsys):
    main(["scan", "--path", CORPUS_CASES, "--no-journal", "--format", "terminal"])
    out = capsys.readouterr().out
    assert "H1SS SLITHER" in out
    assert "SCAN SUMMARY" in out
    assert "Potential exposure" in out
    assert "Evidence:" in out


def test_sarif_output(capsys):
    main(["scan", "--path", CORPUS_CASES, "--no-journal", "--format", "sarif"])
    data = json.loads(capsys.readouterr().out)
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"]


def test_version(capsys):
    assert main(["version"]) == 0
    assert "H1SS SLITHER" in capsys.readouterr().out


def test_output_file_is_restrictive(tmp_path):
    out_file = tmp_path / "report.json"
    main([
        "scan", "--path", CORPUS_CASES, "--no-journal",
        "--format", "json", "--output", str(out_file),
    ])
    assert out_file.is_file()
    assert (out_file.stat().st_mode & 0o777) == 0o600
    json.loads(out_file.read_text())
