import tracemalloc

import pytest

from slither.config import Config
from slither.core import scanner
from slither.model import ReadReason
from slither.readers import text


def test_iter_lines_offsets_and_text(tmp_path):
    f = tmp_path / "a.log"
    f.write_bytes(b"alpha\nbeta\ngamma\n")
    lines = list(text.iter_lines(str(f)))
    assert [ln.text for ln in lines] == ["alpha", "beta", "gamma"]
    assert [ln.line_no for ln in lines] == [1, 2, 3]
    assert [ln.byte_offset for ln in lines] == [0, 6, 11]
    assert all(not ln.truncated for ln in lines)


def test_iter_lines_without_trailing_newline(tmp_path):
    f = tmp_path / "a.log"
    f.write_bytes(b"one\ntwo")
    lines = list(text.iter_lines(str(f)))
    assert [ln.text for ln in lines] == ["one", "two"]
    assert lines[-1].byte_offset == 4


def test_long_line_is_truncated(tmp_path):
    f = tmp_path / "big.log"
    f.write_bytes(b"x" * 5000 + b"\nshort\n")
    lines = list(text.iter_lines(str(f), max_line_len=100))
    assert lines[0].truncated is True
    assert len(lines[0].text) == 100
    assert lines[1].text == "short"
    assert lines[1].truncated is False
    # offset of the second line is past the full (untruncated) first line
    assert lines[1].byte_offset == 5001


def test_binary_file_is_refused(tmp_path):
    f = tmp_path / "bin.log"
    f.write_bytes(b"text\x00more\n")
    with pytest.raises(text.BinaryFileError):
        list(text.iter_lines(str(f)))


def test_too_large_is_refused(tmp_path):
    f = tmp_path / "huge.log"
    f.write_bytes(b"data\n" * 100)
    with pytest.raises(text.FileTooLargeError):
        list(text.iter_lines(str(f), max_file_size=10))


def test_encoding_fallback(tmp_path):
    f = tmp_path / "latin.log"
    # 0xff is invalid utf-8; must fall back to latin-1 without raising
    f.write_bytes(b"caf\xe9 start\n")
    lines = list(text.iter_lines(str(f)))
    assert lines[0].text.startswith("caf")


def test_file_stats_maps_reasons(tmp_path):
    good = tmp_path / "g.log"
    good.write_bytes(b"a\nb\nc\n")
    stats = scanner.file_stats(str(good), Config())
    assert stats.reason is ReadReason.OK
    assert stats.lines == 3

    binf = tmp_path / "b.log"
    binf.write_bytes(b"a\x00b\n")
    assert scanner.file_stats(str(binf), Config()).reason is ReadReason.BINARY


def test_huge_single_line_bounded_memory(tmp_path):
    f = tmp_path / "oneline.log"
    f.write_bytes(b"A" * (4 * 1024 * 1024) + b"\n")  # 4 MiB single line
    tracemalloc.start()
    lines = list(text.iter_lines(str(f), block_size=64 * 1024, max_line_len=1024))
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert len(lines) == 1
    assert lines[0].truncated is True
    assert len(lines[0].text) == 1024
    # peak well under the file size: proves we did not buffer the whole line
    assert peak < 1024 * 1024
