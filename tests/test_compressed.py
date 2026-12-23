import bz2
import gzip
import lzma

import pytest

from slither.readers import compressed
from slither.readers._lines import DecompressionBombError


def test_compression_of():
    assert compressed.compression_of("app.log.1.gz") == "gz"
    assert compressed.compression_of("x.bz2") == "bz2"
    assert compressed.compression_of("x.xz") == "xz"
    assert compressed.compression_of("journal.zst") == "zst"
    assert compressed.compression_of("plain.log") is None


def test_gzip_roundtrip(tmp_path):
    p = tmp_path / "a.log.gz"
    with gzip.open(p, "wb") as f:
        f.write(b"password=supersecret\nhello world\n")
    lines = list(compressed.iter_lines(str(p), "gz"))
    assert [ln.text for ln in lines] == ["password=supersecret", "hello world"]
    assert lines[0].byte_offset == 0
    assert lines[1].byte_offset == 21


def test_bzip2_roundtrip(tmp_path):
    p = tmp_path / "a.log.bz2"
    with bz2.open(p, "wb") as f:
        f.write(b"token=abc\nxyz\n")
    assert [ln.text for ln in compressed.iter_lines(str(p), "bz2")] == ["token=abc", "xyz"]


def test_xz_roundtrip(tmp_path):
    p = tmp_path / "a.log.xz"
    with lzma.open(p, "wb") as f:
        f.write(b"secret=1234567\n")
    assert [ln.text for ln in compressed.iter_lines(str(p), "xz")] == ["secret=1234567"]


def test_decompression_bomb_guard(tmp_path):
    p = tmp_path / "bomb.log.gz"
    with gzip.open(p, "wb") as f:
        f.write(b"A" * 1_000_000 + b"\n")  # compresses tiny, expands large
    with pytest.raises(DecompressionBombError):
        list(compressed.iter_lines(str(p), "gz", max_decompressed=1000))
