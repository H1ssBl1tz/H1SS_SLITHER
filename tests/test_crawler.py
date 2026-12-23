import os

import pytest

from slither.config import Config
from slither.core import crawler
from slither.model import ReadReason


def _by_name(files):
    return {os.path.basename(f.path): f for f in files}


def test_discovers_candidates_and_recurses(tmp_path):
    (tmp_path / "app.log").write_bytes(b"hello\n")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "service.log").write_bytes(b"world\n")
    (tmp_path / "notes.md").write_bytes(b"not a log\n")

    out = crawler.crawl(Config(scope=[str(tmp_path)]))
    found = _by_name(out.files)

    assert "app.log" in found
    assert "service.log" in found  # recursion worked
    assert "notes.md" not in found  # .md is not a candidate
    assert out.skipped.get("not_candidate", 0) >= 1
    assert found["app.log"].read_reason is ReadReason.OK


def test_binary_candidate_marked(tmp_path):
    (tmp_path / "bin.log").write_bytes(b"abc\x00def\n")
    out = crawler.crawl(Config(scope=[str(tmp_path)]))
    found = _by_name(out.files)
    assert found["bin.log"].read_reason is ReadReason.BINARY


def test_symlink_is_not_followed(tmp_path):
    target = tmp_path / "real.log"
    target.write_bytes(b"secret-ish\n")
    link = tmp_path / "link.log"
    link.symlink_to(target)

    out = crawler.crawl(Config(scope=[str(tmp_path)]))
    names = {os.path.basename(f.path) for f in out.files}
    assert "real.log" in names
    assert "link.log" not in names  # symlink skipped
    assert out.skipped.get("symlink", 0) >= 1


def test_symlinked_directory_is_not_descended(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "leak.log").write_bytes(b"x\n")
    scope = tmp_path / "scope"
    scope.mkdir()
    (scope / "ok.log").write_bytes(b"y\n")
    (scope / "escape").symlink_to(outside)

    out = crawler.crawl(Config(scope=[str(scope)]))
    names = {os.path.basename(f.path) for f in out.files}
    assert "ok.log" in names
    assert "leak.log" not in names  # did not follow the symlinked dir


def test_exclude_glob(tmp_path):
    (tmp_path / "keep.log").write_bytes(b"a\n")
    (tmp_path / "drop.log").write_bytes(b"b\n")
    out = crawler.crawl(Config(scope=[str(tmp_path)], exclude=["*drop.log"]))
    names = {os.path.basename(f.path) for f in out.files}
    assert "keep.log" in names
    assert "drop.log" not in names


def test_deep_mode_includes_non_candidates(tmp_path):
    (tmp_path / "data.bin").write_bytes(b"plain text here\n")
    out = crawler.crawl(Config(scope=[str(tmp_path)], deep=True))
    names = {os.path.basename(f.path) for f in out.files}
    assert "data.bin" in names


def test_secret_filenames_are_candidates_without_deep(tmp_path):
    (tmp_path / ".env").write_bytes(b"API_KEY=abc123def456\n")
    (tmp_path / "id_rsa").write_bytes(b"-----BEGIN RSA PRIVATE KEY-----\n")
    (tmp_path / "random.dat").write_bytes(b"nothing\n")
    out = crawler.crawl(Config(scope=[str(tmp_path)]))
    names = {os.path.basename(f.path) for f in out.files}
    assert ".env" in names
    assert "id_rsa" in names
    assert "random.dat" not in names  # still not a candidate


def test_secret_path_suffix_and_history_are_candidates(tmp_path):
    kube = tmp_path / "home" / ".kube"
    kube.mkdir(parents=True)
    (kube / "config").write_bytes(b"token: abc123def456\n")
    (tmp_path / "home" / ".bash_history").write_bytes(b"ls -la\n")
    out = crawler.crawl(Config(scope=[str(tmp_path)]))
    paths = {f.path for f in out.files}
    assert any(p.endswith("/.kube/config") for p in paths)  # via path suffix
    assert any(p.endswith("/.bash_history") for p in paths)  # via filename


def test_explicit_file_target(tmp_path):
    f = tmp_path / "weird.name"
    f.write_bytes(b"content\n")
    out = crawler.crawl(Config(scope=[str(f)]))
    names = {os.path.basename(x.path) for x in out.files}
    assert "weird.name" in names  # explicit target bypasses candidate match


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses file permissions")
def test_unreadable_file_marked_permission(tmp_path):
    f = tmp_path / "secret.log"
    f.write_bytes(b"top secret\n")
    os.chmod(f, 0o000)
    out = crawler.crawl(Config(scope=[str(tmp_path)]))
    found = _by_name(out.files)
    assert found["secret.log"].readable is False
    assert found["secret.log"].read_reason is ReadReason.PERMISSION
