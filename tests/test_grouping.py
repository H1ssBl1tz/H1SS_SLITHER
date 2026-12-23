from slither.config import Config
from slither.core import crawler
from slither.core.detect import detect_all
from slither.detectors.loader import load_default


def test_reused_secret_dedups_but_tracks_occurrences(tmp_path):
    (tmp_path / "a.log").write_bytes(b"password=Sup3rSecretX\n")
    (tmp_path / "b.log").write_bytes(b"password=Sup3rSecretX\n")
    files = crawler.crawl(Config(scope=[str(tmp_path)])).files
    findings = detect_all(files, load_default(), Config(scope=[str(tmp_path)])).findings
    pw = [f for f in findings if f.category.value == "PASSWORD"]
    assert len(pw) == 1  # same secret -> one finding (dedup)
    assert len(pw[0].occurrences) == 2  # both locations recorded


def test_url_finding_exposes_user_and_password(tmp_path):
    (tmp_path / "db.log").write_bytes(
        b"DATABASE_URL=postgres://appuser:s3cr3tP4ss@db.internal:5432/appdb\n"
    )
    files = crawler.crawl(Config(scope=[str(tmp_path)])).files
    findings = detect_all(files, load_default(), Config(scope=[str(tmp_path)])).findings
    f = next(x for x in findings if x.category.value == "DATABASE_CREDENTIAL")
    assert f.username == "appuser"
    assert f.password == "s3cr3tP4ss"
