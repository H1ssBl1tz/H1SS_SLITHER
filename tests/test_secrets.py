from slither.secrets import fingerprint as fp
from slither.secrets.masking import mask


def test_mask_reveals_prefix_only():
    m = mask("AKIAIOSFODNN7EXAMPLE")
    assert m.startswith("AKI")
    assert "IOSFODNN7EXAMPLE" not in m
    assert set(m[3:]) == {"*"}


def test_mask_short_value_fully_hidden():
    assert set(mask("abcd")) == {"*"}


def test_fingerprint_is_deterministic_per_key():
    key = b"k" * 32
    a = fp.fingerprint("secret-value", key)
    b = fp.fingerprint("secret-value", key)
    assert a == b
    assert fp.fingerprint("other", key) != a


def test_fingerprint_changes_with_key():
    a = fp.fingerprint("v", b"k1" * 16)
    b = fp.fingerprint("v", b"k2" * 16)
    assert a != b


def test_env_key_is_persistent(monkeypatch):
    monkeypatch.setenv("SLITHER_FP_KEY", "00" * 32)
    info = fp.resolve_key()
    assert info.persistent is True


def test_default_key_is_ephemeral(monkeypatch):
    monkeypatch.delenv("SLITHER_FP_KEY", raising=False)
    info = fp.resolve_key()
    assert info.persistent is False
    assert len(info.key) == 32
