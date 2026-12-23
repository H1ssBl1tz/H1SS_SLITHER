from slither.config import Config
from slither.core.detect import detect_all
from slither.detectors.loader import load_default
from slither.readers import journald


def test_message_text_decodes_byte_array():
    # journald emits MESSAGE as an array of byte values when it is not valid UTF-8
    assert journald._message_text([104, 105]) == "hi"
    assert journald._message_text("plain") == "plain"
    assert journald._message_text(None) == ""


def test_available_returns_bool():
    assert isinstance(journald.available(), bool)


def test_journal_disabled_when_flag_off():
    res = detect_all([], load_default(), Config(include_journal=False))
    assert res.journal_status == "disabled"


def test_journal_status_is_known_value():
    res = detect_all([], load_default(), Config(include_journal=True))
    assert res.journal_status in {"read", "unavailable", "no_access"}
