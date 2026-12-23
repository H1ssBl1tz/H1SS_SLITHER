from slither.core import scorer
from slither.detectors.base import Signal
from slither.model import Category, Confidence


def _sig(weight, kind="structure", reinforcement=False):
    return Signal(
        kind=kind,
        rule_id=f"{kind}-x",
        category=Category.PASSWORD,
        weight=weight,
        start=0,
        end=4,
        reinforcement=reinforcement,
    )


def test_keyword_only_below_floor_is_dropped():
    assert scorer.score([_sig(0.2, kind="keyword")]) is None


def test_no_base_returns_none():
    assert scorer.score([_sig(0.9, kind="entropy", reinforcement=True)]) is None


def test_structure_plus_keyword_is_high():
    result = scorer.score([_sig(0.8), _sig(0.2, kind="keyword")])
    assert result is not None
    assert result.confidence is Confidence.HIGH
    assert result.score >= 0.80


def test_strong_pattern_is_high():
    result = scorer.score([_sig(0.9, kind="pattern")])
    assert result is not None
    assert result.confidence is Confidence.HIGH


def test_reinforcement_raises_but_needs_base():
    base_only = scorer.score([_sig(0.5)])
    with_reinf = scorer.score([_sig(0.5), _sig(0.3, kind="entropy", reinforcement=True)])
    assert with_reinf.score > base_only.score
