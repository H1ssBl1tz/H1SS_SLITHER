"""Ruleset loading.

Defaults are embedded Python data (zero runtime dependency, single-file safe).
An optional external YAML ruleset can extend or override the defaults, but only
when a YAML parser is available; without one, asking for external rules is a
clear error rather than a silent downgrade.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional, Pattern

from ..model import Category
from . import default_rules


@dataclass(frozen=True)
class PatternRule:
    id: str
    category: Category
    regex: Pattern[str]
    weight: float
    value_group: int


@dataclass
class Ruleset:
    patterns: list[PatternRule] = field(default_factory=list)
    keywords: dict[str, Category] = field(default_factory=dict)
    keyword_weight: float = default_rules.KEYWORD_WEIGHT
    structure_keys: dict[str, tuple[Category, float]] = field(default_factory=dict)
    placeholders: frozenset[str] = frozenset()


def _compile_patterns(raw: list[dict]) -> list[PatternRule]:
    compiled = []
    for item in raw:
        compiled.append(
            PatternRule(
                id=item["id"],
                category=item["category"]
                if isinstance(item["category"], Category)
                else Category(item["category"]),
                regex=re.compile(item["regex"]),
                weight=float(item["weight"]),
                value_group=int(item.get("value_group", 0)),
            )
        )
    return compiled


def load_default() -> Ruleset:
    return Ruleset(
        patterns=_compile_patterns(default_rules.PATTERN_RULES),
        keywords=dict(default_rules.KEYWORDS),
        keyword_weight=default_rules.KEYWORD_WEIGHT,
        structure_keys=dict(default_rules.STRUCTURE_KEYS),
        placeholders=default_rules.PLACEHOLDER_VALUES,
    )


def load(path: Optional[str] = None) -> Ruleset:
    """Return the ruleset, optionally merged with an external YAML file."""

    rules = load_default()
    if path is None:
        return rules

    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise RuntimeError(
            "external --rules needs a YAML parser (pip install pyyaml); "
            "the embedded default ruleset needs none"
        ) from exc

    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}

    if data.get("patterns"):
        rules.patterns.extend(_compile_patterns(data["patterns"]))
    for name, cat in (data.get("keywords") or {}).items():
        rules.keywords[name] = Category(cat)
    for name, spec in (data.get("structure_keys") or {}).items():
        rules.structure_keys[name] = (Category(spec["category"]), float(spec["weight"]))
    return rules
