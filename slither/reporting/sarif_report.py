"""Minimal SARIF 2.1.0 report.

Lets findings flow into CI and IDEs. Carries masked values only.
"""

from __future__ import annotations

from typing import Any

from .. import __version__
from ..model import Finding

_LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def build_sarif(findings: list[Finding]) -> dict[str, Any]:
    rule_ids = sorted({f.rule_id for f in findings})
    rules = [{"id": rid, "name": rid} for rid in rule_ids]

    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _LEVEL.get(f.confidence.value, "note"),
                "message": {
                    "text": f"{f.category.value} ({f.confidence.value}, score {f.score:.2f}): "
                    f"{f.masked_value}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.source_path},
                            "region": {"startLine": f.line_no, "byteOffset": f.byte_offset},
                        }
                    }
                ],
                "partialFingerprints": {"secret/v1": f.fingerprint or ""},
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "H1SS SLITHER",
                        "version": __version__,
                        "informationUri": "https://example.invalid/h1ss-slither",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
