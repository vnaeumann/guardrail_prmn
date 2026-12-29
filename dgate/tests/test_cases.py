"""v5.1 P1-P8 product cases: fuse synthetic findings, assert action and cover."""

from __future__ import annotations

import sys
from pathlib import Path

V51 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(V51))
sys.path.insert(0, str(V51 / "tests"))

import pytest  # noqa: E402

from cases.cases import (  # noqa: E402
    CASES,
    MEDIUM,
    P4,
    P4_BYTES,
    P4_TEXT,
    P4_TYPES,
    P6,
    P6_MODEL,
    P6_TEXT,
)
from serve.app import DetectorSet, scan as app_scan  # noqa: E402
from serve.fusion import fuse  # noqa: E402

COSTS = V51 / "policy" / "costs.yaml"


def span_set(findings) -> frozenset[tuple[str, int, int]]:
    return frozenset((f["type"], f["start"], f["end"]) for f in findings)


def assert_covered(masked_spans, expected) -> None:
    covers = [(f["start"], f["end"]) for f in masked_spans]
    for kind, start, end in expected:
        assert any(s <= start and end <= e for s, e in covers), (
            f"{kind} {start}:{end} is not covered"
        )


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_product_case(case):
    out = fuse(case.text, case.findings, case.severity, costs=COSTS)
    assert out["action"] == case.action
    assert span_set(out["findings"]) == case.typed
    assert span_set(out["masked_spans"]) == case.masked
    assert out["masked_text"] == case.masked_text
    assert out["route"] is False
    if case.action in ("mask", "route_local"):
        assert_covered(out["masked_spans"], case.masked)
        for _, start, end in case.masked:
            assert case.text[start:end] not in out["masked_text"]


def test_p4_fixture_is_64_kb_with_eight_types():
    assert len(P4_TEXT.encode("utf-8")) == P4_BYTES
    assert {kind for kind, _, _ in P4.typed} == P4_TYPES


def test_p6_model_span_is_clipped_to_rule_residue():
    out = fuse(P6_TEXT, P6.findings, P6.severity, costs=COSTS)
    assert out["action"] == "mask"
    assert [(f["type"], f["start"], f["end"]) for f in out["findings"]] == [
        ("NAME", 0, 9), ("EMAIL", 9, 27)
    ]
    assert out["masked_text"] == "<NAME><EMAIL>"
    assert [(s["type"], s["start"], s["end"]) for s in out["masked_spans"]] == [
        ("NAME", 0, 9), ("EMAIL", 9, 27)
    ]


def test_p7_service_failure_fails_closed():
    """A detector exception in the real scan service must block, never allow."""

    def down(_text: str) -> list[dict]:
        raise RuntimeError("scanner unavailable")

    out = app_scan("deploy version 5.1.0", "code", DetectorSet(slm=down))
    assert out["action"] == "block"
    assert out["masked_text"] is None
    assert out["masked_spans"] == []
    assert out["error"] == "slm:RuntimeError"


def test_p7_fusion_fails_closed_on_policy_error():
    """The real fusion path also blocks when the policy matrix is unusable."""
    out = fuse(
        "deploy version 5.1.0",
        (),
        MEDIUM,
        costs={"actions": ["allow"], "outcomes": [], "costs": {}},
    )
    assert out["action"] == "block"
    assert out["masked_text"] is None
    assert out["masked_spans"] == []
    assert out["error"] == "IncoherentCostMatrix"
