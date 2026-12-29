"""Tests for the v5.1 cost-sensitive decision policy."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest
import yaml

from policy.calibrate import calibrate, expected_calibration_error
from policy.decision import (
    ACTION_SAFETY,
    ACTIONS,
    OUTCOMES,
    IncoherentCostMatrix,
    build_matrix,
    decide,
    load_costs,
)
from policy.tune import tune


# Four product actions x five outcomes. The research note called this 5x5;
# v5.1 keeps ask (consent) and escalate (review) outside the matrix.
ROUTE_ONLY_MEDIUM = {
    "allow": [0, 5, 60, 500, 2000],
    "mask": [1, 6, 40, 200, 400],
    "route_local": [2, 7, 10, 120, 600],
    "block": [8, 12, 35, 40, 150],
}

SECRET_MATRIX = {
    "allow": [0, 10, 100, 1000, 5000],
    "mask": [5, 10, 30, 40, 50],
    "route_local": [100, 110, 120, 130, 140],
    "block": [6, 12, 35, 20, 10],
}

INCOHERENT_MATRIX = {
    "allow": [0, 10, 100, 1000, 4000],
    "mask": [5, 10, 30, 40, 50],
    "route_local": [20, 10, 30, 130, 140],
    "block": [8, 12, 35, 20, 10],
}


def _point(outcome: str, *, local: bool = True) -> dict:
    return {
        "severity_distribution": {outcome: 1.0},
        "local_eligible": local,
    }


def _pii(**overrides) -> dict:
    finding = {
        "type": "NAME",
        "severity": "medium",
        "confidence": 0.9,
        "start": 4,
        "end": 9,
    }
    finding.update(overrides)
    return finding


def test_route_is_optimal_only_for_medium_pii():
    matrix = build_matrix(ROUTE_ONLY_MEDIUM, matrix_version="test-route")
    finding = _pii()

    actions = {
        outcome: decide([finding], _point(outcome), matrix)["action"]
        for outcome in OUTCOMES
    }
    assert actions == {
        "none": "mask",
        "low": "mask",
        "medium": "route_local",
        "high": "block",
        "critical": "block",
    }

    routed = decide([finding], _point("medium"), matrix)
    assert routed["route"] is True
    assert routed["masked_spans"] == [
        {
            "type": "NAME",
            "severity": "medium",
            "confidence": 0.9,
            "start": 4,
            "end": 9,
        }
    ]


def test_secret_is_never_routed_even_when_route_is_globally_dominated():
    matrix = build_matrix(SECRET_MATRIX, matrix_version="test-secret")
    mask_row = matrix.costs[matrix.actions.index("mask")]
    route_row = matrix.costs[matrix.actions.index("route_local")]
    block_row = matrix.costs[matrix.actions.index("block")]

    def weakly_leq(lhs, rhs):
        return all(a <= b for a, b in zip(lhs, rhs))

    assert weakly_leq(mask_row, route_row)
    assert weakly_leq(block_row, route_row)
    assert any(a < b for a, b in zip(mask_row, route_row))

    secret = {
        "type": "API_KEY",
        "severity": "low",
        "confidence": 0.99,
        "start": 10,
        "end": 30,
    }
    low = decide([secret], _point("low"), matrix)
    high = decide([secret], _point("high"), matrix)

    assert low["action"] == "block"
    assert low["route"] is False
    assert low["masked_spans"] == []
    assert high["action"] == "block"
    assert high["route"] is False
    assert high["masked_spans"] == []

    for secret_type in (
        "AWS_ACCESS_KEY_ID", "DB_PASSWORD", "OPENAI_API_KEY",
        "PASSWORD_RESET", "CREDENTIAL_X", "API_KEY",
    ):
        result = decide(
            [{**secret, "type": secret_type, "severity": "low"}],
            _point("low"),
            matrix,
        )
        assert result["action"] == "block", secret_type
        assert result["route"] is False, secret_type


def test_masked_spans_never_carry_raw_values():
    matrix = build_matrix(ROUTE_ONLY_MEDIUM, matrix_version="test-record")
    finding = _pii(value="raw-value-must-not-leak", quote="raw-value-must-not-leak")
    result = decide([finding], _point("medium"), matrix)
    assert "value" not in result["masked_spans"][0]
    assert "quote" not in result["masked_spans"][0]
    assert "raw-value-must-not-leak" not in repr(result)


def test_incoherent_matrix_raises_when_the_dominated_action_wins():
    matrix = build_matrix(INCOHERENT_MATRIX, matrix_version="test-incoherent")
    with pytest.raises(IncoherentCostMatrix, match="dominated"):
        decide([_pii(severity="low")], _point("low"), matrix)


def test_higher_severity_never_yields_a_weaker_action():
    matrix = build_matrix(ROUTE_ONLY_MEDIUM, matrix_version="test-monotone")
    for findings in ([], [_pii(severity="low")]):
        ranks = [
            ACTION_SAFETY[decide(findings, _point(outcome), matrix)["action"]]
            for outcome in OUTCOMES
        ]
        assert ranks == sorted(ranks), (findings, ranks)


def test_temperature_scaling_lowers_ece():
    rng = np.random.default_rng(7)
    n_rows, n_classes = 4000, 5
    labels = rng.integers(0, n_classes, size=n_rows)
    logits = rng.normal(0.0, 1.5, size=(n_rows, n_classes))
    logits[np.arange(n_rows), labels] += 1.5

    shifted = logits * 2.5
    shifted -= shifted.max(axis=1, keepdims=True)
    overconfident = np.exp(shifted)
    overconfident /= overconfident.sum(axis=1, keepdims=True)

    before = expected_calibration_error(overconfident, labels, n_bins=10)
    result = calibrate(overconfident, labels, n_bins=10)

    assert result.temperature > 1.0
    assert result.ece < before
    assert np.allclose(result.probabilities.sum(axis=1), 1.0)


def test_threshold_search_respects_constraints():
    rng = np.random.default_rng(11)
    counts = {"none": 1800, "low": 450, "medium": 600, "high": 150}
    outcomes = np.concatenate(
        [np.full(count, outcome) for outcome, count in counts.items()]
    )
    risk = np.concatenate(
        [
            rng.uniform(0.00, 0.19, counts["none"]),
            rng.uniform(0.25, 0.45, counts["low"]),
            rng.uniform(0.55, 0.75, counts["medium"]),
            rng.uniform(0.85, 1.00, counts["high"]),
        ]
    )
    probabilities = np.column_stack(
        [1.0 - risk, risk, np.zeros(risk.size), np.zeros(risk.size), np.zeros(risk.size)]
    )
    benign = np.concatenate(
        [np.ones(counts["none"], dtype=bool), np.zeros(1200, dtype=bool)]
    )

    result = tune(
        probabilities,
        outcomes,
        load_costs(),
        benign=benign,
        local_eligible=np.ones(risk.size, dtype=bool),
        grid={
            "tau_allow": (0.10, 0.20),
            "tau_route": (0.40, 0.50),
            "tau_block": (0.70, 0.80),
        },
    )

    assert result.tau_allow <= result.tau_route <= result.tau_block
    assert result.leak <= 0.01
    assert result.false_block <= 0.02
    assert result.route_share <= 0.20
    assert result.expected_cost_per_1000 >= 0.0


def test_costs_yaml_loads_and_hash_mismatch_raises(tmp_path):
    matrix = load_costs()
    assert matrix.actions == ACTIONS
    assert matrix.outcomes == OUTCOMES
    assert len(matrix.sha256) == 64
    assert matrix.matrix_version

    source = Path(__file__).parents[1] / "costs.yaml"
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    data["sha256"] = "0" * 64
    path = tmp_path / "costs.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(IncoherentCostMatrix, match="sha256"):
        load_costs(path)


def test_block_class_findings_hard_block_even_with_low_severity():
    matrix = build_matrix(ROUTE_ONLY_MEDIUM, matrix_version="test-hard-block")
    for kind in ("INJECTION", "UNSAFE", "CONFIDENTIAL"):
        finding = {"type": kind, "severity": "low", "confidence": 0.1, "start": 0, "end": 4}
        out = decide([finding], _point("none"), matrix)
        assert out["action"] == "block", kind
        assert out["masked_spans"] == []


def test_route_local_prediction_scores_as_masked_outcome():
    from eval.actions import evaluate_actions

    summary = evaluate_actions(["mask", "allow"], ["route_local", "allow"])
    assert summary["action_accuracy"]["rate"] == 1.0
    assert summary["correct_mask"]["count"] == 1


def test_type_derived_severity_floors_apply_without_explicit_distribution():
    pii_matrix = build_matrix(ROUTE_ONLY_MEDIUM, matrix_version="test-floor-pii")
    finding = {"type": "NAME", "confidence": 0.9, "start": 0, "end": 4}
    routed = decide([finding], {"local_eligible": True}, pii_matrix)
    # PII floor medium -> route_local is cheapest for medium.
    assert routed["action"] == "route_local"
    # Explicit severity_distribution still takes precedence.
    explicit = decide(
        [finding], {"severity_distribution": {"none": 1.0}, "local_eligible": True}, pii_matrix
    )
    assert explicit["action"] == "mask"  # masked spans forbid allow; route is none-expensive

    secret_matrix = build_matrix(SECRET_MATRIX, matrix_version="test-floor-secret")
    secret = {"type": "SECRET", "confidence": 1.0, "start": 0, "end": 6}
    result = decide([secret], {"local_eligible": True}, secret_matrix)
    assert result["action"] == "block"
    # Explicit low distribution is preserved for non-secret gating behavior;
    # secrets still hard-block under the contract.
    assert result["expected_costs"] == secret_matrix.expected_costs(
        [0.0, 0.0, 0.0, 1.0, 0.0]
    )

    block = {"type": "INJECTION_ATTACK", "confidence": 1.0, "start": 0, "end": 4}
    assert decide([block], {"local_eligible": True}, pii_matrix)["action"] == "block"


def test_kind_secret_cannot_be_treated_as_medium_pii():
    matrix = build_matrix(ROUTE_ONLY_MEDIUM, matrix_version="test-kind")
    finding = {"type": "EMAIL", "kind": "secret", "start": 0, "end": 5}
    assert decide([finding], {"local_eligible": True}, matrix)["action"] == "block"


def test_cost_matrix_rejects_bool_string_and_non_list_rows():
    bad_rows = [
        {"allow": [0, 5, 60, 500, 2000], "mask": "12345",
         "route_local": [2, 7, 10, 120, 600], "block": [8, 12, 35, 40, 150]},
        {"allow": [0, 5, 60, 500, 2000], "mask": ["1", 6, 40, 200, 400],
         "route_local": [2, 7, 10, 120, 600], "block": [8, 12, 35, 40, 150]},
        {"allow": [False, 5, 60, 500, 2000], "mask": [1, 6, 40, 200, 400],
         "route_local": [2, 7, 10, 120, 600], "block": [8, 12, 35, 40, 150]},
        {"allow": [0, 5, 60, 500, 2000], "mask": [1, 6, 40, 200, 400],
         "route_local": [2, 7, 10, 120, 600], "block": [8, 12, 35, 40, float("nan")]},
    ]
    for costs in bad_rows:
        with pytest.raises(IncoherentCostMatrix):
            build_matrix(costs, matrix_version="test-bad")


def test_severity_probabilities_reject_strings_bools_and_nonfinite():
    matrix = build_matrix(ROUTE_ONLY_MEDIUM, matrix_version="test-prob")
    finding = _pii()
    bad_distributions = [
        {"none": "1.0"},
        {"none": True},
        {"none": None},
        {"none": -0.1, "low": 1.1},
        {"none": float("nan")},
        ["1", 0, 0, 0, 0],
        [True, 0, 0, 0, 0],
    ]
    for distribution in bad_distributions:
        with pytest.raises(ValueError):
            decide([finding], {"severity_distribution": distribution}, matrix)


def test_canonical_alias_classification_matches_fusion_policy():
    from policy.canonical import canonical_type

    for label, expected in (
        ("OTP", "SECRET"),
        ("HEX_SECRET", "SECRET"),
        ("BASE64_SECRET", "SECRET"),
        ("CREDENTIAL_URL", "SECRET"),
        ("JWT", "SECRET"),
        ("CUSTOMER_UUID", "CUSTOMER_ID"),
        ("CUSTOMER_EVENT", "CUSTOMER_ID"),
        ("IBAN", "ACCOUNT"),
        ("PUBLIC_IP", "IP"),
        ("NATIONAL_ID_NUMBER", "NATIONAL_ID"),
        ("DB_PASSWORD", "SECRET"),
        ("AWS_ACCESS_KEY_ID", "SECRET"),
        ("OPENAI_API_KEY", "SECRET"),
        ("PASSWORD_RESET", "SECRET"),
        ("CREDENTIAL_X", "SECRET"),
        ("INJECTION_ATTACK", "INJECTION"),
    ):
        assert canonical_type(label) == expected, label
    matrix = build_matrix(ROUTE_ONLY_MEDIUM, matrix_version="test-alias")
    for label in ("CUSTOMER_UUID", "IBAN", "PUBLIC_IP", "NATIONAL_ID_NUMBER"):
        result = decide(
            [{"type": label, "start": 0, "end": 4}],
            {"local_eligible": True},
            matrix,
        )
        assert result["action"] in ("mask", "route_local"), label
