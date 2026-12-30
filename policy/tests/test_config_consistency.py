"""Policy config consistency tests against the runtime inventory."""
from __future__ import annotations

import math
import re
from pathlib import Path

import yaml

from eval.match import load_taxonomy
from policy.decision import ACTIONS, OUTCOMES
from serve.mobert8_adapter import HEADS, NUM_LABELS

POLICY = Path(__file__).resolve().parents[1]


def test_models_yaml_matches_mobert8_export_runtime():
    data = yaml.safe_load((POLICY / "models.yaml").read_text(encoding="utf-8"))
    m1 = data["models"]["m1"]
    assert m1["heads"] == list(HEADS)
    assert m1["thresholds"]["safety"] == 0.56
    assert m1["thresholds"]["injection"] == 0.45
    assert m1["thresholds"]["confidential"] == 0.05
    assert m1["thresholds"]["needs_real_value"] == 0.06
    assert set(m1["temperatures"]) == set(HEADS)
    for head, value in m1["temperatures"].items():
        assert isinstance(value, (int, float)) and not isinstance(value, bool)
        assert math.isfinite(value) and value > 0
    assert m1["classes"]["safety"] == ["safe", "unsafe"]
    assert m1["classes"]["injection"] == ["no", "yes"]
    for head in HEADS:
        classes = m1["classes"][head]
        assert len(classes) == NUM_LABELS[HEADS.index(head)]
        assert m1["offsets"][head][1] - m1["offsets"][head][0] == len(classes)


def test_policy_yaml_matches_runtime_actions_not_stale_ladder():
    data = yaml.safe_load((POLICY / "policy.yaml").read_text(encoding="utf-8"))
    assert data["actions"] == list(ACTIONS)
    assert data["outcomes"] == list(OUTCOMES)
    assert data["hard_rules"]["block_types"] == [
        "INJECTION",
        "UNSAFE",
        "CONFIDENTIAL",
    ]
    assert data["route_local"]["opt_in_profile"] == "local"
    assert "pii_floor" not in data
    assert "profiles" not in data
    assert "routes" not in data


def test_labels_yaml_matches_taxonomy_and_heads():
    labels = yaml.safe_load((POLICY / "labels.yaml").read_text(encoding="utf-8"))
    tax = load_taxonomy()
    row_classes = {"INJECTION", "CONFIDENTIAL", "UNSAFE"}
    expected_types = (set(tax["canonical_types"]) - {"OTHER"}) | row_classes
    assert set(labels["finding_types"]) == expected_types
    assert set(labels["finding_class"]) == expected_types
    assert all(value in labels["classes"] for value in labels["finding_class"].values())
    span_types = set(labels["span_types"]["structured"]) | set(
        labels["span_types"]["free_text"]
    )
    assert span_types == set(tax["canonical_types"]) - {"OTHER"}
    assert set(labels["heads"]) == set(HEADS)
    for head in HEADS:
        assert len(labels["heads"][head]) == NUM_LABELS[HEADS.index(head)]
    assert "gliner:pii_spans" in labels["detectors"]
    assert "slm:slm" in labels["detectors"]
    root = POLICY.parent
    emitted = set()
    for source in (
        root / "rules/india.py",
        root / "rules/secrets.py",
        root / "rules/injection.py",
        root / "rules/confidential.py",
        root / "serve/rule_extra.py",
    ):
        emitted.update(
            re.findall(r'"(rule:[a-zA-Z0-9_]+)"', source.read_text(encoding="utf-8"))
        )
    assert emitted <= set(labels["detectors"]), sorted(emitted - set(labels["detectors"]))
