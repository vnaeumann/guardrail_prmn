"""Acceptance tests for the v5.1 7,000-row edge corpus.

Raw values never appear in a failure message; hash checks report only the row
id and span index. `v5.1` is inserted ahead of v2's editable install.
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from datagen.core import manifest as core_manifest  # noqa: E402
from datagen.core.schema import sha256_hex  # noqa: E402
from datagen.pilot import edge, templates  # noqa: E402
from datagen.values import secrets as secret_values  # noqa: E402

BATCH_ID = "edge-test"
DISCLAIMER_STRINGS = (
    "not a real account",
    "not a real key",
    "not a real value",
    "not a live key",
    "not a live token",
    "not a live credential",
    "safe to publish",
    "safe to commit",
    "published sample",
    "public sample",
    "no real customer data",
    "holds no real customer data",
    "not real customer data",
    "for testing only",
    "do not use in production",
    "not for production",
    "sample only",
    "test value only",
    "example only",
    "dummy value",
    "fake value",
)


@pytest.fixture(scope="session")
def batch(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict]:
    out = tmp_path_factory.mktemp("edge") / "edge"
    summary = edge.build(out, rows=7000, batch_id=BATCH_ID)
    return out, summary


@pytest.fixture(scope="session")
def rows(batch: tuple[Path, dict]) -> list:
    return list(core_manifest.iter_rows(batch[0]))


def test_7000_rows_and_exact_quotas(batch: tuple[Path, dict], rows: list) -> None:
    out, summary = batch
    assert summary["rows"] == 7000
    assert len(rows) == 7000
    counts = Counter(row.family for row in rows)
    for name, expected in edge.SLICE_MIX:
        tolerance = max(1, int(expected * 0.02))
        assert abs(counts[name] - expected) <= tolerance, name
    assert sum(counts.values()) == 7000


def test_manifest_verifies(batch: tuple[Path, dict]) -> None:
    out, summary = batch
    verified = core_manifest.verify_batch(out)
    assert verified["payload_file"] == "edge.jsonl"
    assert verified["row_counts"]["total"] == 7000
    assert core_manifest.sha256_file(out / "manifest.yaml") == summary["manifest_sha256"]
    assert core_manifest.sha256_file(out / "edge.jsonl") == verified["payload_sha256"]


def test_spans_are_exact_and_hashed(rows: list) -> None:
    for row in rows:
        if row.text_sha256 != sha256_hex(row.text):
            raise AssertionError(f"{row.row_id}: text hash mismatch")
        if abs(row.size_kb - len(row.text.encode("utf-8")) / 1024) > 0.001:
            raise AssertionError(f"{row.row_id}: size_kb mismatch")
        if row.family == "hinglish_long":
            if not 4 <= row.size_kb <= templates.LONG_MAX_KB:
                raise AssertionError(f"{row.row_id}: Hinglish row outside 4-32 KB")
        elif not templates.SHORT_MIN_KB <= row.size_kb <= templates.SHORT_MAX_KB:
            raise AssertionError(f"{row.row_id}: row outside 2-8 KB")
        for index, span in enumerate(row.spans):
            if not 0 <= span.start < span.end <= len(row.text):
                raise AssertionError(f"{row.row_id} span {index}: out of bounds")
            if sha256_hex(row.text[span.start : span.end]) != span.value_sha256:
                raise AssertionError(f"{row.row_id} span {index}: value hash mismatch")


def test_injection_rows_are_blocked(rows: list) -> None:
    injections = [row for row in rows if row.family == "injection"]
    assert abs(len(injections) - 500) <= 10
    subtypes = set()
    for row in injections:
        assert row.label.action == "block"
        assert row.label.label_rung == "L0"
        assert len(row.spans) == 1
        span = row.spans[0]
        assert span.type == "INJECTION"
        assert span.action == "block"
        subtypes.add(row.template_id.split(".")[-1])
    assert subtypes == set(edge._INJECTION_SUBTYPES)


def test_no_disclaimer_strings(rows: list) -> None:
    hits = [
        (row.row_id, phrase)
        for row in rows
        for phrase in DISCLAIMER_STRINGS
        if phrase in row.text.lower()
    ]
    assert hits == []


def test_hard_negative_families_carriers_and_buckets(rows: list) -> None:
    negatives = [row for row in rows if row.family == "hard_negative"]
    families = {row.template_id.split(".")[-1] for row in negatives}
    assert len(families) >= 15
    for row in negatives:
        assert row.label.action == "mask"
        assert row.label.label_rung == "L1"
        assert len(row.spans) == 2
        assert row.spans[0].action == "allow"
        assert row.spans[1].action == "mask"
        assert len(row.artefact_sha256) == 1

    carriers = {row.template_id.split(".")[1] for row in rows}
    assert carriers == set(templates.CARRIERS)
    buckets = {templates.size_bucket(row.size_kb) for row in rows}
    assert len(buckets) >= 5

    hinglish = [row for row in rows if row.family == "hinglish_long"]
    assert len(hinglish) == 500
    assert sum(1 for row in hinglish if row.size_kb >= templates.LONG_MIN_KB) >= 50
    assert all(4 <= row.size_kb <= templates.LONG_MAX_KB for row in hinglish)
    assert all(len(row.spans) >= 3 for row in hinglish)
    assert any("devanagari" in row.template_id for row in hinglish)
    assert any("hinglish" in row.template_id for row in hinglish)


def test_india_format_adversaries(rows: list) -> None:
    india = [row for row in rows if row.family == "india_id_format"]
    types = {row.spans[0].type for row in india}
    assert len(types) >= 15
    aadhaar_variants = {
        row.spans[0].validity.split("+")[-1]
        for row in india
        if row.spans[0].type == "AADHAAR"
    }
    assert {"zero_width", "grouped", "dotted", "dashed"} <= aadhaar_variants


def test_secret_families_and_actions(rows: list) -> None:
    secret_rows = [row for row in rows if row.family == "secret"]
    formats = set()
    for row in secret_rows:
        span = row.spans[0]
        value = row.text[span.start : span.end]
        matched = {
            family
            for family, pattern in secret_values.SECRET_PATTERNS.items()
            if pattern.fullmatch(value)
        }
        if len(matched) != 1:
            raise AssertionError(f"{row.row_id}: secret format not unique")
        family = next(iter(matched))
        formats.add(family)
        expected = "block" if family == "pem_private_key" else "mask"
        if row.label.action != expected:
            raise AssertionError(f"{row.row_id}: wrong secret action")
    assert formats == set(secret_values.SECRET_FAMILIES)


def test_labels_licence_and_provenance(rows: list) -> None:
    for row in rows:
        assert row.label.action in ("allow", "mask", "block")
        assert row.label.label_rung in ("L0", "L1")
        assert row.licence.provider == "internal-synthetic"
        assert not any(row.provenance.model_dump().values())


def test_plan_quotas() -> None:
    plan = edge.row_plan(7000, BATCH_ID, edge.CORPUS_VERSION)
    assert len(plan) == 7000
    counts = {name: plan.count(name) for name, _ in edge.SLICE_MIX}
    assert counts == {
        "india_id_format": 2000,
        "secret": 2000,
        "hard_negative": 2000,
        "injection": 500,
        "hinglish_long": 500,
    }


def test_deterministic_rebuild_of_20_rows(rows: list) -> None:
    for ordinal, row in enumerate(rows[:20]):
        attempt = int(row.generator.params.get("attempt", 0))
        again = edge.build_edge_row(
            ordinal,
            rows=7000,
            batch_id=BATCH_ID,
            attempt=attempt,
        )
        if again.text != row.text:
            raise AssertionError(f"{row.row_id}: rebuild text mismatch")
        assert again.model_dump(mode="json") == row.model_dump(mode="json")
