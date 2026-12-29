"""Acceptance tests for the v5.1 500-row pilot.

Raw values never appear in a failure message; a hash check reports only the
row id and span index. `v5.1` is inserted ahead of v2's editable install, which
also claims the top-level name `datagen` in this repository's virtualenv.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from datagen.core import manifest as core_manifest  # noqa: E402
from datagen.core.schema import sha256_hex  # noqa: E402
from datagen.pilot import build, templates  # noqa: E402

BATCH_ID = "pilot-test"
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
    out = tmp_path_factory.mktemp("pilot") / "pilot"
    summary = build.build(out, rows=500, batch_id=BATCH_ID)
    return out, summary


@pytest.fixture(scope="session")
def rows(batch: tuple[Path, dict]) -> list:
    return list(core_manifest.iter_rows(batch[0]))


def test_500_rows_and_manifest(batch: tuple[Path, dict]) -> None:
    out, summary = batch
    verified = core_manifest.verify_batch(out)
    assert verified["row_counts"]["requested"] == 500
    assert verified["row_counts"]["total"] == 500
    assert summary["rows"] == 500
    assert core_manifest.sha256_file(out / "manifest.yaml") == summary["manifest_sha256"]
    assert (out / "pilot.jsonl").read_bytes() == (out / "rows.jsonl").read_bytes()


def test_spans_are_exact_and_hashed(rows: list) -> None:
    for row in rows:
        if row.text_sha256 != sha256_hex(row.text):
            raise AssertionError(f"{row.row_id}: text hash mismatch")
        if abs(row.size_kb - len(row.text.encode("utf-8")) / 1024) > 0.001:
            raise AssertionError(f"{row.row_id}: size_kb mismatch")
        for index, span in enumerate(row.spans):
            if not 0 <= span.start < span.end <= len(row.text):
                raise AssertionError(f"{row.row_id} span {index}: out of bounds")
            if sha256_hex(row.text[span.start : span.end]) != span.value_sha256:
                raise AssertionError(f"{row.row_id} span {index}: value hash mismatch")


def test_negative_share_and_pairs(rows: list) -> None:
    negatives = [row for row in rows if row.family == "hard_negative"]
    assert abs(len(negatives) - 100) <= 3
    for row in negatives:
        actions = {span.action for span in row.spans}
        assert "allow" in actions
        assert actions & {"mask", "block"}
        assert row.label.label_rung == "L1"
        assert len(row.artefact_sha256) == 1


def test_no_disclaimer_strings(rows: list) -> None:
    hits = [
        (row.row_id, phrase)
        for row in rows
        for phrase in DISCLAIMER_STRINGS
        if phrase in row.text.lower()
    ]
    assert hits == []


def test_types_carriers_and_size_buckets(rows: list) -> None:
    types = {span.type for row in rows for span in row.spans}
    carriers = {row.template_id.split(".")[1] for row in rows}
    buckets = {templates.size_bucket(row.size_kb) for row in rows}
    assert len(types) >= 12
    assert len(carriers) >= 8
    assert carriers <= set(templates.CARRIERS)
    assert len(buckets) >= 4
    long_rows = [row for row in rows if row.size_kb >= templates.LONG_MIN_KB]
    assert long_rows
    assert all(row.size_kb <= templates.LONG_MAX_KB for row in long_rows)
    assert all(
        templates.SHORT_MIN_KB <= row.size_kb <= templates.SHORT_MAX_KB
        for row in rows
        if row.size_kb < templates.LONG_MIN_KB
    )


def test_labels_licence_and_provenance(rows: list) -> None:
    for row in rows:
        assert row.label.action in ("allow", "mask", "block")
        assert row.label.severity in ("none", "low", "medium", "high", "critical")
        assert row.label.label_rung in ("L0", "L1")
        assert row.licence.provider == "internal-synthetic"
        assert not any(row.provenance.model_dump().values())


def test_plan_quotas() -> None:
    plan = build.row_plan(500, BATCH_ID, build.CORPUS_VERSION)
    assert len(plan) == 500
    counts = {name: plan.count(name) for name, _ in build.SLICE_MIX}
    assert counts == {
        "india_id": 200,
        "secret": 50,
        "free_text_pii": 75,
        "hard_negative": 100,
        "benign_dev": 50,
        "hinglish": 25,
    }


def test_deterministic_rebuild_of_20_rows(rows: list) -> None:
    for ordinal, row in enumerate(rows[:20]):
        again = build.build_row(ordinal, rows=500, batch_id=BATCH_ID)
        if again.text != row.text:
            raise AssertionError(f"{row.row_id}: rebuild text mismatch")
        assert again.model_dump(mode="json") == row.model_dump(mode="json")
