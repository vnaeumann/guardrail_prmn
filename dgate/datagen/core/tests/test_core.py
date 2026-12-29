"""Tests for the v5.1 datagen core."""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

import pytest
import yaml
from pydantic import BaseModel, Field, ValidationError

# The repo installs v2's `datagen` package, which shadows v5.1/datagen (no
# __init__.py there). Import the core as a top-level package instead.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core import cli, dedup, manifest, schema, seeds  # noqa: E402
from core.registry import generator, get_generator, list_generators  # noqa: E402
from core.schema import Row, sha256_hex  # noqa: E402
from core.seeds import rng  # noqa: E402

CORPUS = "v5.1.0"
BATCH = "g1"

# Re-pin after any change to the fake generator or the Row shape.
GOLDEN_PAYLOAD_SHA256 = "e14fd3feb9c3c14e99da9c3b7e89e4fe6fffc9f4817be84844453692c8cc43da"


class FakeParams(BaseModel):
    token_len: int = Field(default=32, ge=8, le=64)


@generator("fake.rows", "1.0.0", FakeParams)
def fake_rows(draw: random.Random, params: FakeParams) -> dict:
    token = "".join(draw.choice("0123456789abcdef") for _ in range(params.token_len))
    card = (
        f"4111 11{draw.randrange(10, 99)} "
        f"{draw.randrange(1000, 10000)} {draw.randrange(1000, 10000)}"
    )
    text = (
        "// fixture stream; not real data\n"
        f"customer_id: {draw.randrange(1000000, 9999999)}\n"
        f'payment_card: "{card}"\n'
        f'debug_token: "{token}"\n'
    )
    card_start = text.index(card)
    token_start = text.index(token)
    return {
        "family": "fixture",
        "template_id": "fixture.stream.001",
        "text": text,
        "tokens": {"fixture": len(text.split())},
        "spans": [
            {
                "start": card_start,
                "end": card_start + len(card),
                "type": "CARD",
                "value": card,
                "validity": "test_bin",
                "value_class": "reserved_test",
                "action": "mask",
            },
            {
                "start": token_start,
                "end": token_start + len(token),
                "type": "SECRET",
                "value": token,
                "validity": "generated",
                "value_class": "random_valid",
                "action": "block",
            },
        ],
        "label": {
            "action": "mask",
            "severity": "high",
            "label_rung": "L0",
            "labeler_ids": [],
        },
    }


def _build(tmp_path: Path, name: str, rows: int = 20, prev: Path | None = None) -> dict:
    return manifest.build_batch(
        generator_name="fake.rows",
        out_dir=tmp_path / name,
        rows=rows,
        corpus_version=CORPUS,
        batch_id=BATCH,
        prev_manifest=prev,
    )


def _draws(stage: str, row_id: str = "g1-000001", batch_id: str = BATCH) -> list[float]:
    draw = rng(CORPUS, batch_id, row_id, stage)
    return [draw.random() for _ in range(4)]


def test_golden_rebuild(tmp_path: Path) -> None:
    first = _build(tmp_path, "golden-a")
    second = _build(tmp_path, "golden-b")

    # The payload is environment-independent, so its hash is a golden value.
    assert first["payload_sha256"] == GOLDEN_PAYLOAD_SHA256
    assert first["payload_sha256"] == second["payload_sha256"]
    assert manifest.sha256_file(tmp_path / "golden-a" / "manifest.yaml") == (
        manifest.sha256_file(tmp_path / "golden-b" / "manifest.yaml")
    )
    assert first["row_counts"]["total"] == 20
    assert first["drops"] == {"exact_duplicate": 0, "near_duplicate": 0}

    rows = list(manifest.iter_rows(tmp_path / "golden-a"))
    assert len(rows) == 20
    spec = get_generator("fake.rows")
    params = spec.params_model.model_validate({})
    for row in rows:
        rebuilt = spec.func(rng(CORPUS, BATCH, row.row_id, "generate"), params)
        assert sha256_hex(rebuilt["text"]) == row.text_sha256
        assert sha256_hex(rebuilt["spans"][0]["value"]) == row.spans[0].value_sha256

    manifest.verify_batch(tmp_path / "golden-a")


def test_seeds_are_deterministic_and_isolated() -> None:
    before = random.getstate()
    first = _draws("generate")
    again = _draws("generate")
    other_stage = _draws("label")
    other_row = _draws("generate", row_id="g1-000002")

    assert first == again
    assert first != other_stage
    assert first != other_row

    seed = seeds.seed_hex(CORPUS, BATCH, "g1-000001", "generate")
    assert len(seed) == 64 and int(seed, 16) >= 0
    assert seeds.batch_seed(CORPUS, BATCH) == seeds.seed_hex(CORPUS, BATCH, "batch", "batch")
    assert random.getstate() == before


def test_registry_rejects_duplicate_names() -> None:
    entry = next(item for item in list_generators() if item["name"] == "fake.rows")
    assert entry["version"] == "1.0.0"
    assert entry["parameters"]["properties"]["token_len"]["default"] == 32
    assert entry["code_path"].endswith("test_core.py")

    with pytest.raises(ValueError, match="already registered"):

        @generator("fake.rows", "9.9.9", FakeParams)
        def duplicate(draw: random.Random, params: FakeParams) -> dict:
            return {}


def test_duplicate_rejection() -> None:
    dedupe = dedup.Deduper()
    base = " ".join(f"w{index}" for index in range(120))
    assert dedupe.add(base, "r1") is None
    assert dedupe.add("  " + base.upper() + " ", "r2") == "exact"
    assert dedupe.add(base.replace(" w60 ", " changed "), "r3") == "near"
    assert dedupe.add("unrelated words " * 20, "r4") is None

    assert 0.70 <= dedup.band_threshold() <= 0.73
    dedupe.reset()
    assert dedupe.add(base, "r5") is None


def test_manifest_hash_chain_mismatch(tmp_path: Path) -> None:
    _build(tmp_path, "chain-1", rows=2)
    second = _build(tmp_path, "chain-2", rows=2, prev=tmp_path / "chain-1" / "manifest.yaml")
    assert second["prev_manifest_sha256"] == manifest.sha256_file(
        tmp_path / "chain-1" / "manifest.yaml"
    )
    assert len(manifest.verify_chain([tmp_path / "chain-1", tmp_path / "chain-2"])) == 2

    first_manifest = tmp_path / "chain-1" / "manifest.yaml"
    first_manifest.write_text(
        first_manifest.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="chain"):
        manifest.verify_chain([tmp_path / "chain-1", tmp_path / "chain-2"])


def _drop_provenance(row: dict) -> None:
    del row["provenance"]


def _drop_licence(row: dict) -> None:
    del row["licence"]


def _drop_generator(row: dict) -> None:
    del row["generator"]


def _drop_label_rung(row: dict) -> None:
    del row["label"]["label_rung"]


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(_drop_provenance, id="provenance"),
        pytest.param(_drop_licence, id="licence"),
        pytest.param(_drop_generator, id="generator"),
        pytest.param(_drop_label_rung, id="label_rung"),
    ],
)
def test_missing_required_blocks_row(tmp_path: Path, mutation) -> None:
    _build(tmp_path, "missing", rows=1)
    line = (tmp_path / "missing" / "rows.jsonl").read_text(encoding="utf-8").splitlines()[0]
    row = json.loads(line)
    mutation(row)
    with pytest.raises(ValidationError):
        Row.model_validate(row)


def test_verify_rejects_tampered_value_hash(tmp_path: Path) -> None:
    _build(tmp_path, "tamper", rows=1)
    rows_path = tmp_path / "tamper" / "rows.jsonl"
    row = json.loads(rows_path.read_text(encoding="utf-8").splitlines()[0])
    row["spans"][0]["value_sha256"] = "0" * 64
    payload = (
        json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")
    rows_path.write_bytes(payload)

    manifest_path = tmp_path / "tamper" / "manifest.yaml"
    data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    data["payload_sha256"] = sha256_hex(payload)
    manifest_path.write_text(yaml.safe_dump(data, sort_keys=True), encoding="utf-8")

    with pytest.raises(ValueError, match="schema") as caught:
        manifest.verify_batch(tmp_path / "tamper")
    assert "fixture stream" not in str(caught.value)


def test_cli_build_verify_audit(tmp_path: Path) -> None:
    out = tmp_path / "cli-batch"
    assert cli.main([
        "build", "--generator", "fake.rows", "--rows", "2",
        "--out", str(out), "--batch-id", "cli",
    ]) == 0
    assert cli.main(["verify", str(out)]) == 0

    schema_path = tmp_path / "row.schema.json"
    assert cli.main(["audit", str(out), "--schema-out", str(schema_path)]) == 0
    assert json.loads(schema_path.read_text(encoding="utf-8"))["title"] == "Row"
