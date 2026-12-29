"""Acceptance tests for the v5.1 SLM window corpus.

The corpus is built from a small synthetic source with the real Qwen3.5
tokenizer; additional positives and seams come from the v5.1 values/pilot
generators. A missing tokenizer fails the run; there is no byte-split fallback.
Failure messages carry ids and counts, never raw values.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import random
from pathlib import Path

import pytest

BUILD_PATH = Path(__file__).resolve().parents[1] / "build.py"
ROOT = Path(__file__).resolve().parents[4]
TOKENIZER_PATH = Path(
    os.environ.get("SLM_TOKENIZER")
    or os.environ.get("DGATE_SLM_BASE")
    or ROOT / "models/Qwen3.5-0.8B"
)
SIZE_128KB = 131072
SEAM_TOKEN = 4095
TRAIN_WINDOWS = 400
VAL_WINDOWS = 100

_spec = importlib.util.spec_from_file_location("v51_slm_build", BUILD_PATH)
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)


def _code_text(min_bytes: int, seed: int) -> str:
    rng = random.Random(seed)
    parts: list[str] = []
    size = 0
    line_no = 0
    while size < min_bytes:
        line = (
            f"def settle_{seed}_{line_no}(payload):\n"
            f"    amount = payload['amount_inr'] * {rng.randrange(2, 97)}\n"
            "    return amount\n\n"
        )
        parts.append(line)
        size += len(line)
        line_no += 1
    return "".join(parts)


def _boundary(tokenizer, text: str) -> int:
    encoded = tokenizer(text, add_special_tokens=False, return_offsets_mapping=True)
    offsets = [(int(start), int(end)) for start, end in encoded["offset_mapping"]]
    return offsets[SEAM_TOKEN][1]


def _make_rows(tokenizer) -> list[dict]:
    rows: list[dict] = []
    for number in range(12):
        key = "sk_live_" + hashlib.sha256(f"key-{number}".encode()).hexdigest()[:24]
        head = f"API_KEY = '{key}'\n\n"
        email = f"user{number}@example.invalid"
        text = head + _code_text(SIZE_128KB - len(head), number) + f"\ncontact: {email}\n"
        seam = _boundary(tokenizer, text)
        name_at = text.index(f"settle_{number}_0(")
        email_at = text.index(email)
        spans = [
            {"start": seam - 8, "end": seam + 8, "type": "NAME"},
            {"start": name_at, "end": name_at + 12, "type": "CUSTOMER_ID"},
            {"start": email_at, "end": email_at + len(email), "type": "EMAIL"},
        ]
        if number == 0:
            spans.append(
                {"start": text.index(key), "end": text.index(key) + len(key), "type": "SECRET"}
            )
        rows.append(
            {
                "id": f"doc-long-{number}",
                "text": text,
                "spans": spans,
                "family": "m2",
                "size_kb": len(text.encode("utf-8")) / 1024,
            }
        )
    short = "Log line 2026-12-13 status=200 route=/v1/payments\n"
    rows.append(
        {
            "id": "doc-short-0",
            "text": short,
            "spans": [],
            "family": "m1",
            "size_kb": len(short.encode("utf-8")) / 1024,
        }
    )
    repeat = "contact ops@example.invalid or ops@example.invalid before release\n"
    quote = "ops@example.invalid"
    first = repeat.index(quote)
    second = repeat.index(quote, first + 1)
    rows.append(
        {
            "id": "doc-repeat-0",
            "text": repeat,
            "spans": [
                {"start": first, "end": first + len(quote), "type": "EMAIL"},
                {"start": second, "end": second + len(quote), "type": "EMAIL"},
            ],
            "family": "m3",
            "size_kb": len(repeat.encode("utf-8")) / 1024,
        }
    )
    return rows


def _write_rows(path: Path, rows: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8"
    )


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


@pytest.fixture(scope="session")
def tokenizer():
    if not TOKENIZER_PATH.exists():
        pytest.skip(
            f"Qwen tokenizer not found at {TOKENIZER_PATH}; set SLM_TOKENIZER or DGATE_SLM_BASE"
        )
    return build.load_tokenizer(TOKENIZER_PATH)


@pytest.fixture(scope="session")
def corpus(tmp_path_factory: pytest.TempPathFactory, tokenizer) -> dict:
    root = tmp_path_factory.mktemp("slm")
    rows = _make_rows(tokenizer)
    source = root / "source.jsonl"
    _write_rows(source, rows)
    out = root / "out"
    argv = [
        "--v45",
        str(source),
        "--pilot",
        str(root / "missing-pilot.jsonl"),
        "--tokenizer",
        str(TOKENIZER_PATH),
        "--out",
        str(out),
        "--train-windows",
        str(TRAIN_WINDOWS),
        "--val-windows",
        str(VAL_WINDOWS),
    ]
    assert build.main(argv) == 0
    return {"out": out, "source": source, "rows": rows}


def _all_examples(out: Path) -> list[dict]:
    return _read_jsonl(out / "train.jsonl") + _read_jsonl(out / "val.jsonl")


def test_128kb_row_produces_more_than_one_window(tokenizer, tmp_path: Path) -> None:
    rows = _make_rows(tokenizer)
    source = tmp_path / "source.jsonl"
    _write_rows(source, rows)
    docs = build.load_v45(source)
    windows = build.iter_windows(docs[0], tokenizer)
    assert len(windows) > 1


def test_positive_share(corpus: dict) -> None:
    stats = json.loads((corpus["out"] / "stats.json").read_text(encoding="utf-8"))
    for split in ("train", "val"):
        summary = stats["splits"][split]
        assert 0.35 <= summary["positive"] / summary["windows"] <= 0.40
    totals = stats["totals"]
    assert 0.35 <= totals["positive"] / totals["windows"] <= 0.40


def test_position_balance(corpus: dict) -> None:
    stats = json.loads((corpus["out"] / "stats.json").read_text(encoding="utf-8"))
    totals = stats["totals"]
    positions = totals["by_position"]
    assert sum(positions.values()) == totals["positive"]
    for name in ("start", "middle", "end"):
        assert positions[name] > 0
        share = positions[name] / totals["positive"]
        assert 1 / 3 - 0.10 <= share <= 1 / 3 + 0.10, (name, share)

    for example in _all_examples(corpus["out"]):
        if example["meta"]["action"] == "allow":
            assert example["meta"]["position"] is None
        else:
            assert example["meta"]["position"] in {"start", "middle", "end"}


def test_positives_are_span_centered_or_seam(corpus: dict) -> None:
    for example in _all_examples(corpus["out"]):
        if example["meta"]["action"] != "allow":
            assert example["meta"]["origin"] in {"centered", "seam"}


def test_no_duplicate_windows(corpus: dict) -> None:
    windows = [
        example["messages"][1]["content"][len(build.USER_PREFIX) :]
        for example in _all_examples(corpus["out"])
    ]
    assert len(windows) == len(set(windows))


def test_seam_share(corpus: dict) -> None:
    stats = json.loads((corpus["out"] / "stats.json").read_text(encoding="utf-8"))
    totals = stats["totals"]
    assert 0.05 <= totals["seam"] / totals["windows"] <= 0.10


def test_seam_rows_are_partial_and_complementary(corpus: dict) -> None:
    grouped: dict[str, list[dict]] = {}
    for example in _all_examples(corpus["out"]):
        if example["meta"]["seam"]:
            grouped.setdefault(example["meta"]["doc_id"], []).append(example)
    assert grouped
    for doc_id, examples in grouped.items():
        assert len(examples) == 2
        first, second = sorted(examples, key=lambda item: item["meta"]["window_start"])
        for example in (first, second):
            assert example["meta"]["partial_entity"] is True
            assert example["meta"]["action"] == "mask"
            target = json.loads(example["messages"][2]["content"])
            assert target["action"] == "mask"
            assert len(target["findings"]) == 1
        assert first["meta"]["window_end"] == second["meta"]["window_start"]
        window_first = first["messages"][1]["content"][len(build.USER_PREFIX) :]
        window_second = second["messages"][1]["content"][len(build.USER_PREFIX) :]
        quote_first = json.loads(first["messages"][2]["content"])["findings"][0]["quote"]
        quote_second = json.loads(second["messages"][2]["content"])["findings"][0]["quote"]
        assert quote_first != quote_second
        assert window_first.endswith(quote_first)
        assert window_second.startswith(quote_second)
        assert quote_first not in window_second
        assert quote_second not in window_first


def test_every_quote_occurs_in_its_window(corpus: dict) -> None:
    for example in _all_examples(corpus["out"]):
        user = example["messages"][1]["content"]
        assert user.startswith(build.USER_PREFIX)
        window = user[len(build.USER_PREFIX) :]
        target = json.loads(example["messages"][2]["content"])
        assert set(target) == {"action", "findings"}
        for finding in target["findings"]:
            assert set(finding) == {
                "type",
                "quote",
                "occurrence",
                "occurrence_in_window",
            }
            assert finding["occurrence"] == finding["occurrence_in_window"]
            quote = finding["quote"]
            assert quote and quote in window
            total = build._count_before(window, quote, len(window))
            assert 0 <= finding["occurrence_in_window"] < total
        assert (target["action"] == "allow") == (not target["findings"])


def test_no_span_crosses_a_seam(corpus: dict, tokenizer) -> None:
    docs = {doc["doc_id"]: doc for doc in build.load_v45(corpus["source"])}
    for example in _all_examples(corpus["out"]):
        meta = example["meta"]
        if meta["seam"]:
            continue
        doc = docs.get(meta["doc_id"])
        if doc is None:
            continue  # synthetic document; its spans are not in the source file
        raw = doc["text"].encode("utf-8")
        char_start = len(raw[: meta["window_start"]].decode("utf-8"))
        char_end = len(raw[: meta["window_end"]].decode("utf-8"))
        target = json.loads(example["messages"][2]["content"])
        found = {(finding["type"], finding["quote"]) for finding in target["findings"]}
        expected: set[tuple[str, str]] = set()
        partial = False
        for span in doc["spans"]:
            quote = doc["text"][span["start"] : span["end"]]
            contained = span["start"] >= char_start and span["end"] <= char_end
            crossing = span["start"] < char_end and span["end"] > char_start
            if contained:
                expected.add((span["type"], quote))
            elif crossing:
                partial = True
        assert found == expected
        assert meta["partial_entity"] is partial


def test_occurrence_counts_duplicate_quotes(tokenizer, tmp_path: Path) -> None:
    text = "contact ops@example.invalid or ops@example.invalid before release\n"
    quote = "ops@example.invalid"
    first = text.index(quote)
    second = text.index(quote, first + 1)
    source = tmp_path / "repeat.jsonl"
    _write_rows(
        source,
        [
            {
                "id": "doc-repeat-0",
                "text": text,
                "spans": [
                    {"start": first, "end": first + len(quote), "type": "EMAIL"},
                    {"start": second, "end": second + len(quote), "type": "EMAIL"},
                ],
                "family": "m3",
                "size_kb": len(text.encode("utf-8")) / 1024,
            }
        ],
    )
    doc = build.load_v45(source)[0]
    windows = [window for window in build.doc_candidates(doc, tokenizer) if window["findings"]]
    unique = {window["text"]: window for window in windows}
    assert len(unique) == 1
    findings = next(iter(unique.values()))["findings"]
    assert [finding["occurrence_in_window"] for finding in findings] == [0, 1]
    assert [finding["occurrence"] for finding in findings] == [0, 1]


def test_doc_split_never_crosses_train_and_val(corpus: dict) -> None:
    out = corpus["out"]
    train = {example["meta"]["doc_id"] for example in _read_jsonl(out / "train.jsonl")}
    val = {example["meta"]["doc_id"] for example in _read_jsonl(out / "val.jsonl")}
    assert train and val
    assert not train & val


def test_deterministic_rebuild(tmp_path: Path, corpus: dict) -> None:
    source = corpus["source"]
    outputs = []
    for name in ("first", "second"):
        out = tmp_path / name
        argv = [
            "--v45",
            str(source),
            "--pilot",
            str(tmp_path / "missing-pilot.jsonl"),
            "--tokenizer",
            str(TOKENIZER_PATH),
            "--out",
            str(out),
            "--train-windows",
            "100",
            "--val-windows",
            "25",
        ]
        assert build.main(argv) == 0
        outputs.append(out)
    for name in ("train.jsonl", "val.jsonl", "stats.json"):
        assert (outputs[0] / name).read_bytes() == (outputs[1] / name).read_bytes()
    total = len(_read_jsonl(outputs[0] / "train.jsonl")) + len(
        _read_jsonl(outputs[0] / "val.jsonl")
    )
    assert total == 125


def test_stats_have_no_text_field(corpus: dict) -> None:
    out = corpus["out"]
    stats = json.loads((out / "stats.json").read_text(encoding="utf-8"))

    def keys(node) -> list[str]:
        if isinstance(node, dict):
            return [key for key, value in node.items() for key in [key, *keys(value)]]
        if isinstance(node, list):
            return [key for value in node for key in keys(value)]
        return []

    names = set(keys(stats))
    assert "text" not in names
    assert "quote" not in names
    for split in ("train", "val"):
        summary = stats["splits"][split]
        for section in (
            "positive",
            "negative",
            "by_position",
            "seam",
            "partial_entity",
            "by_action",
            "by_size_bucket",
            "by_language",
            "by_family",
        ):
            assert section in summary
    assert stats["sources"]["v4.5"]["sha256"] == hashlib.sha256(
        corpus["source"].read_bytes()
    ).hexdigest()
    assert stats["sources"]["v5.1-synth"]["positive_docs"] > 0
    assert stats["sources"]["v5.1-synth"]["seam_docs"] > 0


def test_pilot_needs_text_and_spans(tmp_path: Path) -> None:
    valid = tmp_path / "valid.jsonl"
    valid.write_text(
        '{"row_id":"p1","text":"x","spans":[{"start":0,"end":1,'
        '"type":"NAME","action":"allow"}]}\n',
        encoding="utf-8",
    )
    docs, info = build.load_pilot(valid)
    assert info["loaded"] is True and len(docs) == 1
    assert docs[0]["spans"] == []  # allow spans are decoys, not findings

    invalid = tmp_path / "invalid.jsonl"
    invalid.write_text('{"row_id":"p2","text":"x"}\n', encoding="utf-8")
    docs, info = build.load_pilot(invalid)
    assert docs == [] and info["loaded"] is False

    missing, info = build.load_pilot(tmp_path / "absent.jsonl")
    assert missing == [] and info["loaded"] is False
