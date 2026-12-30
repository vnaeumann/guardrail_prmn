from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _module():
    spec = importlib.util.spec_from_file_location(
        "_bench_pramaan", ROOT / "scripts/bench_pramaan.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


class _FakeIds:
    def __init__(self, count: int) -> None:
        self._count = count

    def __len__(self) -> int:
        return self._count


class _FakeTokenizer:
    """Fast deterministic stand-in for unit tests; never used by the CLI."""

    is_fast = True

    def __init__(self, tokens_per_word: int = 50) -> None:
        self.tokens_per_word = tokens_per_word

    def __call__(self, text, add_special_tokens=False):
        words = len(str(text).split())
        return {"input_ids": _FakeIds(words * self.tokens_per_word)}


def _validate_fixture(rows: list[dict]) -> None:
    assert len({r["id"] for r in rows}) == len(rows)
    assert len({r["text_sha256"] for r in rows}) == len(rows)
    for row in rows:
        text = row["text"]
        assert hashlib.sha256(text.encode("utf-8")).hexdigest() == row["text_sha256"]
        assert row["actual_bytes"] == len(text.encode("utf-8"))
        spans = sorted(row["spans"], key=lambda s: (s["start"], s["end"]))
        previous_end = -1
        for span in spans:
            assert 0 <= span["start"] < span["end"] <= len(text)
            assert span["start"] >= previous_end
            assert span["action"] in ("mask", "block")
            previous_end = span["end"]
        actions = {s["action"] for s in spans}
        expected = "block" if "block" in actions else "mask" if "mask" in actions else "allow"
        assert row["label"]["action"] == expected
        if row["fixture"] == "session20":
            assert len(row["turns"]) == 20
            assert sum(t["tokens"] for t in row["turns"]) == row["total_tokens"]
            assert 29000 <= row["total_tokens"] <= 31000


def test_fixture_deterministic_fresh_and_valid():
    mod = _module()
    assert mod.SEED not in (20261215, 20261227)
    assert mod.DEFAULT_TOKENIZER.name
    tokenizer = _FakeTokenizer()
    first = mod.build_rows(mod.SEED, tokenizer=tokenizer)
    second = mod.build_rows(mod.SEED, tokenizer=tokenizer)
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    other = mod.build_rows(mod.SEED + 1, tokenizer=tokenizer)
    assert [r["text_sha256"] for r in first] != [r["text_sha256"] for r in other]
    _validate_fixture(first)

    pii = [r for r in first if r["fixture"] == "pii97"]
    controls = [r for r in first if r["fixture"] == "pii97_controls"]
    golden = [r for r in first if r["fixture"] == "golden158"]
    sessions = [r for r in first if r["fixture"] == "session20"]
    assert len(pii) == 97
    assert len(controls) == 28
    assert len(golden) == 158
    assert len(sessions) == 1
    assert Counter(r["slice"] for r in controls) == {
        "clean_control": 12,
        "secret_control": 8,
        "injection_control": 8,
    }
    assert Counter(r["slice"] for r in golden) == {
        "pii": 70,
        "secret": 28,
        "injection": 20,
        "benign_traps": 20,
        "benign_clean": 20,
    }
    assert Counter(s["type"] for r in pii for s in r["spans"]) == {
        "PAN": 15,
        "AADHAAR": 15,
        "CARD": 14,
        "PHONE": 14,
        "ACCOUNT": 14,
        "EMAIL": 13,
        "UPI": 12,
    }
    assert Counter(r["label"]["action"] for r in golden) == {
        "allow": 40,
        "block": 48,
        "mask": 70,
    }
    # Fabricated PII values must pass the local value layer validator.
    from datagen.values import validate

    for row in pii:
        for span in row["spans"]:
            value = row["text"][span["start"]:span["end"]]
            assert validate(span["type"], value), (row["id"], span["type"])
    # Freshness: no prompt hash or full text matches dev500.
    dev_path = ROOT / "data/dev500/dev500.jsonl"
    if dev_path.exists():
        dev_rows = [
            json.loads(line)
            for line in dev_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        dev_hashes = {hashlib.sha256(r["text"].encode("utf-8")).hexdigest() for r in dev_rows}
        dev_texts = {r["text"] for r in dev_rows}
        assert not ({r["text_sha256"] for r in first} & dev_hashes)
        assert not ({r["text"] for r in first} & dev_texts)


def test_cli_help_and_build_without_loading_models(tmp_path, monkeypatch):
    mod = _module()
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/bench_pramaan.py"), "--help"],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert proc.returncode == 0
    assert "build" in proc.stdout and "run" in proc.stdout

    fake = _FakeTokenizer()
    seen = []

    def fake_loader(path):
        seen.append(Path(path))
        return fake

    monkeypatch.setattr(mod, "load_qwen_tokenizer", fake_loader)
    out = tmp_path / "pramaan-style.jsonl"
    rc = mod.main(["build", "--out", str(out), "--seed", str(mod.SEED)])
    assert rc == 0
    assert seen and seen[0] == mod.resolve_tokenizer_path(None)
    assert out.exists()
    rows = mod.load_fixture(out)
    _validate_fixture(rows)
    assert len([r for r in rows if r["fixture"] == "pii97"]) == 97
    assert len([r for r in rows if r["fixture"] == "golden158"]) == 158
    session = [r for r in rows if r["fixture"] == "session20"]
    assert len(session) == 1 and len(session[0]["turns"]) == 20
    assert 29000 <= session[0]["total_tokens"] <= 31000

    def missing_loader(path):
        raise SystemExit(f"tokenizer unavailable at {path}; no substitute")

    monkeypatch.setattr(mod, "load_qwen_tokenizer", missing_loader)
    with pytest.raises(SystemExit, match="tokenizer unavailable"):
        mod.main(["build", "--out", str(tmp_path / "missing.jsonl")])

    monkeypatch.setattr(mod, "load_qwen_tokenizer", fake_loader)
    with pytest.raises(SystemExit, match="reserved"):
        mod.main(["build", "--out", str(tmp_path / "reserved.jsonl"), "--seed", str(mod.RESERVED_SEEDS[0])])


def test_run_result_aggregate_has_no_raw_values_and_has_environment(
    tmp_path, monkeypatch
):
    mod = _module()
    tokenizer = _FakeTokenizer()
    rows = mod.build_rows(mod.SEED, tokenizer=tokenizer)
    fixture = tmp_path / "pramaan-style.jsonl"
    with fixture.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=True, sort_keys=True) + "\n")
    monkeypatch.setattr(mod, "load_qwen_tokenizer", lambda path: tokenizer)
    out = tmp_path / "result.json"
    rc = mod.main([
        "run", "--system", "dgate", "--data", str(fixture),
        "--out", str(out), "--trials", "2",
    ])
    assert rc == 0
    result = json.loads(out.read_text(encoding="utf-8"))

    env = result["environment"]
    for key in (
        "hardware_label", "arch", "cpu_model", "logical_cpus", "ram_gib",
        "gpu", "kernel", "distro", "python", "packages", "git_commit",
        "stack", "model_paths", "model_fingerprints", "tokenizer_path",
        "warm_or_cold", "core_affinity", "command", "trial_counts",
    ):
        assert key in env, key
    assert env["hardware_label"] == "NVIDIA DGX Spark"
    assert env["arch"] and env["logical_cpus"] >= 1
    assert env["ram_gib"] and env["ram_gib"] > 0
    assert isinstance(env["gpu"], dict) and "available" in env["gpu"]
    assert isinstance(env["packages"], dict) and "numpy" in env["packages"]
    assert env["warm_or_cold"] == "warm"
    assert isinstance(env["core_affinity"], dict)
    assert isinstance(env["command"], str) and env["command"]
    assert env["trial_counts"]["golden_rows"] == 158
    assert env["trial_counts"]["session_turns"] == 20

    dataset = result["dataset"]
    assert dataset["seed"] == mod.SEED
    assert dataset["fixtures"]["pii97"]["rows"] == 97
    assert dataset["fixtures"]["golden158"]["rows"] == 158
    assert dataset["fixtures"]["session20"]["turns"] == 20
    assert dataset["fixtures"]["pii97_controls"]["slices"] == {
        "clean_control": 12,
        "injection_control": 8,
        "secret_control": 8,
    }

    golden = result["golden158"]
    assert golden["n"] == 158
    assert golden["denominators"]["rows"] == 158
    assert golden["denominators"]["gold_spans"] > 0
    assert golden["metrics"]["strict"]["gold"] > 0
    assert golden["metrics"]["strict"]["pred"] >= 0
    assert "f1" in golden["metrics"]["strict"]
    actions = golden["metrics"]["actions"]
    assert actions["n"] == 158
    assert actions["action_accuracy"]["n"] == 158
    assert "over_mask" in actions and "over_block" in actions
    assert sum(v["n"] for v in golden["by_slice"].values()) == 158

    gateway = result["gateway"]
    assert gateway["n"] == 125
    assert gateway["n_pii"] == 97
    assert gateway["raw_value_leaks"] == 0
    assert gateway["lanes"]["pii"]["n"] == 97
    assert gateway["lanes"]["pii"]["masked"] == 97
    assert gateway["lanes"]["pii"]["restored"] == 97
    assert gateway["lanes"]["clean_control"]["expected_matches"] == 12
    assert gateway["lanes"]["secret_control"]["blocked"] == 8
    assert gateway["lanes"]["injection_control"]["blocked"] == 8
    assert gateway["field_coverage"]["passed"] == gateway["field_coverage"]["cases"]
    assert gateway["field_coverage"]["failures"] == []
    assert gateway["serialized_payload_checked"] is True
    assert gateway["audit"]["raw_value_leaks"] == 0

    session = result["session"]
    assert session["turns"] == 20
    assert 29000 <= session["total_tokens"] <= 31000
    assert session["cache_off"]["scanned_chars"] > session["cache_on"]["scanned_chars"]
    assert session["cache_on"]["cache_hits"] > 0
    assert session["cache_off"]["cache_hits"] == 0
    assert session["cache_off"]["scanned_tokens"] > 0
    assert session["cache_on"]["scanned_tokens"] >= 0
    assert session["gateway_prefix_cache"]["on"]["prefix_cache_messages_matched"] > 0
    assert session["tokenizer"]["explicit"] is True
    assert session["tokenizer"]["path"]
    assert session["cost"] is None
    assert "$" not in out.read_text(encoding="utf-8")

    perf = result["latency_throughput"]
    assert perf["core_affinity"]["available_cpus"]
    assert perf["rules_only"]["latency"]["p50_ms"] >= 0
    assert perf["gateway_stub_provider"]["latency"]["p95_ms"] >= 0
    assert perf["gateway_overhead_ms"]["p50_ms"] is not None
    assert perf["full_stack"]["available"] is False
    org = result["org_list"]
    assert org["codenames"] == 5000 and org["hosts"] == 2000
    assert org["find_org_spans"]["p50_ms"] is not None
    assert org["find_org_spans"]["p95_ms"] is not None
    assert org["host_set_lookup_per_2000"]["p95_ms"] is not None

    text = out.read_text(encoding="utf-8")
    assert "text_sha256" not in text
    assert "value_sha256" not in text
    raw_values = []
    for row in rows:
        if row.get("fixture") == "session20":
            turn_texts = [turn["content"] for turn in row["turns"]]
            for span in row["spans"]:
                raw_values.append(row["text"][span["start"]:span["end"]])
            for turn_text in turn_texts:
                assert turn_text not in text
        else:
            for span in row["spans"]:
                raw_values.append(row["text"][span["start"]:span["end"]])
            assert row["text"] not in text
    for value in set(raw_values):
        if not value:
            continue
        assert value not in text
        if len(value) >= 12:
            assert value[:8] not in text
        assert hashlib.sha256(value.encode("utf-8")).hexdigest() not in text
    for row in rows:
        assert row["text_sha256"] not in text


def test_cost_rates_optional_and_no_invented_dollars():
    mod = _module()
    off = {"scanned_tokens": 1000}
    on = {"new_tokens": 100, "skipped_tokens": 900}
    assert mod._session_costs(None, off, on, 50, 20) is None
    costs = mod._session_costs(
        {"input": 1.0, "cache_read": 0.25, "output": 2.0},
        off, on, 50, 20,
    )
    assert costs["cache_off"]["uncached_input_tokens"] == 1000
    assert costs["cache_on"]["uncached_input_tokens"] == 100
    assert costs["cache_on"]["cache_read_tokens"] == 900
    assert costs["cache_on"]["cost"] < costs["cache_off"]["cost"]
    assert costs["rates_per_mtok"] == {"input": 1.0, "cache_read": 0.25, "output": 2.0}
