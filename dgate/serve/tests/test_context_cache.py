from __future__ import annotations

import re
import sys
import threading
import json
import urllib.request
from pathlib import Path

import pytest

V51 = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(V51))

from serve.app import DetectorSet, make_server, scan  # noqa: E402
from serve.context_cache import ContextCache  # noqa: E402

COSTS = V51 / "policy" / "costs.yaml"


def _assignment(text: str) -> list[dict]:
    return [
        {"type": "SECRET", "start": m.start(1), "end": m.end(1), "detector": "rule:test"}
        for m in re.finditer(r"PASSWORD=(\S+)", text)
    ]


def _phone(text: str) -> list[dict]:
    return [
        {"type": "PHONE", "start": m.start(), "end": m.end(), "detector": "rule:test"}
        for m in re.finditer(r"(?<!\d)\d{10}(?!\d)", text)
    ]


def test_first_scan_caches_only_allow_and_exact_repeat_skips_detectors():
    calls = []

    def detector(text: str):
        calls.append(text)
        return []

    cache = ContextCache(engine_fingerprint="test-fp")
    first = scan("hello developer", "code", DetectorSet(rules=detector), COSTS, context_cache=cache)
    assert first["action"] == "allow"
    assert first["cache"]["hit"] is False
    assert len(calls) == 1
    second = scan("hello developer", "code", DetectorSet(rules=detector), COSTS, context_cache=cache)
    assert second["action"] == "allow"
    assert second["cache"] == {
        "hit": True,
        "exact": True,
        "prefix_chars": len("hello developer"),
        "overlap_chars": 0,
        "new_chars": 0,
        "scanned_chars": 0,
        "skipped_chars": len("hello developer"),
    }
    assert len(calls) == 1
    stats = cache.snapshot()
    assert stats["prefix_hits"] + stats["exact_hits"] == 1
    assert stats["prefix_chars_skipped"] == len("hello developer")


def test_append_only_scans_tail_and_suffix_not_approved_prefix():
    seen = []

    def detector(text: str):
        seen.append(text)
        return []

    cache = ContextCache(overlap_chars=128, engine_fingerprint="test-fp")
    prefix = "The customer opened ticket 12345 and asked about billing. " * 4
    assert len(prefix) > 128
    scan(prefix, "code", DetectorSet(gliner=detector), COSTS, context_cache=cache)
    seen.clear()
    combined = prefix + "Now explain the refund path."
    result = scan(combined, "code", DetectorSet(gliner=detector), COSTS, context_cache=cache)
    assert result["action"] == "allow"
    assert result["cache"]["hit"] is True
    assert result["cache"]["exact"] is False
    assert result["cache"]["prefix_chars"] == len(prefix)
    assert result["cache"]["new_chars"] == len("Now explain the refund path.")
    assert result["cache"]["overlap_chars"] == 128
    assert result["cache"]["skipped_chars"] == len(prefix) - 128
    assert seen == [prefix[-128:] + "Now explain the refund path."]
    assert prefix not in seen[0]
    assert cache.snapshot()["entries"] == 2


def test_append_secret_blocks_and_preserves_prefix():
    cache = ContextCache(overlap_chars=128, engine_fingerprint="test-fp")
    prefix = "Set the config value PASSWORD="
    first = scan(prefix, "code", DetectorSet(rules=_assignment), COSTS, context_cache=cache)
    assert first["action"] == "allow"
    result = scan(prefix + "supersecretpassword", "code", DetectorSet(rules=_assignment), COSTS, context_cache=cache)
    assert result["action"] == "block"
    assert result["masked_text"] is None
    assert {f["type"] for f in result["findings"]} == {"SECRET"}
    assert result["cache"]["hit"] is True
    # blocked append is not cached as approved
    assert cache.snapshot()["entries"] == 1


def test_appended_pii_masks_only_new_suffix():
    cache = ContextCache(overlap_chars=128, engine_fingerprint="test-fp")
    prefix = "Please call 987654"
    first = scan(prefix, "code", DetectorSet(rules=_phone), COSTS, context_cache=cache)
    assert first["action"] == "allow"
    result = scan(prefix + "3210 tomorrow", "code", DetectorSet(rules=_phone), COSTS, context_cache=cache)
    assert result["action"] == "mask"
    assert result["masked_text"] == "Please call <PHONE> tomorrow"
    assert result["findings"][0]["start"] == len("Please call ")
    assert result["findings"][0]["end"] == len("Please call ") + 10
    assert result["cache"]["hit"] is True


def test_tail_finding_is_kept_on_prefix_hit():
    def suffix_context(text: str):
        # Only becomes a finding when later suffix text supplies context; the
        # span itself lies wholly inside the approved tail.
        if "OLD" in text and " new" in text:
            idx = text.index("OLD")
            return [{"type": "PHONE", "start": idx, "end": idx + 3, "detector": "rule:test"}]
        return []

    cache = ContextCache(overlap_chars=128, engine_fingerprint="test-fp")
    prefix = "approved context OLD"
    first = scan(
        prefix, "code", DetectorSet(rules=suffix_context), COSTS, context_cache=cache
    )
    assert first["action"] == "allow"
    result = scan(
        prefix + " new text", "code", DetectorSet(rules=suffix_context), COSTS,
        context_cache=cache,
    )
    assert result["action"] == "mask"
    assert result["findings"][0]["start"] == prefix.index("OLD")
    assert result["findings"][0]["end"] == prefix.index("OLD") + 3
    assert result["masked_text"] == "approved context <PHONE> new text"
    assert result["cache"]["hit"] is True
    assert cache.snapshot()["entries"] == 1
    third = scan(
        prefix + " new text more", "code", DetectorSet(rules=suffix_context), COSTS,
        context_cache=cache,
    )
    assert third["action"] == "mask"
    assert third["cache"]["hit"] is True


def test_mutated_prefix_is_a_miss_and_full_scanned():
    seen = []

    def detector(text: str):
        seen.append(text)
        return []

    cache = ContextCache(engine_fingerprint="test-fp")
    scan("hello context A", "code", DetectorSet(rules=detector), COSTS, context_cache=cache)
    seen.clear()
    result = scan("hello context B", "code", DetectorSet(rules=detector), COSTS, context_cache=cache)
    assert result["cache"]["hit"] is False
    assert seen == ["hello context B"]


def test_mask_and_block_are_not_cached():
    calls = []

    def detector(text: str):
        calls.append(text)
        return _phone(text)

    cache = ContextCache(engine_fingerprint="test-fp")
    first = scan("call 9876543210", "code", DetectorSet(rules=detector), COSTS, context_cache=cache)
    assert first["action"] == "mask"
    second = scan("call 9876543210", "code", DetectorSet(rules=detector), COSTS, context_cache=cache)
    assert second["action"] == "mask"
    assert second["cache"]["hit"] is False
    assert cache.snapshot()["entries"] == 0
    assert len(calls) == 2


def test_profile_and_ttl_and_eviction_isolation():
    now = [100.0]
    cache = ContextCache(max_entries=1, ttl_seconds=10.0, overlap_chars=128, clock=lambda: now[0], engine_fingerprint="test-fp")
    detector = DetectorSet(rules=lambda _t: [])
    scan("alpha context", "code", detector, COSTS, context_cache=cache)
    assert scan("alpha context more", "local", detector, COSTS, context_cache=cache)["cache"]["hit"] is False
    now[0] = 111.0
    assert scan("alpha context", "code", detector, COSTS, context_cache=cache)["cache"]["hit"] is False
    # LRU eviction
    scan("beta context", "code", detector, COSTS, context_cache=cache)
    scan("gamma context", "code", detector, COSTS, context_cache=cache)
    snap = cache.snapshot()
    assert snap["entries"] == 1
    assert snap["evictions"] >= 1
    assert snap["expired"] >= 1


def test_detector_error_in_delta_scan_fails_closed_and_is_not_cached():
    def broken(_text: str):
        raise RuntimeError("down")

    cache = ContextCache(engine_fingerprint="test-fp")
    first = scan("safe prefix ", "code", DetectorSet(rules=lambda _t: []), COSTS, context_cache=cache)
    assert first["action"] == "allow"
    result = scan("safe prefix new", "code", DetectorSet(rules=broken), COSTS, context_cache=cache)
    assert result["action"] == "block"
    assert result["masked_text"] is None
    assert result["error"] == "rules:RuntimeError"
    assert result["cache"]["hit"] is True
    assert cache.snapshot()["entries"] == 1


def test_http_server_with_context_cache_reports_stats():
    cache = ContextCache(overlap_chars=128, engine_fingerprint="test-fp")
    server = make_server(
        "127.0.0.1", 0, DetectorSet(rules=lambda _t: []), COSTS, context_cache=cache
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        def post(text: str):
            req = urllib.request.Request(
                url + "/v1/scan",
                data=json.dumps({"text": text, "profile": "code"}).encode(),
                headers={"content-type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read())

        first = post("approved base")
        second = post("approved base plus new")
        assert first["action"] == "allow" and first["cache"]["hit"] is False
        assert second["action"] == "allow" and second["cache"]["hit"] is True
        with urllib.request.urlopen(url + "/healthz", timeout=5) as resp:
            health = json.loads(resp.read())
        assert health["context_cache"]["entries"] == 2
        assert health["context_cache"]["prefix_hits"] == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_cache_version_isolation_and_version_in_key():
    cache = ContextCache(version="v1", engine_fingerprint="test-fp")
    detector = DetectorSet(rules=lambda _t: [])
    first = scan("hello context", "code", detector, COSTS, context_cache=cache)
    assert first["action"] == "allow"
    cache.version = "v2"
    second = scan("hello context", "code", detector, COSTS, context_cache=cache)
    assert second["cache"]["hit"] is False
    assert cache.snapshot()["entries"] == 2


def test_overlap_below_lookback_and_bad_ttl_are_rejected():
    for overlap in (0, -1, 8, 127, True):
        with pytest.raises(ValueError):
            ContextCache(overlap_chars=overlap, engine_fingerprint="test-fp")
    for ttl in (float("nan"), float("inf"), -1, -0.5, True, "bad"):
        with pytest.raises(ValueError):
            ContextCache(ttl_seconds=ttl, engine_fingerprint="test-fp")
    with pytest.raises(ValueError):
        ContextCache(max_entries=0, engine_fingerprint="test-fp")


def test_gate_presence_and_callable_change_do_not_reuse_stale_allow():
    cache = ContextCache(engine_fingerprint="test-fp")
    detector = DetectorSet(rules=lambda _t: [])
    first = scan("hello world", "code", detector, COSTS, context_cache=cache)
    assert first["action"] == "allow" and first["cache"]["hit"] is False

    gate1 = lambda _prompt, _fast: False  # noqa: E731
    gated = DetectorSet(rules=lambda _t: [], slm=lambda _t: [])
    second = scan(
        "hello world", "code", gated, COSTS, context_cache=cache, slm_gate=gate1
    )
    assert second["action"] == "allow"
    assert second["cache"]["hit"] is False
    repeat = scan(
        "hello world", "code", gated, COSTS, context_cache=cache, slm_gate=gate1
    )
    assert repeat["cache"]["hit"] is True
    gate2 = lambda _prompt, _fast: False  # noqa: E731
    changed = scan(
        "hello world", "code", gated, COSTS, context_cache=cache, slm_gate=gate2
    )
    assert changed["cache"]["hit"] is False
    prompted = scan(
        "hello world", "code", detector, COSTS, context_cache=cache,
        prompt_severity=lambda _t: {"none": 1.0},
    )
    assert prompted["cache"]["hit"] is False


def _rules_detector(text: str) -> list[dict]:
    from rules.detect import detect  # noqa: PLC0415
    from serve.rule_filter import filter_rule_findings  # noqa: PLC0415

    return [
        {
            "type": f.type,
            "start": int(f.start),
            "end": int(f.end),
            "detector": f.detector,
            "score": float(f.score),
        }
        for f in filter_rule_findings(text, detect(text))
    ]


def test_cached_vs_uncached_equivalence_phone_context_and_db_password_boundary():
    filler = "context line for the ticket. " * 6
    phone_prefix = filler + "order id 9123456789"
    phone_combined = phone_prefix + " phone"
    cache = ContextCache(overlap_chars=128, engine_fingerprint="test-phone")
    first = scan(
        phone_prefix, "code", DetectorSet(rules=_rules_detector), COSTS,
        context_cache=cache,
    )
    assert first["action"] == "allow"
    cached = scan(
        phone_combined, "code", DetectorSet(rules=_rules_detector), COSTS,
        context_cache=cache,
    )
    uncached = scan(
        phone_combined, "code", DetectorSet(rules=_rules_detector), COSTS
    )
    assert cached["cache"]["hit"] is True
    assert cached["action"] == uncached["action"] == "mask"
    assert cached["masked_text"] == uncached["masked_text"]
    assert [(f["type"], f["start"], f["end"]) for f in cached["findings"]] == [
        (f["type"], f["start"], f["end"]) for f in uncached["findings"]
    ]

    secret_prefix = filler + "DB_PASSWORD="
    secret_combined = secret_prefix + "Xk9Qm2Lp8Rt4Vw"
    cache2 = ContextCache(overlap_chars=128, engine_fingerprint="test-secret")
    first2 = scan(
        secret_prefix, "code", DetectorSet(rules=_rules_detector), COSTS,
        context_cache=cache2,
    )
    assert first2["action"] == "allow"
    cached2 = scan(
        secret_combined, "code", DetectorSet(rules=_rules_detector), COSTS,
        context_cache=cache2,
    )
    uncached2 = scan(
        secret_combined, "code", DetectorSet(rules=_rules_detector), COSTS
    )
    assert cached2["cache"]["hit"] is True
    assert cached2["action"] == uncached2["action"] == "block"
    assert [(f["type"], f["start"], f["end"]) for f in cached2["findings"]] == [
        (f["type"], f["start"], f["end"]) for f in uncached2["findings"]
    ]


def test_context_cache_full_rules_verifies_delayed_pem_body():
    prefix = "-----BEGIN PRIVATE KEY-----" + " " * 600
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"
    combined = prefix + body
    cache = ContextCache(overlap_chars=512, engine_fingerprint="test-pem")
    first = scan(
        prefix, "code", DetectorSet(rules=_rules_detector), COSTS,
        context_cache=cache,
    )
    assert first["action"] == "allow"
    cached = scan(
        combined, "code", DetectorSet(rules=_rules_detector), COSTS,
        context_cache=cache,
    )
    uncached = scan(
        combined, "code", DetectorSet(rules=_rules_detector), COSTS
    )
    assert cached["cache"]["hit"] is True
    assert cached["action"] == uncached["action"] == "block"
    assert {f["type"] for f in cached["findings"]} == {"SECRET"}
    assert {f["type"] for f in uncached["findings"]} == {"SECRET"}
    assert cache.snapshot()["entries"] == 1


def test_context_cache_fast_block_skips_remaining_detectors_and_gate():
    calls = []

    def rules(text: str):
        idx = text.find("SECRETVALUE")
        if idx < 0:
            return []
        return [{
            "type": "SECRET", "start": idx, "end": idx + len("SECRETVALUE"),
            "detector": "rule:test",
        }]

    def gliner(_text):
        calls.append("gliner")
        return []

    def slm(_text):
        calls.append("slm")
        return []

    def gate(_text, _fast):
        calls.append("gate")
        return True

    def prompt(_text):
        calls.append("prompt")
        return {"none": 1.0}

    cache = ContextCache(overlap_chars=128, engine_fingerprint="test-fast-block")
    detectors = DetectorSet(rules=rules, gliner=gliner, slm=slm)
    first = scan(
        "approved prefix ",
        "code",
        detectors,
        COSTS,
        context_cache=cache,
        prompt_severity=prompt,
        slm_gate=gate,
    )
    assert first["action"] == "allow"
    calls.clear()
    result = scan(
        "approved prefix SECRETVALUE",
        "code",
        detectors,
        COSTS,
        context_cache=cache,
        prompt_severity=prompt,
        slm_gate=gate,
    )
    assert result["action"] == "block"
    assert result["cache"]["hit"] is True
    assert result["skipped_detectors"] == ["gliner", "slm"]
    assert calls == []
