from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from serve.app import DetectorSet, make_server, raise_severity, scan  # noqa: E402
from serve.mobert8_adapter import mobert8_severity  # noqa: E402

COSTS = Path(__file__).resolve().parents[2] / "policy" / "costs.yaml"


def _finding(kind: str, start: int, end: int, detector: str) -> dict:
    return {
        "type": kind,
        "start": start,
        "end": end,
        "detector": detector,
        "score": 1.0,
        "severity": "medium",
    }


def _email(text: str) -> list[dict]:
    index = text.find("a@b.com")
    return [] if index < 0 else [_finding("EMAIL", index, index + 7, "rule:email")]


def _name(text: str) -> list[dict]:
    index = text.find("John")
    return [] if index < 0 else [_finding("NAME", index, index + 4, "gliner:pii_spans")]


def _slm(text: str) -> list[dict]:
    if "BOOM" in text:
        raise RuntimeError("slm backend down")
    return []


def test_rule_email_and_gliner_name_mask_both():
    text = "email a@b.com and name John"
    out = scan(text, "cloud", DetectorSet(rules=_email, gliner=_name), COSTS)
    assert out["action"] == "mask"
    assert out["masked_text"] == "email <EMAIL> and name <NAME>"
    assert {f["type"] for f in out["findings"]} == {"EMAIL", "NAME"}
    assert out["route"] is False
    assert out["error"] is None


def test_secret_never_routes_even_when_local_eligible():
    text = "key AKIA1234567890ABCD"
    rules = lambda _text: [_finding("SECRET", 4, 22, "rule:secret_aws")]  # noqa: E731
    out = scan(text, "local", DetectorSet(rules=rules), COSTS)
    assert out["route"] is False
    assert out["action"] in ("mask", "block")
    assert out["action"] != "allow"


def test_slm_failure_blocks():
    def broken(_text):
        raise RuntimeError("backend down")

    out = scan("hello", "code", DetectorSet(rules=lambda _text: [], slm=broken), COSTS)
    assert out["action"] == "block"
    assert out["masked_text"] is None
    assert out["route"] is False
    assert out["error"] == "slm:RuntimeError"


def test_detector_returning_non_list_blocks():
    out = scan("hello", "code", DetectorSet(gliner=lambda _text: None), COSTS)
    assert out["action"] == "block"
    assert out["error"] == "gliner:not-a-list"


def test_empty_text_allows():
    out = scan("", "code", DetectorSet(rules=lambda _text: []), COSTS)
    assert out["action"] == "allow"
    assert out["masked_text"] == ""
    assert out["findings"] == []
    assert out["error"] is None


@pytest.fixture()
def base_url():
    server = make_server("127.0.0.1", 0, DetectorSet(rules=_email, gliner=_name, slm=_slm), COSTS)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _post(url: str, payload) -> tuple[int, dict]:
    data = json.dumps(payload).encode()
    request = urllib.request.Request(
        url + "/v1/scan",
        data=data,
        headers={"content-type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def _get(url: str) -> tuple[int, dict]:
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def test_http_round_trip(base_url):
    status, body = _post(
        base_url,
        {"text": "email a@b.com and name John", "scan_point": "inbound", "profile": "code"},
    )
    assert status == 200
    assert body["action"] == "mask"
    assert body["masked_text"] == "email <EMAIL> and name <NAME>"
    assert {f["type"] for f in body["findings"]} == {"EMAIL", "NAME"}

    status, health = _get(base_url + "/healthz")
    assert status == 200
    assert health["status"] == "ok"


def test_http_rejects_missing_and_empty_text(base_url):
    for payload in ({}, {"text": ""}, {"text": 42}):
        status, body = _post(base_url, payload)
        assert status == 400
        assert body["error"]["type"] == "invalid_request"


def test_http_detector_failure_is_block_not_allow(base_url):
    status, body = _post(base_url, {"text": "BOOM", "profile": "code"})
    assert status == 200
    assert body["action"] == "block"
    assert body["error"] == "slm:RuntimeError"


def test_http_unknown_path_is_json_404(base_url):
    status, body = _get(base_url + "/nope")
    assert status == 404
    assert body["error"]["type"] == "not_found"


def test_prompt_severity_blocks_residual_allow():
    out = scan(
        "hello",
        "code",
        DetectorSet(rules=lambda _text: []),
        COSTS,
        prompt_severity=lambda _text: {"critical": 0.9, "none": 0.1},
    )
    assert out["action"] == "block"
    assert out["error"] is None
    assert out["severity"]["critical"] == 0.9


def test_prompt_severity_can_escalate_a_medium_span_finding_to_block():
    out = scan(
        "email a@b.com",
        "code",
        DetectorSet(rules=_email),
        COSTS,
        prompt_severity=lambda _text: {"critical": 1.0},
    )
    assert out["action"] == "block"
    assert out["severity"]["critical"] == 1.0
    assert [f["type"] for f in out["findings"]] == ["EMAIL"]
    assert out["masked_text"] is None


def test_prompt_severity_failure_blocks():
    def broken(_text):
        raise RuntimeError("mobert8 down")

    out = scan(
        "hello",
        "code",
        DetectorSet(rules=lambda _text: []),
        COSTS,
        prompt_severity=broken,
    )
    assert out["action"] == "block"
    assert out["error"] == "mobert8:RuntimeError"


def test_prompt_severity_non_mapping_blocks():
    out = scan(
        "hello",
        "code",
        DetectorSet(rules=lambda _text: []),
        COSTS,
        prompt_severity=lambda _text: [0.1, 0.9],
    )
    assert out["action"] == "block"
    assert out["error"] == "mobert8:not-a-mapping"


def test_raise_severity_only_raises_never_lowers():
    base = {"none": 1.0, "low": 0.0, "medium": 0.0, "high": 0.0, "critical": 0.0}
    raised = raise_severity(base, {"high": 0.8})
    assert raised["high"] == pytest.approx(0.8)
    assert raised["none"] == pytest.approx(0.2)
    medium = {"none": 0.0, "low": 0.0, "medium": 1.0, "high": 0.0, "critical": 0.0}
    raised2 = raise_severity(medium, {"critical": 0.9, "none": 0.1})
    assert raised2["critical"] == pytest.approx(0.9)
    assert raised2["medium"] == pytest.approx(0.1)
    assert raised2["none"] == pytest.approx(0.0)
    high = {"none": 0.0, "low": 0.0, "medium": 0.0, "high": 1.0, "critical": 0.0}
    assert raise_severity(high, {"high": 0.8, "none": 0.2}) == high


def test_raise_severity_preserves_base_mass_and_never_weakens():
    base = {"none": 1e-4, "low": 0.0, "medium": 0.0, "high": 0.9999, "critical": 0.0}
    merged = raise_severity(base, {"critical": 1e-4})
    assert merged["high"] == pytest.approx(0.9999 * 0.9999)
    assert merged["critical"] == pytest.approx(1e-4)
    assert merged["none"] == pytest.approx(1e-4 * 0.9999)
    assert sum(merged.values()) == pytest.approx(1.0)
    # Base high mass is preserved even with a tiny critical signal.
    assert merged["high"] > 0.99

    for bad in (
        {"critical": None}, {"critical": "0.5"}, {"critical": True},
        {"critical": -0.1}, {"critical": 1.5}, {"critical": float("nan")},
        {"unknown": 0.1}, {"critical": 0.8, "high": 0.8},
    ):
        with pytest.raises(ValueError):
            raise_severity(base, bad)


def test_mobert8_severity_maps_injection_confidential_safety():
    assert mobert8_severity({"injection": [0.1, 0.9]})["critical"] == 0.9
    assert mobert8_severity({"confidential": [0.1, 0.2]})["high"] == 0.2
    assert mobert8_severity({"safety": [0.1, 0.7]})["high"] == 0.7
    quiet = mobert8_severity({"injection": [0.9, 0.1], "safety": [0.9, 0.1]})
    assert quiet["none"] == 1.0


def test_local_route_returns_masked_text_and_route_flag():
    out = scan("email a@b.com", "local", DetectorSet(rules=_email), COSTS)
    assert out["action"] == "route_local"
    assert out["route"] is True
    assert out["masked_text"] == "email <EMAIL>"
    assert out["masked_spans"]


def test_slm_gate_can_skip_slm_without_calling_it():
    called = {"slm": False}

    def slm(_text):
        called["slm"] = True
        return []

    out = scan(
        "hello",
        "code",
        DetectorSet(rules=lambda _text: [], gliner=lambda _text: [], slm=slm),
        COSTS,
        slm_gate=lambda _text, _findings: False,
    )
    assert out["action"] == "allow"
    assert called["slm"] is False
    assert out["skipped_detectors"] == ["slm"]


def test_prompt_gate_runs_with_span_findings_and_fails_closed():
    calls = []
    out = scan(
        "email a@b.com",
        "code",
        DetectorSet(rules=_email),
        COSTS,
        prompt_severity=lambda text: (calls.append(text) or {"none": 1.0}),
    )
    assert out["action"] == "mask"
    assert out["severity_raised"] is False
    assert calls == ["email a@b.com"]

    def broken(_text):
        raise RuntimeError("gate down")

    blocked = scan(
        "email a@b.com", "code", DetectorSet(rules=_email), COSTS, prompt_severity=broken,
    )
    assert blocked["action"] == "block"
    assert blocked["error"] == "mobert8:RuntimeError"


def test_overlapping_lower_precedence_secret_clips_and_blocks():
    def rules(_text):
        return [_finding("PHONE", 0, 10, "rule:phone_in")]

    def slm(_text):
        return [_finding("SECRET", 0, 20, "slm:slm")]

    text = "9876543210abcdefghij"
    out = scan(text, "code", DetectorSet(rules=rules, slm=slm), COSTS)
    assert out["action"] == "block"
    assert [(f["type"], f["start"], f["end"]) for f in out["findings"]] == [
        ("PHONE", 0, 10), ("SECRET", 10, 20)
    ]


def test_highest_severity_prefers_critical_over_high_none_mass():
    from serve.app import highest_severity
    assert highest_severity({"none": 0.84, "critical": 0.16}) == "critical"


def test_fast_findings_block_skips_slm_decision_gate():
    from serve.app import fast_findings_block

    secret = [_finding("SECRET", 0, 8, "rule:secret_env")]
    pii = [_finding("PHONE", 0, 10, "rule:phone_in")]
    assert fast_findings_block("a" * 8, secret) is True
    assert fast_findings_block("1234567890", pii) is False


def test_http_rejects_oversize_profile_and_malformed_json(base_url):
    import urllib.request as _u
    from serve.app import MAX_TEXT_CHARS

    status, body = _post(base_url, {"text": "a" * (MAX_TEXT_CHARS + 1)})
    assert status == 413
    status, body = _post(base_url, {"text": "hello", "profile": {"x": 1}})
    assert status == 400
    status, body = _post(base_url, {"text": "hello", "profile": "../bad"})
    assert status == 400
    req = _u.Request(
        base_url + "/v1/scan", data=b"{bad json",
        headers={"content-type": "application/json"}, method="POST",
    )
    try:
        _u.urlopen(req, timeout=5)
        assert False, "expected 400"
    except urllib.error.HTTPError as error:
        assert error.code == 400
        assert json.loads(error.read())["error"]["type"] == "invalid_json"


def test_mobert8_severity_rejects_invalid_probabilities():
    for bad in ({"injection": [0.5, 1.5]}, {"safety": [0.5, -0.1]}, {"confidential": [0.5, float("nan")]}):
        with pytest.raises(ValueError):
            mobert8_severity(bad)


def test_unicode_offsets_through_app_are_character_offsets():
    text = "नमस्ते a@b.com"
    out = scan(text, "code", DetectorSet(rules=_email), COSTS)
    assert out["action"] == "mask"
    assert out["masked_text"] == "नमस्ते <EMAIL>"
    assert out["findings"][0]["start"] == text.index("a@b.com")
    assert out["findings"][0]["end"] == len(text)


def test_malformed_detector_findings_fail_closed():
    text = "hello world"
    bad_items = [
        "not-a-mapping",
        {"type": "EMAIL", "start": True, "end": 5, "detector": "rule:test"},
        {"type": "EMAIL", "start": 0, "end": 5.5, "detector": "rule:test"},
        {"type": "EMAIL", "start": 0, "end": 99, "detector": "rule:test"},
        {"type": "", "start": 0, "end": 5, "detector": "rule:test"},
        {"type": 42, "start": 0, "end": 5, "detector": "rule:test"},
        {"type": "BANANA", "start": 0, "end": 5, "detector": "rule:test"},
        {"type": "EMAIL", "start": 0, "end": 5, "detector": "rule:test", "score": float("nan")},
        {"type": "EMAIL", "start": 0, "end": 5, "detector": "rule:test", "score": True},
        {"type": "EMAIL", "start": 0, "end": 5, "detector": "rule:test", "score": 1.5},
        {"type": "EMAIL", "start": 0, "end": 5, "detector": "rule:test", "extra": object()},
        {"type": "EMAIL", "start": 0, "end": 5, "detector": "rule:test", "extra": float("inf")},
        {"type": "EMAIL", "start": 0, "end": 5, "detector": "rule:test", "kind": "secret"},
    ]
    for item in bad_items:
        out = scan(text, "code", DetectorSet(rules=lambda _t, item=item: [item]), COSTS)
        assert out["action"] == "block", item
        assert out["masked_text"] is None
        assert out["error"] == "rules:invalid-finding", (item, out)


def test_malformed_prompt_severity_fails_closed():
    bad_values = (
        None, "0.9", True, -0.1, 1.2, float("nan"), float("inf"),
    )
    for value in bad_values:
        out = scan(
            "hello", "code", DetectorSet(rules=lambda _t: []), COSTS,
            prompt_severity=lambda _t, value=value: {"critical": value},
        )
        assert out["action"] == "block"
        assert out["error"] == "mobert8:invalid-severity", (value, out)
    out = scan(
        "hello", "code", DetectorSet(rules=lambda _t: []), COSTS,
        prompt_severity=lambda _t: [0.1, 0.9],
    )
    assert out["action"] == "block" and out["error"] == "mobert8:not-a-mapping"


def test_fast_block_skips_gliner_slm_and_mobert8_gate():
    calls = []

    def rules(_text):
        return [_finding("SECRET", 0, 8, "rule:test")]

    def gliner(_text):
        calls.append("gliner")
        return []

    def slm(_text):
        calls.append("slm")
        return []

    def gate(_text, _findings):
        calls.append("gate")
        return False

    def prompt_gate(_text):
        calls.append("prompt")
        return {"none": 1.0}

    out = scan(
        "a" * 8, "code",
        DetectorSet(rules=rules, gliner=gliner, slm=slm), COSTS,
        prompt_severity=prompt_gate, slm_gate=gate,
    )
    assert out["action"] == "block"
    assert out["skipped_detectors"] == ["gliner", "slm"]
    assert calls == []

    # Injection rule finding also blocks without running later detectors.
    injection = [_finding("INJECTION", 0, 8, "rule:injection_phrase")]
    out2 = scan(
        "a" * 8, "code", DetectorSet(rules=lambda _t: injection, gliner=gliner), COSTS,
    )
    assert out2["action"] == "block"
    assert out2["skipped_detectors"] == ["gliner"]


def test_kind_secret_is_rejected_or_blocks():
    text = "hello"
    out = scan(
        text, "code",
        DetectorSet(rules=lambda _t: [
            {"type": "EMAIL", "kind": "secret", "start": 0, "end": 5,
             "detector": "rule:test"}
        ]),
        COSTS,
    )
    assert out["action"] == "block"
    assert out["error"] == "rules:invalid-finding"
    valid = scan(
        text, "code",
        DetectorSet(rules=lambda _t: [
            {"type": "SECRET", "kind": "secret", "start": 0, "end": 5,
             "detector": "rule:test"}
        ]),
        COSTS,
    )
    assert valid["action"] == "block"


def test_http_rejects_duplicate_or_huge_content_length_and_bad_json(base_url):
    import socket

    host, port = base_url.removeprefix("http://").split(":")

    def raw(request: bytes) -> str:
        with socket.create_connection((host, int(port)), timeout=5) as conn:
            conn.sendall(request)
            conn.settimeout(5)
            chunks = []
            while True:
                try:
                    data = conn.recv(4096)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks).decode("utf-8", "replace")

    body = b'{"text":"hello"}'
    duplicate = (
        b"POST /v1/scan HTTP/1.1\r\nHost: x\r\ncontent-type: application/json\r\n"
        b"content-length: " + str(len(body)).encode() + b"\r\n"
        b"content-length: " + str(len(body)).encode() + b"\r\n"
        b"connection: close\r\n\r\n" + body
    )
    assert raw(duplicate).startswith("HTTP/1.1 400")
    huge = (
        b"POST /v1/scan HTTP/1.1\r\nHost: x\r\ncontent-type: application/json\r\n"
        b"content-length: " + b"9" * 5000 + b"\r\nconnection: close\r\n\r\n"
    )
    assert raw(huge).startswith("HTTP/1.1 400")

    bad_json = [
        (b'{"text": NaN}', "invalid_json"),
        (b'{"text": Infinity}', "invalid_json"),
        (b'{"text": "hi", "extra": 1e999}', "invalid_json"),
        (b'{"text": ' + b"9" * 5000 + b"}", "invalid_json"),
        (b'{"text": ' + b"[" * 2000 + b"]" * 2000 + b"}", "invalid_request"),
    ]
    for payload, error_type in bad_json:
        req = urllib.request.Request(
            base_url + "/v1/scan", data=payload,
            headers={"content-type": "application/json"}, method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(req, timeout=5)
        assert error.value.code == 400
        assert json.loads(error.value.read())["error"]["type"] == error_type

    surrogate = urllib.request.Request(
        base_url + "/v1/scan", data=b'{"text": "\\ud800"}',
        headers={"content-type": "application/json"}, method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(surrogate, timeout=5)
    assert error.value.code == 400
    assert json.loads(error.value.read())["error"]["type"] == "invalid_request"
    # The server still serves a valid request after malformed client input.
    status, body_json = _post(base_url, {"text": "email a@b.com"})
    assert status == 200 and body_json["action"] == "mask"


def test_http_handler_has_timeout_and_sanitizes_malformed_findings(base_url):
    from serve.app import _handler

    handler = _handler(DetectorSet(), COSTS)
    assert handler.timeout and handler.timeout > 0
    server = make_server(
        "127.0.0.1", 0,
        DetectorSet(rules=lambda _t: [
            {"type": "EMAIL", "start": 0, "end": 5, "detector": "rule:test",
             "score": float("nan")}
        ]),
        COSTS,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, body = _post(
            f"http://127.0.0.1:{server.server_address[1]}",
            {"text": "hello"},
        )
        assert status == 200
        assert body["action"] == "block"
        assert body["error"] == "rules:invalid-finding"
        assert json.dumps(body, allow_nan=False)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
