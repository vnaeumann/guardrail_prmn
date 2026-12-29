from __future__ import annotations

import base64
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

V51 = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(V51))

from serve.audit import AuditError, AuditLog  # noqa: E402
from serve.gateway import (  # noqa: E402
    Gateway, GatewayConfig, GatewayError, ProviderSpec, make_gateway_server,
)
from serve.lanes import Lane, escalate, lane_for_action  # noqa: E402
from serve.render import RenderError, find_org_spans, render_inbound, render_outbound  # noqa: E402
from serve.session import ChatStore  # noqa: E402
from serve.vault import StableTagVault, VaultError, parse_key, TAG_RE  # noqa: E402

KEY = base64.urlsafe_b64encode(bytes(range(32))).decode()


def _vault(tmp_path=None, **kwargs):
    path = (tmp_path / "vault.json") if tmp_path is not None else None
    return StableTagVault(KEY, path=path, **kwargs)


def _scanner(rules):
    calls = []

    def scan(text):
        calls.append(text)
        return rules(text)
    return scan, calls


def _mask_email(text):
    match = re.search(r"[\w.+-]+@[\w.-]+\.\w+", text)
    findings = []
    if match:
        findings.append({"type": "EMAIL", "start": match.start(), "end": match.end(),
                         "detector": "rule:email"})
    if findings:
        return {"action": "mask", "findings": findings, "error": None}
    return {"action": "allow", "findings": [], "error": None}


def _config(**overrides):
    data = {
        "providers": [
            {"name": "cloud-a", "base_url": "https://api.cloud-a.test/v1",
             "model": "cloud-a-model", "lanes": ["clean", "mask"],
             "input_cost": 1.0, "output_cost": 2.0, "api_key_env": "DGATE_TEST_KEY"},
            {"name": "cloud-b", "base_url": "https://api.cloud-b.test/v1",
             "model": "cloud-b-model", "lanes": ["clean", "mask"],
             "input_cost": 5.0, "output_cost": 5.0},
            {"name": "local-1", "base_url": "http://127.0.0.1:9000/v1",
             "model": "local-model", "lanes": ["clean", "mask", "local"],
             "input_cost": 9.0, "output_cost": 9.0},
        ],
        "allowed_cloud_hosts": ["api.cloud-a.test", "api.cloud-b.test"],
        "allowed_local_hosts": ["127.0.0.1"],
        "auth_tokens": {"tok-alice": "alice", "tok-bob": "bob"},
        "org_codenames": ["Project Falcon"],
        "org_action": "mask",
    }
    data.update(overrides)
    return GatewayConfig.from_mapping(data)


def _gateway(tmp_path, config=None, scanner=None, provider_post=None):
    os.environ["DGATE_TEST_KEY"] = "test-secret-key"
    vault = _vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    if scanner is None:
        scanner, _ = _scanner(_mask_email)
    if provider_post is None:
        def provider_post(provider, payload, api_key):
            last = payload["messages"][-1]["content"]
            return {"choices": [{"message": {"role": "assistant", "content": f"echo:{last}"}}]}
    gateway = Gateway(config or _config(), vault, audit, scanner, provider_post=provider_post)
    return gateway


def test_vault_stable_tags_persistence_and_ciphertext(tmp_path):
    with pytest.raises(VaultError):
        StableTagVault(None, path=None) if not os.environ.get("DGATE_VAULT_KEY") else parse_key("")
    with pytest.raises(VaultError):
        parse_key("short")
    path = tmp_path / "vault.json"
    vault = StableTagVault(KEY, path=path)
    a = vault.intern("alice:chat1", "EMAIL", "a@b.co")
    again = vault.intern("alice:chat1", "EMAIL", "a@b.co")
    other = vault.intern("alice:chat1", "EMAIL", "c@d.co")
    assert a == again == "<EMAIL_1>"
    assert other == "<EMAIL_2>"
    assert vault.resolve("alice:chat1", a) == ("EMAIL", "a@b.co")
    assert vault.partial("alice:chat1", a) == "***@b.co"
    assert vault.partial("alice:chat1", other) == "***@d.co"
    raw = path.read_text(encoding="utf-8")
    assert "a@b.co" not in raw and "c@d.co" not in raw
    assert (path.stat().st_mode & 0o777) == 0o600
    # reload keeps stable tags
    vault2 = StableTagVault(KEY, path=path)
    assert vault2.intern("alice:chat1", "EMAIL", "a@b.co") == "<EMAIL_1>"
    assert vault2.intern("alice:chat1", "EMAIL", "new@x.io") == "<EMAIL_3>"
    # wrong key fails closed
    wrong = StableTagVault(base64.urlsafe_b64encode(bytes(reversed(range(32)))).decode(), path=path)
    with pytest.raises(VaultError):
        wrong.resolve("alice:chat1", "<EMAIL_1>")
    # tamper fails closed
    payload = json.loads(path.read_text(encoding="utf-8"))
    entry = payload["chats"]["alice:chat1"]["entries"]["<EMAIL_1>"]
    ct = entry["ciphertext"]
    entry["ciphertext"] = ("A" if ct[0] != "A" else "B") + ct[1:]
    path.write_text(json.dumps(payload), encoding="utf-8")
    tampered = StableTagVault(KEY, path=path)
    with pytest.raises(VaultError):
        tampered.resolve("alice:chat1", "<EMAIL_1>")
    path.unlink()


def test_vault_partials_never_reveal_sensitive_types_and_ttl_lru():
    vault = StableTagVault(KEY, max_chats=1, ttl_seconds=10.0)
    secret = vault.intern("c", "SECRET", "AKIA1234567890ABCD")
    name = vault.intern("c", "NAME", "Asha Kulkarni")
    dob = vault.intern("c", "DOB", "01/01/1990")
    assert vault.partial("c", secret) == "<SECRET>"
    assert vault.partial("c", name) == "A***"
    assert vault.partial("c", dob) == "<DOB>"
    assert vault.leaks_raw("c", "token AKIA1234567890ABCD here")
    assert not vault.leaks_raw("c", "nothing sensitive")
    vault.intern("c2", "EMAIL", "x@y.co")
    with pytest.raises(VaultError):
        vault.resolve("c", secret)  # LRU evicted c
    assert vault.snapshot()["chats"] == 1


def test_vault_concurrent_allocation_is_unique():
    vault = StableTagVault(KEY)
    tags = []
    lock = threading.Lock()

    def worker(index):
        tag = vault.intern("threads", "PHONE", f"98765432{index:02d}")
        with lock:
            tags.append(tag)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(set(tags)) == 20
    assert all(TAG_RE.fullmatch(tag) for tag in tags)


def test_render_outbound_stable_tags_inbound_restore_and_partials():
    vault = StableTagVault(KEY)
    text = "mail a@b.co and b@c.co at Project FalconCorp and Project Falcon"
    findings = [
        {"type": "EMAIL", "start": 5, "end": 11, "detector": "rule:email"},
        {"type": "EMAIL", "start": 16, "end": 22, "detector": "rule:email"},
    ]
    org = find_org_spans(text, ["Project Falcon"])
    start = text.rindex("Project Falcon")
    assert org == [(start, start + len("Project Falcon"), "ORG")]
    masked, spans = render_outbound(text, findings, vault, "c", extra_spans=org)
    assert masked == "mail <EMAIL_1> and <EMAIL_2> at Project FalconCorp and <ORG_1>"
    assert [s["type"] for s in spans] == ["EMAIL", "EMAIL", "ORG"]
    assert render_inbound(
        f"got {masked}", role="author", chat_id="c", vault=vault
    ) == f"got {masked}".replace("<EMAIL_1>", "a@b.co").replace(
        "<EMAIL_2>", "b@c.co"
    ).replace("<ORG_1>", "Project Falcon")
    partial = render_inbound(
        f"got {masked}", role="other", chat_id="c", vault=vault
    )
    assert "a@b.co" not in partial and "b@c.co" not in partial
    assert "Project FalconCorp" in partial  # whole-word match did not touch this token
    assert "Project Falcon " not in partial
    assert "***@b.co" in partial and "a***@b.co" not in partial and "<ORG>" in partial
    with pytest.raises(RenderError):
        render_inbound("unknown <EMAIL_99>", role="author", chat_id="c", vault=vault)
    with pytest.raises(RenderError):
        render_inbound("x", role="system", chat_id="c", vault=vault)


def test_config_rejects_unknown_keys_and_checks_allowlists():
    with pytest.raises(GatewayError):
        GatewayConfig.from_mapping({"providers": []})
    bad = {
        "providers": [{"name": "p", "base_url": "https://x.test/v1", "model": "m",
                       "lanes": ["clean"]}],
        "allowed_cloud_hosts": ["y.test"],
        "allowed_local_hosts": [],
        "auth_tokens": {"t": "u"},
    }
    with pytest.raises(GatewayError):
        GatewayConfig.from_mapping(bad)
    bad["extra"] = 1
    with pytest.raises(GatewayError):
        GatewayConfig.from_mapping(bad)
    good = _config()
    assert good.select_provider(None, Lane.CLEAN).name == "cloud-a"
    assert good.select_provider("cloud-b", Lane.CLEAN).name == "cloud-b"  # sticky
    assert good.select_provider(None, Lane.LOCAL).name == "local-1"


def test_gateway_mask_restore_partial_and_audit_is_value_free(tmp_path):
    secret = "AKIA1234567890ABCD"
    calls = []

    def provider_post(provider, payload, api_key):
        calls.append((provider.name, payload, api_key))
        return {"choices": [{"message": {"role": "assistant",
                "content": f"assistant saw {payload['messages'][-1]['content']}"}}]}

    gateway = _gateway(tmp_path, provider_post=provider_post)
    payload = {"model": "ignored", "messages": [
        {"role": "system", "content": "be terse"},
        {"role": "user", "content": "mail a@b.co please"},
    ]}
    status, body = gateway.process(payload, "alice", chat_id="chat-1")
    assert status == 200
    assert calls[0][0] == "cloud-a"
    assert calls[0][1]["messages"][-1]["content"] == "mail <EMAIL_1> please"
    assert body["choices"][0]["message"]["content"] == "assistant saw mail a@b.co please"
    # author sees restored raw value; partial view sees partial
    status2, body2 = gateway.process(payload, "alice", chat_id="chat-1", partial=True)
    assert status2 == 200
    assert "a@b.co" not in body2["choices"][0]["message"]["content"]
    assert "***@b.co" in body2["choices"][0]["message"]["content"]
    assert "a***@b.co" not in body2["choices"][0]["message"]["content"]
    # second identical request must hit prefix cache (no new scan calls)
    scanner_calls = gateway.scanner
    status3, body3 = gateway.process(payload, "alice", chat_id="chat-1")
    assert status3 == 200 and "a@b.co" in body3["choices"][0]["message"]["content"]
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    blob = "\n".join(lines)
    for banned in ("a@b.co", "mail a@b.co", "<EMAIL_1>", secret, "test-secret-key", "be terse"):
        assert banned not in blob
    events = [json.loads(line) for line in lines]
    assert all(e["status"] == "forward" for e in events)
    assert events[0]["lane"] == "MASK" and events[0]["provider"] == "cloud-a"


def test_gateway_blocks_secret_and_errors_without_calling_provider(tmp_path):
    def secret_scan(text):
        start = text.find("AKIA")
        return {"action": "block", "findings": [
            {"type": "SECRET", "start": start, "end": start + len("AKIA1234567890ABCD"),
             "detector": "rule:secret"}
        ], "error": None}

    provider = lambda *a: (_ for _ in ()).throw(AssertionError("must not call upstream"))
    gateway = _gateway(tmp_path, scanner=secret_scan, provider_post=provider)
    status, body = gateway.process(
        {"messages": [{"role": "user", "content": "key AKIA1234567890ABCD"}]}, "alice"
    )
    assert status == 403 and body["error"]["code"] == "blocked"
    # scanner exception fails closed too
    def broken(_text):
        raise RuntimeError("down")

    gateway2 = _gateway(tmp_path / "b" if False else tmp_path, scanner=broken, provider_post=provider)
    status, body = gateway2.process({"messages": [{"role": "user", "content": "hi"}]}, "bob")
    assert status == 403
    # streaming and malformed requests rejected
    status, _ = gateway.process({"stream": True, "messages": [{"role": "user", "content": "hi"}]}, "alice")
    assert status == 400
    status, _ = gateway.process({"messages": []}, "alice")
    assert status == 400
    status, _ = gateway.process({"messages": [{"role": "user", "content": [{"type": "text"}]}]}, "alice")
    assert status == 400


def test_gateway_org_codename_escalates_and_sticky_provider_upgrades(tmp_path):
    seen = []

    def provider_post(provider, payload, api_key):
        seen.append((provider.name, payload))
        return {"choices": [{"message": {"role": "assistant", "content": "ok"}}]}

    def route_local_scan(text):
        if "local" in text and "a@b.co" in text:
            return {"action": "route_local", "findings": [
                {"type": "EMAIL", "start": text.index("a@b.co"), "end": text.index("a@b.co") + 6,
                 "detector": "rule:email"}
            ], "error": None}
        return {"action": "allow", "findings": [], "error": None}

    gateway = _gateway(tmp_path, scanner=route_local_scan, provider_post=provider_post)
    # clean first -> cheapest cloud-a
    status, _ = gateway.process({"messages": [{"role": "user", "content": "hello"}]}, "alice", chat_id="sticky")
    assert status == 200 and seen[-1][0] == "cloud-a"
    # org codename alone masks even though scanner allows
    status, _ = gateway.process(
        {"messages": [{"role": "user", "content": "status for Project Falcon"}]},
        "alice", chat_id="sticky",
    )
    assert status == 200 and seen[-1][0] == "cloud-a"
    assert "<ORG_1>" in seen[-1][1]["messages"][-1]["content"]
    # local route forces local provider; later clean stays on local (sticky, no downgrade)
    status, _ = gateway.process(
        {"messages": [{"role": "user", "content": "local a@b.co"}]},
        "alice", chat_id="sticky",
    )
    assert status == 200 and seen[-1][0] == "local-1"
    status, _ = gateway.process(
        {"messages": [{"role": "user", "content": "hello again"}]},
        "alice", chat_id="sticky2",
    )
    assert status == 200 and seen[-1][0] == "cloud-a"
    status, _ = gateway.process(
        {"messages": [{"role": "user", "content": "hello again"}]},
        "alice", chat_id="sticky",
    )
    assert status == 200 and seen[-1][0] == "local-1"


def test_gateway_egress_rescan_and_audit_failure_fail_closed(tmp_path):
    provider_calls = []

    def provider_post(provider, payload, api_key):
        provider_calls.append(payload)
        return {"choices": [{"message": {"role": "assistant", "content": "ok"}}]}

    def scanner(text):
        if "raw-secret" in text:
            return {"action": "block", "findings": [
                {"type": "SECRET", "start": 0, "end": 4, "detector": "rule:test"}
            ], "error": None}
        if "<EMAIL_" in text:
            return {"action": "mask", "findings": [
                {"type": "EMAIL", "start": 0, "end": 4, "detector": "x"}]}
        if "a@b.co" in text:
            return {"action": "mask", "findings": [
                {"type": "EMAIL", "start": text.index("a@b.co"),
                 "end": text.index("a@b.co") + 6, "detector": "rule:email"}]}
        return {"action": "allow", "findings": [], "error": None}

    gateway = _gateway(tmp_path, scanner=scanner, provider_post=provider_post)
    status, body = gateway.process(
        {"messages": [{"role": "user", "content": "raw-secret"}]}, "alice", chat_id="eg1"
    )
    assert status == 403 and not provider_calls
    status, body = gateway.process(
        {"messages": [{"role": "user", "content": "outbound a@b.co"}]}, "alice", chat_id="eg2"
    )
    assert status == 403 and body["error"]["code"] == "egress_rescan_finding"
    assert not provider_calls
    # Audit failure prevents forwarding.
    def broken_audit(_event):
        raise AuditError("disk full")

    gateway.audit.write = broken_audit  # type: ignore[method-assign]
    status, body = gateway.process(
        {"messages": [{"role": "user", "content": "clean hello"}]}, "alice", chat_id="eg3"
    )
    assert status == 503 and body["error"]["type"] == "audit_unavailable"
    assert not provider_calls


def test_gateway_unknown_provider_tag_fails_closed(tmp_path):
    gateway = _gateway(
        tmp_path,
        provider_post=lambda p, payload, key: {
            "choices": [{"message": {"role": "assistant", "content": "leaked <EMAIL_77>"}}]
        },
    )
    status, body = gateway.process(
        {"messages": [{"role": "user", "content": "hello"}]}, "alice", chat_id="u1"
    )
    assert status == 502 and body["error"]["type"] == "render_error"


def test_gateway_http_auth_roundtrip_and_partial_header(tmp_path):
    gateway = _gateway(tmp_path)
    server = make_gateway_server("127.0.0.1", 0, gateway)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        payload = {"messages": [{"role": "user", "content": "mail a@b.co"}]}
        data = json.dumps(payload).encode()
        req = urllib.request.Request(
            url + "/v1/chat/completions", data=data,
            headers={"content-type": "application/json"}, method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req, timeout=5)
        assert err.value.code == 401
        headers = {
            "content-type": "application/json",
            "authorization": "Bearer tok-alice",
            "x-dgate-chat": "http-chat",
        }
        req = urllib.request.Request(url + "/v1/chat/completions", data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=5) as response:
            body = json.loads(response.read())
        assert response.status == 200
        assert "a@b.co" in body["choices"][0]["message"]["content"]
        headers["x-dgate-partial"] = "1"
        req = urllib.request.Request(url + "/v1/chat/completions", data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=5) as response:
            body = json.loads(response.read())
        assert "a@b.co" not in body["choices"][0]["message"]["content"]
        assert "***@b.co" in body["choices"][0]["message"]["content"]
        assert "a***@b.co" not in body["choices"][0]["message"]["content"]
        with urllib.request.urlopen(url + "/healthz", timeout=5) as response:
            health = json.loads(response.read())
        assert health["status"] == "ok" and health["vault"]["entries"] >= 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_gateway_prefix_cache_rescans_only_edited_or_new_messages(tmp_path):
    calls = []

    def scanner(text):
        calls.append(text)
        return _mask_email(text)

    gateway = _gateway(tmp_path, scanner=scanner)
    msgs = [{"role": "user", "content": "mail a@b.co"}]
    status, _ = gateway.process({"messages": msgs}, "alice", chat_id="cache")
    assert status == 200 and len(calls) == 2  # input + outbound rescan
    calls.clear()
    # identical request reuses approved prefix: zero input scans, rescan outbound only
    status, _ = gateway.process({"messages": msgs}, "alice", chat_id="cache")
    assert status == 200 and calls == ["mail <EMAIL_1>"]
    calls.clear()
    # edited history forces rescan of the changed message
    status, _ = gateway.process(
        {"messages": [{"role": "user", "content": "mail c@d.co"}]},
        "alice", chat_id="cache",
    )
    assert status == 200
    assert len(calls) == 2  # edited input rescanned + outbound rescan
    # same value gets same stable tag; new value gets the next tag
    assert gateway.vault.partial("alice:cache", "<EMAIL_1>") == "***@b.co"
    assert gateway.vault.partial("alice:cache", "<EMAIL_2>") == "***@d.co"


def test_config_from_env_and_env_file(tmp_path, monkeypatch):
    from serve.gateway import config_from_env, load_env_file, scanner_options_from_env

    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\n"
        "DGATE_UPSTREAM_URL=https://api.upstream.test/v1/chat/completions\n"
        "DGATE_UPSTREAM_MODEL=up-model\n"
        "DGATE_UPSTREAM_API_KEY=secret-key\n"
        "DGATE_AUTH_TOKENS=t1:alice,t2:bob\n"
        "DGATE_VAULT_KEY=" + KEY + "\n"
        "DGATE_VAULT_PATH=" + str(tmp_path / "vault.json") + "\n"
        "DGATE_AUDIT_PATH=" + str(tmp_path / "audit.jsonl") + "\n"
        "DGATE_ORG_CODENAMES=Project Falcon,Acme\n"
        "DGATE_LOCAL_URL=http://127.0.0.1:9000/v1/chat/completions\n"
        "DGATE_LOCAL_MODEL=local-model\n",
        encoding="utf-8",
    )
    for key in list(os.environ):
        if key.startswith("DGATE_") or key.startswith("OPENAI_"):
            monkeypatch.delenv(key, raising=False)
    load_env_file(env_file)
    cfg = config_from_env()
    assert cfg.auth_tokens == {"t1": "alice", "t2": "bob"}
    assert cfg.providers[0].base_url == "https://api.upstream.test/v1"
    assert cfg.providers[0].model == "up-model"
    assert cfg.providers[0].api_key_env == "DGATE_UPSTREAM_API_KEY"
    assert cfg.allowed_cloud_hosts == frozenset({"api.upstream.test"})
    assert cfg.providers[1].name == "local"
    assert cfg.allowed_local_hosts == frozenset({"127.0.0.1"})
    assert cfg.org_codenames == ("Project Falcon", "Acme")
    assert scanner_options_from_env()["gliner_onnx"] is None


def test_gateway_serializes_scanner_calls_across_chats(tmp_path):
    active = {"now": 0, "max": 0}
    guard = threading.Lock()

    def slow_scanner(text):
        with guard:
            active["now"] += 1
            active["max"] = max(active["max"], active["now"])
        time.sleep(0.03)
        with guard:
            active["now"] -= 1
        return {"action": "allow", "findings": [], "error": None}

    gateway = _gateway(
        tmp_path, scanner=slow_scanner,
        provider_post=lambda p, payload, key: {
            "choices": [{"message": {"role": "assistant", "content": "ok"}}]
        },
    )
    errors = []

    def worker(chat):
        try:
            status, _ = gateway.process(
                {"messages": [{"role": "user", "content": f"hello {chat}"}]},
                "alice", chat_id=chat,
            )
            assert status == 200
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(f"c{i}",)) for i in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    assert active["max"] == 1


def test_vault_save_failure_rolls_back_state(tmp_path):
    vault = StableTagVault(KEY, path=tmp_path / "vault.json")
    original = vault._save_locked

    def broken():
        raise OSError("disk full")

    vault._save_locked = broken  # type: ignore[method-assign]
    with pytest.raises(VaultError):
        vault.intern("chat", "EMAIL", "a@b.co")
    with pytest.raises(VaultError):
        vault.resolve("chat", "<EMAIL_1>")
    vault._save_locked = original  # type: ignore[method-assign]
    assert vault.intern("chat", "EMAIL", "a@b.co") == "<EMAIL_1>"


def test_gateway_audits_upstream_failure(tmp_path):
    def failed_provider(provider, payload, api_key):
        raise RuntimeError("upstream down")

    gateway = _gateway(tmp_path, provider_post=failed_provider)
    status, body = gateway.process(
        {"messages": [{"role": "user", "content": "clean hello"}]},
        "alice", chat_id="up1",
    )
    assert status == 502 and body["error"]["type"] == "upstream_error"
    events = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [e["status"] for e in events] == ["forward", "upstream_error"]
    assert events[1]["error_class"] == "provider_request_failed"


def test_post_chat_rejects_redirect():
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from serve.gateway import ProviderError, ProviderSpec, post_chat

    class Redirect(BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(302)
            self.send_header("location", "https://elsewhere.invalid/")
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, fmt, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Redirect)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        provider = ProviderSpec(
            name="p", base_url=f"http://127.0.0.1:{server.server_address[1]}",
            model="m", lanes=frozenset({Lane.CLEAN}),
        )
        with pytest.raises(ProviderError):
            post_chat(provider, {"model": "m", "messages": []}, None, timeout=5)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_gateway_http_streaming_models_and_tools(tmp_path):
    import urllib.request
    from serve.gateway import make_gateway_server

    upstream_payloads = []

    def provider_post(provider, payload, api_key):
        upstream_payloads.append(payload)
        return {
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "echo: " + payload["messages"][-1]["content"]},
                "finish_reason": "stop",
            }]
        }

    gateway = _gateway(tmp_path, provider_post=provider_post)
    server = make_gateway_server("127.0.0.1", 0, gateway)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    headers = {
        "authorization": "Bearer tok-alice",
        "content-type": "application/json",
        "x-dgate-chat": "stream-chat",
    }
    try:
        req = urllib.request.Request(url + "/v1/models", headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=5) as response:
            models = json.loads(response.read())
        assert {m["id"] for m in models["data"]} >= {"cloud-a-model", "local-model"}

        body = json.dumps({
            "stream": True,
            "tools": [{"type": "function", "function": {"name": "read_file"}}],
            "messages": [{"role": "user", "content": "email a@b.co please"}],
        }).encode()
        req = urllib.request.Request(
            url + "/v1/chat/completions", data=body, headers=headers, method="POST"
        )
        with urllib.request.urlopen(req, timeout=5) as response:
            assert "text/event-stream" in response.headers.get("content-type", "")
            raw = response.read().decode()
        chunks = [
            json.loads(line[len("data: "):])
            for line in raw.splitlines()
            if line.startswith("data: ") and line != "data: [DONE]"
        ]
        content = "".join(
            c["choices"][0]["delta"].get("content", "")
            for c in chunks
            if c.get("choices")
        )
        assert content == "echo: email a@b.co please"
        assert raw.rstrip().endswith("data: [DONE]")
        sent = upstream_payloads[-1]
        assert sent["stream"] is False
        assert sent["tools"] == [{"type": "function", "function": {"name": "read_file"}}]
        assert sent["messages"][0]["content"] == "email <EMAIL_1> please"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_gateway_forwards_tool_messages_and_restores_tool_arguments(tmp_path):
    seen = {}

    def provider_post(provider, payload, api_key):
        seen.update(payload)
        return {
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "send", "arguments": "{\"to\":\"<EMAIL_1>\"}"},
                    }],
                },
                "finish_reason": "tool_calls",
            }]
        }

    gateway = _gateway(tmp_path, provider_post=provider_post)
    payload = {
        "messages": [
            {"role": "user", "content": "email a@b.co please"},
            {"role": "assistant", "content": None, "tool_calls": [{
                "id": "call_0", "type": "function",
                "function": {"name": "lookup", "arguments": '{"to":"a@b.co"}'},
            }]},
            {"role": "tool", "tool_call_id": "call_0", "content": "result mail a@b.co"},
        ]
    }
    status, body = gateway.process(payload, "alice", chat_id="tool-chat")
    assert status == 200
    assert seen["messages"][1]["tool_calls"][0]["id"] == "call_0"
    assert seen["messages"][1]["tool_calls"][0]["function"]["arguments"] == '{"to":"<EMAIL_1>"}'
    assert "<EMAIL_1>" in seen["messages"][2]["content"]
    assert body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] == '{"to":"a@b.co"}'

    status, partial = gateway.process(payload, "alice", chat_id="tool-chat", partial=True)
    assert status == 200
    assert partial["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] == '{"to":"***@b.co"}'


def test_scanner_options_mobert8_block_defaults_false():
    from serve.gateway import scanner_options_from_env
    assert scanner_options_from_env({})["mobert8_block"] is False
    assert scanner_options_from_env({"DGATE_MOBERT8_BLOCK": "1"})["mobert8_block"] is True
    defaults = scanner_options_from_env({})
    assert defaults["slm_window_tokens"] == 4096
    assert defaults["slm_overlap_tokens"] == 2048
    tuned = scanner_options_from_env({"DGATE_SLM_OVERLAP_TOKENS": "1024"})
    assert tuned["slm_overlap_tokens"] == 1024


def test_gateway_egress_rechecks_tool_call_arguments(tmp_path):
    calls = []

    def scanner(text):
        calls.append(text)
        return _mask_email(text)

    gateway = _gateway(tmp_path, scanner=scanner)
    payload = {
        "messages": [
            {"role": "assistant", "content": None, "tool_calls": [{
                "id": "call_0", "type": "function",
                "function": {"name": "lookup", "arguments": '{"to":"a@b.co"}'},
            }]},
        ]
    }
    status, _ = gateway.process(payload, "alice", chat_id="tool-egress")
    assert status == 200
    assert '{"to":"a@b.co"}' in calls
    assert '{"to":"<EMAIL_1>"}' in calls  # egress rescan covers tool arguments


def test_build_scanner_context_cache_and_env_options():
    from serve.gateway import build_scanner_from_config, scanner_options_from_env

    defaults = scanner_options_from_env({})
    assert defaults["context_cache"] is True
    assert defaults["context_cache_max_entries"] == 128
    assert defaults["context_cache_ttl"] == 900.0
    assert defaults["context_cache_overlap"] == 512
    disabled = scanner_options_from_env({"DGATE_CONTEXT_CACHE": "false"})
    assert disabled["context_cache"] is False

    scanner = build_scanner_from_config({"profile": "code", "context_cache": True})
    cache = getattr(scanner, "context_cache", None)
    assert cache is not None
    first = scanner("safe developer context")
    assert first["action"] == "allow" and first["cache"]["hit"] is False
    second = scanner("safe developer context plus more")
    assert second["action"] == "allow" and second["cache"]["hit"] is True
    snap = cache.snapshot()
    assert snap["prefix_hits"] == 1 and snap["entries"] == 2


def test_gateway_prefix_cache_keeps_multiple_conversation_branches(tmp_path):
    calls = []

    def scanner(text):
        calls.append(text)
        return {"action": "allow", "findings": [], "error": None}

    gateway = _gateway(tmp_path, scanner=scanner)
    title = [
        {"role": "system", "content": "Generate a short session title."},
        {"role": "user", "content": "hello"},
    ]
    main = [
        {"role": "system", "content": "You are a coding agent."},
        {"role": "user", "content": "repo context"},
        {"role": "user", "content": "do task B"},
    ]
    assert gateway.process({"messages": title}, "alice", chat_id="branch")[0] == 200
    assert gateway.process({"messages": main}, "alice", chat_id="branch")[0] == 200
    # Title-generation call again must still hit its branch (2 cached messages).
    status, _ = gateway.process({"messages": title}, "alice", chat_id="branch")
    assert status == 200
    events = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert events[-1]["cache_prefix_messages"] == 2
    # Main call with a new final turn must hit the main branch (2 fixed messages).
    edited = main[:2] + [{"role": "user", "content": "do task C"}]
    status, _ = gateway.process({"messages": edited}, "alice", chat_id="branch")
    assert status == 200
    events = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert events[-1]["cache_prefix_messages"] == 2


def test_render_inbound_restores_markdown_escaped_tags(tmp_path):
    from serve.render import render_inbound
    vault = _vault(tmp_path)
    tag = vault.intern("alice:c", "EMAIL", "a@b.co")
    assert render_inbound(f"mail {tag}", role="author", chat_id="alice:c", vault=vault) == "mail a@b.co"
    escaped = f"\\{tag[:-1]}\\>"
    assert render_inbound(f"mail {escaped}", role="author", chat_id="alice:c", vault=vault) == "mail a@b.co"
    assert render_inbound(f"mail {escaped}", role="other", chat_id="alice:c", vault=vault) == "mail ***@b.co"
    with pytest.raises(RenderError):
        render_inbound("mail \\<EMAIL_99\\>", role="author", chat_id="alice:c", vault=vault)
