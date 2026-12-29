from __future__ import annotations

import base64
import json
import os
import re
from decimal import Decimal
from pathlib import Path
import sys

import pytest

V51 = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(V51))

from serve.audit import AuditLog  # noqa: E402
from serve.cost import decide_switch, RateCard  # noqa: E402
from serve.gateway import Gateway, GatewayConfig, GatewayError, ProviderSpec  # noqa: E402
from serve.lanes import Lane  # noqa: E402
from serve.org_lists import OrgLists  # noqa: E402
from serve.render import render_inbound  # noqa: E402
from serve.rule_extra import scan_variants  # noqa: E402
from serve.signing import (  # noqa: E402
    RequestSignatureError,
    RequestSigner,
    signing_key_from_material,
)
from serve.vault import StableTagVault  # noqa: E402

KEY = base64.urlsafe_b64encode(bytes(range(32))).decode()
EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+\.\w+")


def _scanner(text):
    findings = [
        {"type": "EMAIL", "start": m.start(), "end": m.end(), "detector": "rule:email"}
        for m in EMAIL_RE.finditer(text)
    ]
    if any(ch.isdigit() for ch in text) and "card" in text.lower():
        # Keep generic scanner behavior simple for gateway tests.
        pass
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
        "auth_tokens": {"tok": "alice", "tok-bob": "bob"},
        "org_codenames": ["Project Falcon"],
        "org_customers": ["Acme Bank"],
        "org_hosts": ["*.corp.example"],
        "org_action": "mask",
    }
    data.update(overrides)
    return GatewayConfig.from_mapping(data)


def _gateway(tmp_path, config=None, scanner=None, provider_post=None, vault=None):
    os.environ["DGATE_TEST_KEY"] = "test-secret-key"
    captured = []

    def default_provider(provider, payload, api_key):
        captured.append((provider.name, payload, api_key))
        return {"choices": [{"message": {"role": "assistant", "content": "ok"}}]}

    audit = AuditLog(tmp_path / "audit.jsonl")
    gw = Gateway(
        config or _config(),
        vault or StableTagVault(KEY),
        audit,
        scanner or _scanner,
        provider_post=provider_post or default_provider,
    )
    return gw, captured


def test_cost_decide_switch_exact_decimal_and_warm_cache():
    cheap = ProviderSpec(
        name="cheap", base_url="https://api.cheap.test/v1", model="m",
        lanes=frozenset({Lane.CLEAN}), input_cost=1, output_cost=1,
        cache_read_cost=0.1, cache_write_cost=1.25,
    )
    expensive = ProviderSpec(
        name="expensive", base_url="https://api.expensive.test/v1", model="m",
        lanes=frozenset({Lane.CLEAN}), input_cost=5, output_cost=5,
        cache_read_cost=0.5, cache_write_cost=6.25,
    )
    stay = decide_switch(
        cheap, [cheap, expensive], input_tokens=10_000, output_tokens=0, turns=20
    )
    assert stay is not None and stay.chosen_name == "cheap" and not stay.switched
    switch = decide_switch(
        expensive, [cheap, expensive], input_tokens=10_000, output_tokens=0, turns=20
    )
    assert switch is not None and switch.chosen_name == "cheap" and switch.switched
    assert isinstance(switch.stay_cost, Decimal)
    assert switch.switch_cost < switch.stay_cost
    card = RateCard.from_values(1, 2, 0.1, 1.25)
    assert card.input_per_mtok == Decimal("1")
    with pytest.raises(ValueError):
        decide_switch(cheap, [cheap], input_tokens=-1, output_tokens=0)


def test_gateway_select_provider_cost_aware_only_with_cache_rates():
    cfg = _config()
    assert cfg.select_provider("cloud-b", Lane.CLEAN).name == "cloud-b"
    data = {
        "providers": [
            {"name": "cloud-a", "base_url": "https://api.cloud-a.test/v1",
             "model": "a", "lanes": ["clean"], "input_cost": 1, "output_cost": 1,
             "cache_read_cost": 0.1, "cache_write_cost": 1.25},
            {"name": "cloud-b", "base_url": "https://api.cloud-b.test/v1",
             "model": "b", "lanes": ["clean"], "input_cost": 5, "output_cost": 5,
             "cache_read_cost": 0.5, "cache_write_cost": 6.25},
        ],
        "allowed_cloud_hosts": ["api.cloud-a.test", "api.cloud-b.test"],
        "allowed_local_hosts": [],
        "auth_tokens": {"t": "alice"},
    }
    cfg2 = GatewayConfig.from_mapping(data)
    # Sticky expensive warm-cache provider switches when the cold switch is
    # strictly cheaper over a long horizon.
    assert cfg2.select_provider(
        "cloud-b", Lane.CLEAN, input_tokens=10_000, expected_turns=20
    ).name == "cloud-a"
    with pytest.raises(GatewayError):
        GatewayConfig.from_mapping({**data, "providers": [
            {**data["providers"][0], "cache_read_cost": -1}
        ]})


def test_signing_prepare_verify_tamper_and_history_chain():
    signer = RequestSigner(signing_key_from_material("test-material"))
    payload = {"messages": [{"role": "user", "content": "<EMAIL_1>"}], "model": "m"}
    prepared = signer.prepare(
        payload, chat_id="alice:c", sequence=1, lane="MASK",
        history_digest="0" * 64,
    )
    signer.verify(
        prepared, payload, chat_id="alice:c", sequence=1, lane="MASK",
        history_digest="0" * 64,
    )
    with pytest.raises(RequestSignatureError):
        signer.verify(
            prepared, {**payload, "model": "changed"},
            chat_id="alice:c", sequence=1, lane="MASK",
            history_digest="0" * 64,
        )
    with pytest.raises(RequestSignatureError):
        signer.verify(
            prepared, payload, chat_id="alice:c", sequence=2, lane="MASK",
            history_digest="0" * 64,
        )
    nxt = signer.next_history(prepared)
    assert len(nxt) == 64 and nxt != "0" * 64


def test_gateway_signed_sequence_and_audit_fields(tmp_path):
    gw, captured = _gateway(tmp_path, config=_config(tenant="acme"))
    status, _ = gw.process(
        {"messages": [{"role": "user", "content": "mail a@b.co please"}]},
        "alice", chat_id="c1",
    )
    assert status == 200
    events = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    forward = [e for e in events if e["status"] == "forward"]
    assert len(forward) == 1
    ev = forward[0]
    assert ev["tenant"] == "acme"
    assert ev["values_protected"] == 1
    assert ev["lane_changed"] is True
    assert ev["signed"] is True
    assert ev["request_sequence"] == 1
    assert len(ev["policy_fp"]) == 64
    assert ev["event"] == "routed"
    chat = gw.chats.get("alice", "c1")
    assert chat.sequence == 1
    assert chat.history_digest != "0" * 64
    # Second turn advances sequence and records lane_changed=False because the
    # chat already carries a MASK prefix.
    status2, _ = gw.process(
        {"messages": [
            {"role": "user", "content": "mail a@b.co please"},
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": "mail c@d.co please"},
        ]},
        "alice", chat_id="c1",
    )
    assert status2 == 200
    events = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    last = [e for e in events if e["status"] == "forward"][-1]
    assert last["request_sequence"] == 2
    assert last["lane_changed"] is False
    # No raw values in audit.
    blob = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "a@b.co" not in blob and "c@d.co" not in blob


def test_org_lists_literal_local_hosts_and_admin_update(tmp_path):
    gw, captured = _gateway(tmp_path)
    status, _ = gw.process(
        {"messages": [{"role": "user", "content": "status for Acme Bank on api.corp.example"}]},
        "alice", chat_id="org1",
    )
    assert status == 200
    seen = captured[-1][1]["messages"][-1]["content"]
    assert "<ORG_1>" in seen and "<ORG_HOST_1>" in seen
    assert "Acme Bank" not in seen and "api.corp.example" not in seen
    # Literal rename task routes to local provider and sends the listed name
    # to the on-prem model unmasked, while still masking PII. First mask the
    # same name in the same chat so the vault holds it; literal local must
    # still pass while raw PII stays caught.
    status, _ = gw.process(
        {"messages": [{"role": "user", "content": "status for Project Falcon"}]},
        "alice", chat_id="org2",
    )
    assert status == 200 and "<ORG_1>" in captured[-1][1]["messages"][-1]["content"]
    captured.clear()
    status, _ = gw.process(
        {"messages": [
            {"role": "user", "content": "status for Project Falcon"},
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": "rename Project Falcon to Nova, contact a@b.co"},
        ]},
        "alice", chat_id="org2",
    )
    assert status == 200
    assert captured[-1][0] == "local-1"
    sent = captured[-1][1]["messages"][-1]["content"]
    assert "Project Falcon" in sent and "a@b.co" not in sent
    assert "<EMAIL_1>" in sent
    # Admin list update invalidates cached prefixes and applies to new turns.
    events_before = len((tmp_path / "audit.jsonl").read_text().splitlines())
    gw.update_org_lists(codenames=["Nova Labs"], customers=[], hosts=[])
    assert gw.chats.get("alice", "org2").prefixes == []
    status, _ = gw.process(
        {"messages": [{"role": "user", "content": "status for Project Falcon"}]},
        "alice", chat_id="org3",
    )
    assert status == 200
    assert "Project Falcon" in captured[-1][1]["messages"][-1]["content"]
    status, _ = gw.process(
        {"messages": [{"role": "user", "content": "status for Nova Labs"}]},
        "alice", chat_id="org4",
    )
    assert status == 200
    assert "<ORG_" in captured[-1][1]["messages"][-1]["content"]
    assert len((tmp_path / "audit.jsonl").read_text().splitlines()) > events_before


def test_confirmation_flow_and_audit_events(tmp_path):
    gw, captured = _gateway(
        tmp_path,
        config=_config(confirm_local=True, org_action="local"),
    )
    payload = {"messages": [{"role": "user", "content": "status for Project Falcon"}]}
    status, body = gw.process(payload, "alice", chat_id="conf")
    assert status == 409
    assert body["error"]["code"] == "local_confirmation_required"
    assert not captured
    events = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl").read_text().splitlines()
    ]
    assert any(e["event"] == "confirmation_requested" for e in events)
    status, _ = gw.process(payload, "alice", chat_id="conf", confirm="local")
    assert status == 200
    assert captured[-1][0] == "local-1"
    events = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl").read_text().splitlines()
    ]
    assert any(e["event"] == "user_confirmed" for e in events)
    assert any(e["status"] == "forward" for e in events)


def test_display_gate_origin_prose_code_and_tool_arguments(tmp_path):
    def provider(provider, payload, api_key):
        return {"choices": [{"message": {
            "role": "assistant",
            "content": "Your mail is <EMAIL_1>\n```\nemail = <EMAIL_1>\n```\n",
            "tool_calls": [{
                "id": "call_1", "type": "function",
                "function": {"name": "send", "arguments": '{"to":"<EMAIL_1>"}'},
            }],
        }}]}

    gw, _ = _gateway(
        tmp_path,
        config=_config(display_gate=True),
        provider_post=provider,
    )
    status, body = gw.process(
        {"messages": [
            {"role": "user", "content": "mail a@b.co"},
            {"role": "assistant", "content": None, "tool_calls": [{
                "id": "c1", "type": "function",
                "function": {"name": "send", "arguments": '{"to":"<EMAIL_1>"}'},
            }]},
        ]},
        "alice", chat_id="disp",
    )
    assert status == 200
    text = body["choices"][0]["message"]["content"]
    assert "Your mail is a@b.co" in text
    assert "email = ***@b.co" in text
    args = body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(args) == {"to": "***@b.co"}
    # Other viewer gets partial on prose too.
    status2, body2 = gw.process(
        {"messages": [{"role": "user", "content": "mail a@b.co"}]},
        "alice", chat_id="disp2", partial=True,
    )
    assert status2 == 200
    assert "a@b.co" not in body2["choices"][0]["message"]["content"]
    # Origin set check on the vault entry minted for user alice.
    vault = gw.vault
    tag = "<EMAIL_1>"
    vault_chat = gw._vault_chat_id("alice", "disp")
    assert vault.may_display(vault_chat, tag, "alice", require_origin=True)
    assert not vault.may_display(vault_chat, tag, "bob", require_origin=True)
    assert render_inbound(
        "mail <EMAIL_1>", role="author", chat_id=vault_chat, vault=vault,
        principal="bob", display_gate=True,
    ) == "mail ***@b.co"


def test_pin_detector_secret_and_postal_code_exclusion():
    pin = scan_variants("my PIN is 4321")
    assert any(f.type == "SECRET" and f.detector == "rule:pin_context" for f in pin)
    m_pin = scan_variants("ATM PIN: 1234")
    assert any(f.detector == "rule:pin_context" for f in m_pin)
    postal = scan_variants("PIN code 411001 for the office")
    assert not any(f.detector == "rule:pin_context" for f in postal)
