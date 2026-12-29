"""Acceptance tests for the v5.1 hard-negative generator."""

from __future__ import annotations

import base64
import random
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from negatives import (
    CARRIERS,
    FAMILIES,
    REASONS,
    admit,
    generate_many,
    make_positive,
    rejection_counts,
    render_pair,
    reset_rejection_counts,
    shape_matches,
    strip_disclaimers,
    value_sha256,
)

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

REQUIRED_KEYS = ("family", "carrier", "value", "shape_signature", "provenance", "action")


def _one(items, family):
    return next(item for item in items if item["family"] == family)


@pytest.fixture(scope="session")
def generated():
    return generate_many(count_per_family=60, seed=20261213)


@pytest.fixture(scope="session")
def pairs(generated):
    rng = random.Random(99)
    used = {item["value"] for item in generated}
    result = []
    for item in generated:
        pair = render_pair(item, rng, exclude=used)
        used.add(pair.positive["value"])
        result.append(pair)
    return result


def test_generates_at_least_one_thousand_across_all_families(generated):
    assert len(generated) >= 1000
    assert {item["family"] for item in generated} == set(FAMILIES)


def test_values_are_unique_and_varied(generated):
    values = [item["value"] for item in generated]
    assert len(values) == len(set(values))
    for family in FAMILIES:
        family_values = {item["value"] for item in generated if item["family"] == family}
        assert len(family_values) == 60, family


def test_items_have_required_fields(generated):
    for item in generated:
        for key in REQUIRED_KEYS:
            assert key in item, (key, item["family"])
        assert item["family"] in FAMILIES
        assert item["carrier"] in CARRIERS
        assert item["value"]
        assert item["provenance"]
        assert item["context"]
        assert item["action"] in {"allow", "mask", "block"}


def test_all_carriers_are_used(generated):
    assert {item["carrier"] for item in generated} == set(CARRIERS)


def test_required_variants_are_generated(generated):
    git_shapes = {item["shape_signature"] for item in generated if item["family"] == "git_sha"}
    assert "git_sha:long:40" in git_shapes
    assert any(shape.startswith("git_sha:short:") for shape in git_shapes)
    assert {item["shape_signature"] for item in generated if item["family"] == "hex"} == {
        "hex:32",
        "hex:40",
        "hex:64",
    }
    assert {item["shape_signature"] for item in generated if item["family"] == "ipv4"} == {
        "ipv4:public",
        "ipv4:private",
        "ipv4:documentation",
    }
    uuid_contexts = {item["context"] for item in generated if item["family"] == "uuid"}
    assert {"api-key", "authorization-header", "request-id", "trace-id"} <= uuid_contexts
    date_contexts = {item["context"] for item in generated if item["family"] == "date_only"}
    assert {"build-date", "birth-date", "customer-date"} <= date_contexts


def test_yaml_carriers_parse(pairs):
    yaml_pairs = [pair for pair in pairs if pair.carrier == "yaml"]
    assert yaml_pairs
    for pair in yaml_pairs:
        for text in (pair.negative_text, pair.positive_text):
            document = yaml.safe_load(text)
            assert isinstance(document, dict)
            assert "service" in document


def test_every_negative_has_a_paired_positive_in_the_same_carrier(generated, pairs):
    assert len(pairs) == len(generated)
    for item, pair in zip(generated, pairs):
        assert pair.carrier == item["carrier"]
        assert pair.negative == item
        assert pair.positive["value"] != item["value"]
        assert shape_matches(item, pair.positive)
        assert item["value"] in pair.negative_text
        assert pair.positive["value"] in pair.positive_text
        assert pair.positive["action"] in {"mask", "block"}
        assert pair.positive["provenance"].startswith("generated:")
    assert len({pair.positive["value"] for pair in pairs}) == len(pairs)


def test_no_disclaimer_strings(generated, pairs):
    for item in generated:
        blob = " ".join((item["value"], item["provenance"], item["context"])).lower()
        for phrase in DISCLAIMER_STRINGS:
            assert phrase not in blob, value_sha256(item["value"])
    for pair in pairs:
        for text in (pair.negative_text, pair.positive_text):
            lowered = text.lower()
            for phrase in DISCLAIMER_STRINGS:
                assert phrase not in lowered, (pair.carrier, phrase)


def test_policy_actions(generated):
    assert {item["action"] for item in generated} == {"allow", "mask", "block"}
    for item in generated:
        family, context, action = item["family"], item["context"], item["action"]
        if family == "pem_like":
            assert action == "block"
        elif family == "test_api_key":
            assert action == "mask"
        elif family == "uuid" and context in {"api-key", "authorization-header"}:
            assert action == "mask"
        elif family == "ipv4" and context == "public-log":
            assert action == "mask"
        elif family == "ipv4" and context in {"private-test-fixture", "documentation-doc"}:
            assert action == "allow"
        elif family == "ipv4" and context in {"private-log", "documentation-log"}:
            assert action == "mask"
        elif family == "date_only" and context in {"birth-date", "customer-date"}:
            assert action == "mask"
        elif family == "date_only" and context == "build-date":
            assert action == "allow"
        elif family == "iso_timestamp":
            assert action == ("mask" if context == "customer-event" else "allow")
        else:
            assert action == "allow"


def test_strip_disclaimers_removes_the_cue_and_keeps_the_value():
    first = strip_disclaimers("The key is sk_test_demo. It is not a real key and safe to publish.")
    assert "sk_test_demo" in first
    assert "not a real key" not in first.lower()
    assert "safe to publish" not in first.lower()

    second = strip_disclaimers("Account 12345, not a real account.")
    assert "12345" in second
    assert "not a real account" not in second.lower()


def test_admission_rejects_duplicate_of_known_positive(generated):
    item = _one(generated, "uuid")
    duplicate = {
        "value": item["value"],
        "shape_signature": item["shape_signature"],
        "action": "mask",
    }
    reset_rejection_counts()
    admitted, reason = admit(item, [duplicate], controls=[duplicate], total=100)
    assert admitted is False
    assert reason == "positive_collision"
    assert rejection_counts() == {"positive_collision": 1}


def test_admission_matches_hashed_positive_inventory(generated):
    item = _one(generated, "uuid")
    hashed = {
        "value_sha256": value_sha256(item["value"]),
        "shape_signature": item["shape_signature"],
    }
    reset_rejection_counts()
    admitted, reason = admit(item, [hashed], controls=[hashed], total=100)
    assert admitted is False
    assert reason == "positive_collision"


def test_admission_decodes_before_matching_positives():
    plain = "customer@example.com"
    encoded = base64.b64encode(plain.encode()).decode("ascii")
    candidate = {
        "family": "base64_blob",
        "carrier": "code",
        "value": encoded,
        "shape_signature": f"base64:std:{len(encoded)}",
        "provenance": "generated:test-never-used",
        "action": "allow",
        "context": "encoded-blob",
    }
    control = {
        "value": plain,
        "shape_signature": f"base64:std:{len(encoded)}",
    }
    reset_rejection_counts()
    admitted, reason = admit(candidate, [control], controls=[control], total=100)
    assert admitted is False
    assert reason == "positive_collision"

    url = "https://changeme:changeme@db.example.com:5432/app%2Fmain"
    url_control = {"value": url.replace("%2F", "/"), "shape_signature": "url:userinfo"}
    url_candidate = {
        "family": "placeholder_url",
        "carrier": "prose",
        "value": url,
        "shape_signature": "url:userinfo-placeholder",
        "provenance": "placeholder:url-template",
        "action": "allow",
        "context": "placeholder-url",
    }
    reset_rejection_counts()
    admitted, reason = admit(url_candidate, [url_control], controls=[url_control], total=100)
    assert admitted is False
    assert reason == "positive_collision"


def test_admission_admits_true_lookalike_for_every_family(generated):
    rng = random.Random(7)
    negative_values = {item["value"] for item in generated}
    used: set[str] = set()
    for family in FAMILIES:
        item = _one(generated, family)
        positive = make_positive(item, rng, exclude=used | negative_values)
        used.add(positive["value"])
        reset_rejection_counts()
        admitted, reason = admit(item, [positive], controls=[positive], total=100)
        assert admitted is True, (family, reason, value_sha256(item["value"]))
        assert reason == "admitted"
        assert rejection_counts() == {}


def test_admission_rejects_shape_without_matching_positive_control(generated):
    semver_item = _one(generated, "semver")
    uuid_item = _one(generated, "uuid")
    positive = make_positive(
        uuid_item,
        random.Random(3),
        exclude={semver_item["value"], uuid_item["value"]},
    )
    reset_rejection_counts()
    admitted, reason = admit(semver_item, [positive], controls=[positive], total=100)
    assert admitted is False
    assert reason == "shape_unmatched"


def test_admission_rejects_unverified_provenance(generated):
    item = dict(_one(generated, "uuid"))
    item["provenance"] = "unknown:scraped"
    positive = make_positive(item, random.Random(4), exclude={item["value"]})
    reset_rejection_counts()
    admitted, reason = admit(item, [positive], controls=[positive], total=100)
    assert admitted is False
    assert reason == "provenance"


def test_admission_rejects_unreserved_555_number(generated):
    item = dict(_one(generated, "phone_555"))
    rng = random.Random(5)
    item["value"] = f"+1 555 02{rng.randint(0, 99):02d}"
    positive = make_positive(item, rng, exclude={item["value"]})
    reset_rejection_counts()
    admitted, reason = admit(item, [positive], controls=[positive], total=100)
    assert admitted is False
    assert reason == "reserved_range"


def test_admission_positive_aware_filter(generated):
    item = _one(generated, "uuid")
    positive = make_positive(item, random.Random(6), exclude={item["value"]})

    def close(candidate):
        return 0.91 if candidate["value"] == item["value"] else 0.10

    reset_rejection_counts()
    admitted, reason = admit(item, [positive], controls=[positive], total=100, ensemble=close)
    assert admitted is False
    assert reason == "positive_aware"

    def separated(candidate):
        return 0.01 if candidate["value"] == item["value"] else 0.90

    reset_rejection_counts()
    admitted, reason = admit(item, [positive], controls=[positive], total=100, ensemble=separated)
    assert admitted is True
    assert reason == "admitted"


def test_family_cap_is_enforced(generated):
    item = _one(generated, "uuid")
    positive = make_positive(item, random.Random(8), exclude={item["value"]})
    counts = {"uuid": 19}
    reset_rejection_counts()

    admitted, reason = admit(
        item,
        [positive],
        controls=[positive],
        family_counts=counts,
        total=100,
        per_family_cap=0.20,
    )
    assert admitted is True
    assert counts["uuid"] == 20

    admitted, reason = admit(
        item,
        [positive],
        controls=[positive],
        family_counts=counts,
        total=100,
        per_family_cap=0.20,
    )
    assert admitted is False
    assert reason == "family_cap"
    assert counts["uuid"] == 20
    assert rejection_counts() == {"family_cap": 1}


def test_rejections_are_counted_by_reason(generated):
    item = dict(_one(generated, "uuid"))
    item["provenance"] = "unverified:scraped"
    positive = make_positive(item, random.Random(9), exclude={item["value"]})
    reset_rejection_counts()
    admitted, reason = admit(item, [positive], controls=[positive], total=100)
    assert admitted is False and reason == "provenance"
    assert rejection_counts() == {"provenance": 1}

    other = _one(generated, "uuid")
    duplicate = {"value": other["value"], "shape_signature": other["shape_signature"]}
    admitted, reason = admit(other, [duplicate], controls=[duplicate], total=100)
    assert admitted is False and reason == "positive_collision"
    counts = rejection_counts()
    assert sum(counts.values()) == 2
    assert set(counts) <= set(REASONS)
    assert counts["provenance"] == 1
    assert counts["positive_collision"] == 1


def test_generation_is_seeded():
    assert generate_many(2, seed=123) == generate_many(2, seed=123)
    assert generate_many(2, seed=123) != generate_many(2, seed=124)


def test_value_sha256_is_stable_and_opaque():
    digest = value_sha256("example-value")
    assert digest == value_sha256("example-value")
    assert len(digest) == 64
    assert "example-value" not in digest
