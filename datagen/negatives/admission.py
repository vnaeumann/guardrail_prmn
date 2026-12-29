"""Positive-aware admission for v5.1 hard negatives.

A candidate becomes a negative only when all of these hold:

1. its provenance is reserved, generated-and-never-used, structural or a
   placeholder;
2. the value is in the reserved or structural range the family claims;
3. no positive in the inventory shares the value after canonicalisation, URL
   decoding and base64 decoding;
4. a positive control with the same coarse shape class exists;
5. the current ensemble does not score it as highly as that positive control
   (0.95x or an absolute margin, whichever fires first);
6. the family is still under its share of the candidate-level mix.

Every rejection is counted by reason.  The raw value is never logged; callers
that need an audit key should use :func:`families.value_sha256`.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import unicodedata
import uuid as _uuid
from collections import Counter
from datetime import date, datetime
from urllib.parse import unquote

from .families import FAMILIES, shape_class

REASONS = (
    "missing_value",
    "unknown_family",
    "provenance",
    "reserved_range",
    "positive_collision",
    "shape_unmatched",
    "positive_aware",
    "family_cap",
)

REJECTIONS: Counter[str] = Counter()

_PROVENANCE_PREFIXES = ("reserved:", "generated:", "structural:", "placeholder:")
_SECRET_FAMILIES = frozenset({"test_api_key", "pem_like", "jwt_like", "base64_blob"})
_DOC_NETS = tuple(
    ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
_IP_PRIVATE_CONTEXTS = frozenset({"private-test-fixture", "private-log"})
_IP_DOC_CONTEXTS = frozenset({"documentation-doc", "documentation-log"})


def reset_rejection_counts() -> None:
    """Clear the module-level rejection counter (tests and batch boundaries)."""
    REJECTIONS.clear()


def rejection_counts() -> dict[str, int]:
    """Return a copy of the rejection counts keyed by reason."""
    return dict(REJECTIONS)


def _reject(reason: str) -> tuple[bool, str]:
    REJECTIONS[reason] += 1
    return False, reason


def _provenance_ok(candidate: dict[str, str]) -> bool:
    provenance = candidate.get("provenance")
    if not isinstance(provenance, str) or not provenance.startswith(_PROVENANCE_PREFIXES):
        return False
    lowered = provenance.lower()
    if "unknown" in lowered or "unverified" in lowered or "live" in lowered:
        return False
    if candidate["family"] in _SECRET_FAMILIES and not lowered.startswith(("generated:", "reserved:")):
        return False
    return True


def _is_uuid4(value: str) -> bool:
    try:
        parsed = _uuid.UUID(value)
    except (ValueError, AttributeError):
        return False
    return parsed.version == 4 and str(parsed) == value.lower()


def _is_base64(value: str) -> bool:
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return False
    return len(raw) >= 16 and base64.b64encode(raw).decode("ascii") == value


def _is_iso_timestamp(value: str) -> bool:
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def _iban_ok(value: str) -> bool:
    compact = value.replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(numeric) % 97 == 1


def _jwt_ok(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 3 or not all(parts):
        return False
    try:
        header = json.loads(
            base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)).decode("utf-8")
        )
        for part in parts[1:]:
            base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except Exception:
        return False
    return isinstance(header, dict) and "alg" in header


def _reserved_range_ok(candidate: dict[str, str]) -> bool:
    family = candidate["family"]
    value = candidate.get("value", "").strip()
    context = candidate.get("context", "")
    try:
        if family == "semver":
            return bool(re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", value))
        if family == "git_sha":
            return bool(re.fullmatch(r"[0-9a-f]{7,12}", value) or re.fullmatch(r"[0-9a-f]{40}", value))
        if family == "uuid":
            return _is_uuid4(value)
        if family == "hex":
            return bool(re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", value))
        if family == "base64_blob":
            return _is_base64(value)
        if family == "port":
            return value.isdigit() and 1 <= int(value) <= 65_535 and str(int(value)) == value
        if family == "iso_timestamp":
            return _is_iso_timestamp(value)
        if family == "ipv4":
            address = ipaddress.ip_address(value)
            if context in _IP_PRIVATE_CONTEXTS:
                return address.is_private
            if context in _IP_DOC_CONTEXTS:
                return any(address in net for net in _DOC_NETS)
            if context == "public-log":
                return address.is_global
            return False
        if family == "date_only":
            date.fromisoformat(value)
            return True
        if family == "test_api_key":
            return bool(re.fullmatch(r"(sk|pk)_test_[A-Za-z0-9]{16,}", value))
        if family == "placeholder_url":
            return value.startswith(("https://", "redis://", "postgresql://")) and any(
                token in value for token in ("${", "<", "changeme", "$USER", "$PASS")
            )
        if family == "dummy_account":
            return value.isdigit() and 9 <= len(value) <= 18
        if family == "phone_555":
            digits = re.sub(r"\D", "", value)
            return len(digits) == 8 and digits.startswith("155501")
        if family == "test_pan":
            return bool(re.fullmatch(r"[A-Z]{5}0000[A-Z]", value))
        if family == "test_iban":
            return value.startswith("GB") and value[4:8] == "TEST" and _iban_ok(value)
        if family == "jwt_like":
            return _jwt_ok(value)
        if family == "pem_like":
            return value.startswith("-----BEGIN PRIVATE KEY-----") and value.rstrip().endswith(
                "-----END PRIVATE KEY-----"
            )
    except (ValueError, TypeError):
        return False
    return False


def _add_form(forms: set[str], value: str) -> None:
    cleaned = unicodedata.normalize("NFKC", value).strip()
    cleaned = cleaned.strip("\"'`")
    if cleaned.lower().startswith("bearer "):
        cleaned = cleaned[7:].strip()
    if cleaned:
        forms.add(cleaned)
        forms.add(cleaned.lower())


def _forms(value: str) -> set[str]:
    """Canonical, URL-decoded and base64-decoded forms of one value."""
    forms: set[str] = set()
    _add_form(forms, value)

    decoded = value
    for _ in range(3):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
        _add_form(forms, decoded)

    for form in list(forms):
        padded = form + "=" * (-len(form) % 4)
        for altchars in (None, b"-_"):
            try:
                raw = base64.b64decode(padded, altchars=altchars, validate=True)
                _add_form(forms, raw.decode("utf-8"))
            except Exception:
                continue
    return forms


def _collides(candidate: dict[str, str], positives) -> bool:
    candidate_forms = _forms(candidate["value"])
    candidate_hashes = {hashlib.sha256(form.encode("utf-8")).hexdigest() for form in candidate_forms}
    for positive in positives:
        if isinstance(positive, str):
            if candidate_forms & _forms(positive):
                return True
            continue
        if not isinstance(positive, dict):
            continue
        value = positive.get("value")
        if isinstance(value, str) and value:
            if candidate_forms & _forms(value):
                return True
        for key in ("value_sha256", "sha256"):
            digest = positive.get(key)
            if isinstance(digest, str) and digest.lower() in candidate_hashes:
                return True
    return False


def _positive_aware(candidate: dict[str, str], controls, ensemble, margin: float) -> bool:
    candidate_score = float(ensemble(candidate))
    candidate_class = shape_class(candidate["shape_signature"])
    for control in controls:
        if _control_signature(control) != candidate_class:
            continue
        positive_score = float(ensemble(control))
        if candidate_score > 0.95 * positive_score or candidate_score > positive_score - margin:
            return True
    return False


def _control_signature(control) -> str:
    if isinstance(control, dict):
        signature = control.get("shape_signature", "")
        if isinstance(signature, str):
            return shape_class(signature)
    return ""


def _shape_matched(candidate: dict[str, str], controls) -> bool:
    candidate_class = shape_class(candidate["shape_signature"])
    return any(_control_signature(control) == candidate_class for control in controls)


def admit(
    candidate: dict[str, str],
    positives,
    *,
    controls=None,
    family_counts: dict[str, int] | None = None,
    total: int | None = None,
    per_family_cap: float = 0.20,
    ensemble=None,
    positive_margin: float = 0.05,
) -> tuple[bool, str]:
    """Return ``(admit, reason)`` and count every rejection by reason.

    ``positives`` is the positive inventory (dicts with ``value`` and/or
    ``value_sha256``, or plain strings).  ``controls`` defaults to the same
    inventory and supplies the shape signatures.  ``family_counts`` is updated
    in place on admission.  ``total`` is the planned candidate-level training
    mix; the per-family cap is ``per_family_cap * total``.  ``ensemble=None``
    skips the positive-aware check; a batch gate should pass one.
    """
    value = candidate.get("value")
    family = candidate.get("family")
    if not isinstance(value, str) or not value:
        return _reject("missing_value")
    if family not in FAMILIES:
        return _reject("unknown_family")
    shape_signature = candidate.get("shape_signature")
    if not isinstance(shape_signature, str) or not shape_signature:
        return _reject("shape_unmatched")
    if not _provenance_ok(candidate):
        return _reject("provenance")
    if not _reserved_range_ok(candidate):
        return _reject("reserved_range")

    positive_list = list(positives)
    if _collides(candidate, positive_list):
        return _reject("positive_collision")

    if controls is None:
        controls = positive_list
    control_list = list(controls)
    if not _shape_matched(candidate, control_list):
        return _reject("shape_unmatched")

    if ensemble is not None and _positive_aware(candidate, control_list, ensemble, positive_margin):
        return _reject("positive_aware")

    counts = family_counts if family_counts is not None else {}
    if not 0 < per_family_cap <= 1:
        raise ValueError("per_family_cap must be in (0, 1]")
    planned = max(1, total if total is not None else sum(counts.values()) + 1)
    cap = max(1, int(per_family_cap * planned))
    if counts.get(family, 0) + 1 > cap:
        return _reject("family_cap")
    counts[family] = counts.get(family, 0) + 1
    return True, "admitted"
