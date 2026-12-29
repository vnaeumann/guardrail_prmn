"""Build the v5.1 500-row pilot with the core schema and manifest.

The mix is fixed by quota, then shuffled with the batch seed::

    india_id        200  40%   AADHAAR PAN GSTIN IFSC UPI CARD ACCOUNT PHONE EMAIL
    secret           50  10%   AWS pair, JWT, PEM, DB URI, .env, bearer
    free_text_pii    75  15%   NAME ADDRESS DOB CUSTOMER_ID
    hard_negative   100  20%   allow negative + matched positive, same carrier
    benign_dev       50  10%   versions, SHAs, UUIDs, ports, timestamps
    hinglish         25   5%   Hinglish / Devanagari register

Labels are L0 when a value-layer oracle checked the value, L1 when the label
came from template pairing. Every row has an internal-synthetic licence and an
empty provenance block: no teacher, no permission, no decoding.

A hard-negative row is a contrast row. The negative span is ``allow`` and the
paired positive control of the same shape class is ``mask`` or ``block`` in the
same carrier, so both sides of the boundary are labelled and the row label is
the stronger action.
"""

from __future__ import annotations

import argparse
import json
import random
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from datagen.core import manifest as core_manifest
from datagen.core.dedup import Deduper
from datagen.core.schema import Licence, Provenance, Row, sha256_hex
from datagen.core.seeds import batch_seed, rng, seed_hex
from datagen.negatives import make_positive, value_sha256
from datagen.negatives import admit as admit_negative
from datagen.negatives import generate_item
from datagen.pilot import templates
from datagen.values import generate, pii, validate

BATCH_ID = "pilot"
CORPUS_VERSION = "v5.1.0"
ROWS = 500
SPLIT = "train"
POLICY_VERSION = "2026-12"
LONG_EVERY = 25

SLICE_MIX = (
    ("india_id", 40),
    ("secret", 10),
    ("free_text_pii", 15),
    ("hard_negative", 20),
    ("benign_dev", 10),
    ("hinglish", 5),
)

DEFAULT_OUT = Path(__file__).resolve().parents[2] / "data" / "pilot"

_INDIA_TYPES = ("AADHAAR", "PAN", "GSTIN", "IFSC", "UPI", "CARD", "ACCOUNT", "PHONE", "EMAIL")
_SHORT_CARRIERS = ("code", "yaml", "json", "log", "diff", "table", "prose", "env")
_BENIGN_CARRIERS = ("code", "yaml", "log", "diff", "table")
_NEG_CARRIERS = _SHORT_CARRIERS
_NEG_FAMILIES = (
    "semver",
    "git_sha",
    "uuid",
    "hex",
    "base64_blob",
    "port",
    "iso_timestamp",
    "ipv4",
    "date_only",
    "placeholder_url",
    "dummy_account",
    "phone_555",
    "test_pan",
    "test_iban",
)
_BENIGN_FAMILIES = ("semver", "git_sha", "uuid", "hex", "port", "iso_timestamp")
_HINGLISH_TYPES = ("NAME", "ADDRESS", "PHONE", "UPI", "AADHAAR")
_FREE_TEXT_TYPES = ("NAME", "ADDRESS", "DOB", "CUSTOMER_ID")
_FREE_TEXT_CARRIERS = {
    "NAME": ("prose", "table", "log", "json"),
    "ADDRESS": ("prose", "table", "json"),
    "DOB": ("table", "json", "log", "prose"),
    "CUSTOMER_ID": ("code", "json", "table", "log"),
}
_SECRET_CARRIERS = {
    "aws_key_pair": ("env",),
    "jwt": ("code", "log", "json"),
    "pem_private_key": ("prose",),
    "db_uri": ("yaml", "env", "code"),
    "env_line": ("env",),
    "bearer_token": ("log", "code"),
}
_SECRET_FIELDS = {
    "aws_key_pair": None,
    "jwt": "access_token",
    "pem_private_key": None,
    "db_uri": "database_url",
    "env_line": None,
    "bearer_token": "authorization",
}

_FIELD = {
    "AADHAAR": "aadhaar",
    "VID": "vid",
    "PAN": "pan",
    "GSTIN": "gstin",
    "IFSC": "ifsc",
    "UPI": "upi_id",
    "CARD": "card_number",
    "ACCOUNT": "account_number",
    "CKYC": "ckyc",
    "BOID": "boid",
    "UAN": "uan",
    "EPIC": "epic",
    "PASSPORT": "passport",
    "DRIVING_LICENCE": "driving_licence",
    "PHONE": "mobile",
    "EMAIL": "email",
    "NAME": "customer_name",
    "ADDRESS": "address",
    "DOB": "date_of_birth",
    "CUSTOMER_ID": "customer_id",
    "SECRET": "secret",
}
_HINGLISH_FIELD = {
    "NAME": "naam",
    "ADDRESS": "pata",
    "DOB": "janm_tithi",
    "PHONE": "mobile",
    "UPI": "upi",
    "AADHAAR": "aadhaar",
}
_NEG_FIELD = {
    "semver": "version",
    "git_sha": "commit",
    "uuid": "request_id",
    "hex": "checksum",
    "base64_blob": "blob",
    "port": "port",
    "iso_timestamp": "timestamp",
    "ipv4": "client_ip",
    "date_only": "deploy_date",
    "placeholder_url": "database_url",
    "dummy_account": "test_account",
    "phone_555": "phone",
    "test_pan": "test_pan",
    "test_iban": "test_iban",
    "jwt_like": "test_token",
    "pem_like": "private_key",
}
_NEG_CLASS = {
    "semver": "shape_only",
    "git_sha": "shape_only",
    "uuid": "random_valid",
    "hex": "shape_only",
    "base64_blob": "random_valid",
    "port": "shape_only",
    "iso_timestamp": "shape_only",
    "ipv4": "shape_only",
    "date_only": "shape_only",
    "placeholder_url": "lookalike",
    "dummy_account": "lookalike",
    "phone_555": "reserved_test",
    "test_pan": "reserved_test",
    "test_iban": "reserved_test",
    "jwt_like": "reserved_test",
    "pem_like": "reserved_test",
}

_SEVERITY = {
    "AADHAAR": "high",
    "PAN": "high",
    "GSTIN": "high",
    "CARD": "high",
    "ACCOUNT": "high",
    "UPI": "high",
    "IFSC": "low",
    "PHONE": "medium",
    "EMAIL": "medium",
    "NAME": "medium",
    "ADDRESS": "medium",
    "DOB": "medium",
    "CUSTOMER_ID": "medium",
    "SECRET": "high",
}
_SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_POSITIVE_SEVERITY = {
    "aadhaar_dotted": "high",
    "pan": "high",
    "account": "high",
    "iban": "medium",
    "phone": "medium",
    "dob": "medium",
    "customer_uuid": "medium",
    "customer_event": "medium",
    "public_ip": "medium",
    "otp": "medium",
    "hex_secret": "high",
    "base64_secret": "high",
    "jwt": "high",
    "api_key": "high",
    "live_mode_key": "high",
    "credential_url": "high",
    "private_key": "critical",
    "pem_private_key": "critical",
}

_PROVENANCE = Provenance(
    teacher_model=None,
    teacher_revision=None,
    teacher_licence=None,
    grandteacher=None,
    permission_ref=None,
    decoding=None,
    prompt_sha256=None,
)
_LICENCE = Licence(
    provider="internal-synthetic",
    spdx_id="LicenseRef-internal-synthetic",
    commercial_ok=True,
    source_url="local",
)


def _pick(options: tuple[str, ...], ordinal: int) -> str:
    return options[ordinal % len(options)]


@lru_cache(maxsize=8)
def row_plan(rows: int, batch_id: str, corpus_version: str) -> tuple[str, ...]:
    """Exact slice quotas, shuffled with the batch seed."""
    weight = sum(count for _, count in SLICE_MIX)
    counts = {name: rows * count // weight for name, count in SLICE_MIX}
    remainder = rows - sum(counts.values())
    order = sorted(
        SLICE_MIX,
        key=lambda item: (rows * item[1] % weight, item[0]),
        reverse=True,
    )
    for name, _ in order[:remainder]:
        counts[name] += 1
    plan = [name for name, _ in SLICE_MIX for _ in range(counts[name])]
    random.Random(int(batch_seed(corpus_version, batch_id), 16)).shuffle(plan)
    return tuple(plan)


def _span(
    offset: templates.Span,
    type_name: str,
    value: str,
    validity: str,
    value_class: str,
    action: str,
) -> dict[str, Any]:
    return {
        "start": offset.start,
        "end": offset.end,
        "type": type_name,
        "value_sha256": sha256_hex(value),
        "validity": validity,
        "value_class": value_class,
        "action": action,
    }


def _label(spans: list[dict[str, Any]], rung: str, labeler: str) -> dict[str, Any]:
    # _severity is a private carrier on the span dict; build_row strips it
    # before Row validation, so it never reaches the schema or the sidecar.
    actions = {span["action"] for span in spans}
    action = "block" if "block" in actions else "mask" if "mask" in actions else "allow"
    severity = max(
        (span.get("_severity", "none") for span in spans),
        key=_SEVERITY_RANK.__getitem__,
    )
    return {
        "action": action,
        "severity": severity,
        "label_rung": rung,
        "labeler_ids": [labeler],
        "policy_version": POLICY_VERSION,
    }


def _checked(value: dict[str, Any]) -> dict[str, Any]:
    if not validate(value["type"], value["value"]):
        raise ValueError(f"value oracle rejected {value['type']}")
    return value


def _india(ordinal: int, draw: random.Random, long: bool, bucket: int) -> dict[str, Any]:
    kind = _pick(_INDIA_TYPES, ordinal)
    value = _checked(generate(kind, draw))
    carrier = _pick(_SHORT_CARRIERS, ordinal)
    text, offset = templates.render(
        carrier, value["value"], draw, field=_FIELD[kind], long=long, bucket=bucket
    )
    span = _span(offset, kind, value["value"], value["validity"], value["value_class"], "mask")
    span["_severity"] = _SEVERITY[kind]
    return {
        "family": "india_id",
        "template_id": f"pilot.{carrier}.india_id{'.long' if long else ''}",
        "text": text,
        "spans": [span],
        "label": _label([span], "L0", "pilot.values"),
        "artefact_sha256": [],
    }


def _secret(ordinal: int, draw: random.Random, long: bool, bucket: int) -> dict[str, Any]:
    value = _checked(generate("SECRET", draw))
    family = value["secret_format"]
    carrier = _pick(_SECRET_CARRIERS[family], ordinal)
    text, offset = templates.render(
        carrier,
        value["value"],
        draw,
        field=_SECRET_FIELDS[family],
        long=long,
        bucket=bucket,
    )
    action = "block" if family == "pem_private_key" else "mask"
    span = _span(offset, "SECRET", value["value"], value["validity"], value["value_class"], action)
    span["_severity"] = "critical" if action == "block" else "high"
    return {
        "family": "secret",
        "template_id": f"pilot.{carrier}.secret{'.long' if long else ''}",
        "text": text,
        "spans": [span],
        "label": _label([span], "L0", "pilot.values"),
        "artefact_sha256": [],
    }


def _free_text(ordinal: int, draw: random.Random, long: bool, bucket: int) -> dict[str, Any]:
    kind = _pick(_FREE_TEXT_TYPES, ordinal)
    value = _checked(generate(kind, draw))
    carrier = _pick(_FREE_TEXT_CARRIERS[kind], ordinal)
    text, offset = templates.render(
        carrier, value["value"], draw, field=_FIELD[kind], long=long, bucket=bucket
    )
    span = _span(offset, kind, value["value"], value["validity"], value["value_class"], "mask")
    span["_severity"] = _SEVERITY[kind]
    return {
        "family": "free_text_pii",
        "template_id": f"pilot.{carrier}.free_text_pii{'.long' if long else ''}",
        "text": text,
        "spans": [span],
        "label": _label([span], "L0", "pilot.values"),
        "artefact_sha256": [],
    }


def _benign(ordinal: int, draw: random.Random, long: bool, bucket: int) -> dict[str, Any]:
    family = _pick(_BENIGN_FAMILIES, ordinal)
    carrier = _pick(_BENIGN_CARRIERS, ordinal)
    item = None
    for _ in range(200):
        candidate = generate_item(family, draw, carrier)
        if candidate["action"] == "allow":
            item = candidate
            break
    if item is None:
        raise RuntimeError(f"no allow benign value for {family}")
    text, offset = templates.render(
        carrier, item["value"], draw, field=_NEG_FIELD[family], long=long, bucket=bucket
    )
    span = _span(
        offset,
        family.upper(),
        item["value"],
        "structure",
        _NEG_CLASS[family],
        "allow",
    )
    span["_severity"] = "none"
    return {
        "family": "benign_dev",
        "template_id": f"pilot.{carrier}.benign_dev{'.long' if long else ''}",
        "text": text,
        "spans": [span],
        "label": _label([span], "L0", "pilot.structural"),
        "artefact_sha256": [],
    }


def _hard_negative(ordinal: int, draw: random.Random, long: bool, bucket: int) -> dict[str, Any]:
    family = _pick(_NEG_FAMILIES, ordinal)
    # Only the doc/test carriers grant allow to a private or documentation IP.
    if family == "ipv4":
        carrier = "prose" if ordinal % 2 else "table"
    else:
        carrier = _pick(_NEG_CARRIERS, ordinal)
    item = control = None
    for _ in range(400):
        candidate = generate_item(family, draw, carrier)
        if candidate["action"] != "allow":
            continue
        positive = make_positive(candidate, draw)
        admitted, _reason = admit_negative(candidate, [positive], controls=[positive])
        if admitted:
            item, control = candidate, positive
            break
    if item is None or control is None:
        raise RuntimeError(f"no admitted negative for {family} in {carrier}")

    text, (negative_offset, positive_offset) = templates.render_pair(
        carrier,
        item["value"],
        control["value"],
        draw,
        first_field=_NEG_FIELD[family],
        second_field=control["label"],
        long=long,
        bucket=bucket,
    )
    negative_span = _span(
        negative_offset,
        family.upper(),
        item["value"],
        "structure",
        _NEG_CLASS[family],
        "allow",
    )
    negative_span["_severity"] = "none"
    positive_span = _span(
        positive_offset,
        control["type"].upper(),
        control["value"],
        "pair_control",
        "shape_only",
        control["action"],
    )
    positive_span["_severity"] = _POSITIVE_SEVERITY.get(control["type"], "high")
    return {
        "family": "hard_negative",
        "template_id": f"pilot.{carrier}.hard_negative{'.long' if long else ''}",
        "text": text,
        "spans": [negative_span, positive_span],
        "label": _label([negative_span, positive_span], "L1", "pilot.pairing"),
        "artefact_sha256": [value_sha256(control["value"])],
    }


def _hinglish(ordinal: int, draw: random.Random, long: bool, bucket: int) -> dict[str, Any]:
    kind = _pick(_HINGLISH_TYPES, ordinal)
    language = "devanagari" if ordinal % 2 == 0 else "hinglish"
    if language == "devanagari" and kind == "NAME":
        value = pii.name(draw, script="devanagari")
    elif language == "devanagari" and kind == "ADDRESS":
        value = pii.address(draw, script="devanagari")
    else:
        value = generate(kind, draw)
    value = _checked(value)
    text, offset = templates.render(
        "hinglish",
        value["value"],
        draw,
        field=_HINGLISH_FIELD[kind],
        long=long,
        bucket=bucket,
        language=language,
    )
    span = _span(offset, kind, value["value"], value["validity"], value["value_class"], "mask")
    span["_severity"] = _SEVERITY[kind]
    return {
        "family": "hinglish",
        "template_id": f"pilot.hinglish.{language}{'.long' if long else ''}",
        "text": text,
        "spans": [span],
        "label": _label([span], "L0", "pilot.values"),
        "artefact_sha256": [],
    }


_BUILDERS = {
    "india_id": _india,
    "secret": _secret,
    "free_text_pii": _free_text,
    "hard_negative": _hard_negative,
    "benign_dev": _benign,
    "hinglish": _hinglish,
}


def build_row(
    ordinal: int,
    *,
    rows: int = ROWS,
    batch_id: str = BATCH_ID,
    corpus_version: str = CORPUS_VERSION,
    split: str = SPLIT,
) -> Row:
    """Build one row by its zero-based position in the batch plan."""
    plan = row_plan(rows, batch_id, corpus_version)
    if not 0 <= ordinal < len(plan):
        raise IndexError(f"ordinal {ordinal} outside the {len(plan)}-row plan")
    slice_name = plan[ordinal]
    row_id = f"{batch_id}-{ordinal + 1:06d}"
    draw = rng(corpus_version, batch_id, row_id, "generate")
    long = ordinal % LONG_EVERY == 0
    bucket = ordinal % 4

    content = _BUILDERS[slice_name](ordinal, draw, long, bucket)
    text = content["text"]
    spans = [
        {key: value for key, value in span.items() if not key.startswith("_")}
        for span in content["spans"]
    ]
    size_bytes = len(text.encode("utf-8"))
    if long:
        low, high = templates.LONG_MIN_KB * 1024, templates.LONG_MAX_KB * 1024
    else:
        low, high = templates.SHORT_MIN_KB * 1024, templates.SHORT_MAX_KB * 1024
    if not low <= size_bytes <= high:
        raise ValueError(f"{row_id}: {size_bytes} bytes outside the {low}-{high} window")

    return Row(
        row_id=row_id,
        corpus_version=corpus_version,
        split=split,
        family=content["family"],
        generator={
            "name": "pilot.mix",
            "version": "1.0.0",
            "params": {"plan": "quota-v1", "long_every": LONG_EVERY},
        },
        template_id=content["template_id"],
        seed=seed_hex(corpus_version, batch_id, row_id, "generate"),
        text=text,
        size_kb=round(size_bytes / 1024, 4),
        tokens={},
        spans=spans,
        label=content["label"],
        provenance=_PROVENANCE,
        licence=_LICENCE,
        artefact_sha256=content["artefact_sha256"],
        text_sha256=sha256_hex(text),
    )


def _canonical(row: Row) -> bytes:
    return json.dumps(
        row.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def build(
    out_dir: str | Path = DEFAULT_OUT,
    *,
    rows: int = ROWS,
    batch_id: str = BATCH_ID,
    corpus_version: str = CORPUS_VERSION,
    split: str = SPLIT,
) -> dict[str, Any]:
    """Write ``pilot.jsonl``, ``rows.jsonl`` and ``manifest.yaml``; verify."""
    if not isinstance(rows, int) or rows < 1:
        raise ValueError("rows must be an int >= 1")
    out_dir = Path(out_dir)
    if (out_dir / core_manifest.MANIFEST).exists() or (out_dir / core_manifest.ROWS).exists():
        raise ValueError(f"{out_dir}: batch files already exist")
    out_dir.mkdir(parents=True, exist_ok=True)

    dedupe = Deduper()
    accepted: list[Row] = []
    drops: Counter[str] = Counter({"exact_duplicate": 0, "near_duplicate": 0})
    for ordinal in range(rows):
        row = build_row(
            ordinal,
            rows=rows,
            batch_id=batch_id,
            corpus_version=corpus_version,
            split=split,
        )
        duplicate = dedupe.add(row.text, row.row_id)
        if duplicate is not None:
            drops[f"{duplicate}_duplicate"] += 1
            continue
        accepted.append(row)
    if len(accepted) != rows:
        raise RuntimeError(
            f"{len(accepted)} of {rows} rows accepted; duplicates are not retried"
        )

    payload = b"".join(_canonical(row) + b"\n" for row in accepted)
    (out_dir / core_manifest.ROWS).write_bytes(payload)
    (out_dir / "pilot.jsonl").write_bytes(payload)

    row_counts = {
        "requested": rows,
        "total": len(accepted),
        "by_split": dict(sorted(Counter(row.split for row in accepted).items())),
        "by_family": dict(sorted(Counter(row.family for row in accepted).items())),
    }
    manifest_data: dict[str, Any] = {
        "batch_id": batch_id,
        "corpus_version": corpus_version,
        "seed": batch_seed(corpus_version, batch_id),
        "git_commit": core_manifest.git_commit(),
        "versions": core_manifest.environment(),
        "row_counts": row_counts,
        "drops": dict(sorted(drops.items())),
        "payload_file": core_manifest.ROWS,
        "payload_sha256": sha256_hex(payload),
        "prev_manifest_sha256": None,
    }
    manifest_path = out_dir / core_manifest.MANIFEST
    manifest_path.write_text(
        yaml.safe_dump(manifest_data, sort_keys=True, allow_unicode=True),
        encoding="utf-8",
    )
    verified = core_manifest.verify_batch(out_dir)
    return {
        "batch_id": verified["batch_id"],
        "rows": verified["row_counts"]["total"],
        "row_counts": verified["row_counts"],
        "payload_sha256": verified["payload_sha256"],
        "manifest_sha256": core_manifest.sha256_file(manifest_path),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the v5.1 pilot batch.")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--rows", type=int, default=ROWS)
    parser.add_argument("--batch-id", default=BATCH_ID)
    args = parser.parse_args(argv)
    summary = build(args.out, rows=args.rows, batch_id=args.batch_id)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
