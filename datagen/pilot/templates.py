"""Carrier templates for the v5.1 pilot.

Each renderer composes a realistic 2-8 KB prompt (16-32 KB when ``long``) from
seeded, varied artefacts and inserts the generated value at an exact Unicode
code-point offset. ``render`` returns ``(text, Span)``; ``render_pair`` inserts
two values into one carrier and returns ``(text, (Span, Span))``.

No template contains a disclaimer. Filler is generated per row from the row's
private RNG, never from a fixed example, so a negative cannot teach a literal.
Raw values exist only in the returned text; this module logs and stores none.
"""

from __future__ import annotations

import json
import random
import uuid as _uuid
from datetime import datetime, timedelta, timezone
from typing import Callable, NamedTuple

CARRIERS = ("code", "yaml", "json", "log", "diff", "table", "prose", "env", "hinglish")

SHORT_MIN_KB = 2
SHORT_MAX_KB = 8
LONG_MIN_KB = 16
LONG_MAX_KB = 32

LANGUAGES = ("hinglish", "devanagari")

# Targets stay below the bucket ceiling so that one unit of overshoot cannot
# push a row past 8 KB or 32 KB.
_SHORT_TARGETS = ((2048, 2800), (2800, 3800), (3800, 5000), (5000, 6800))
_LONG_TARGETS = ((16384, 23000), (23000, 30000))

TOKEN_PREFIX = "__PILOT_VALUE_"
_TOKEN_SUFFIX = "_4f7a2c__"


class Span(NamedTuple):
    start: int
    end: int


def size_bucket(size_kb: float) -> str:
    """The pilot length bucket; four short buckets plus the long bucket."""
    if size_kb <= 3:
        return "2-3KB"
    if size_kb <= 4.5:
        return "3-4.5KB"
    if size_kb <= 6:
        return "4.5-6KB"
    if size_kb <= 8:
        return "6-8KB"
    if size_kb < 16:
        return "8-16KB"
    if size_kb <= 32:
        return "16-32KB"
    return "32KB+"


def _token(index: int) -> str:
    return f"{TOKEN_PREFIX}{index}{_TOKEN_SUFFIX}"


_HEX = "0123456789abcdef"
_WORDS = (
    "ledger", "settlement", "payout", "refund", "kyc", "upi", "neft", "imps",
    "wallet", "merchant", "invoice", "recon", "dispute", "chargeback",
    "mandate", "beneficiary", "remitter", "gateway", "webhook", "balance",
    "limit", "risk", "fraud", "audit", "batch", "queue", "retry", "cache",
    "token", "session", "vault", "clearing", "treasury", "onboarding",
)
_STATUS = ("PAID", "PENDING", "SETTLED", "FAILED", "REVERSED", "RETRY")
_LEVELS = ("INFO", "INFO", "INFO", "WARN", "DEBUG")
_SPEAKERS = ("ravi", "priya", "amit", "neha", "sanjay", "pooja", "arjun", "kavita")

_SUBJECTS = (
    "The settlement worker", "The ledger service", "The reconciliation job",
    "The payout queue", "The risk check", "The nightly batch",
    "The webhook consumer", "The dispute worker",
)
_VERBS = ("retried", "skipped", "replayed", "paused", "flagged", "released", "queued", "reversed")
_OBJECTS = (
    "the delayed payout batch", "three merchant refunds", "the failed UPI mandate",
    "a duplicate settlement", "the pending KYC queue", "two chargeback events",
    "the retry backlog", "an out-of-order webhook",
)
_TAILS = (
    "after the timeout budget expired.", "while the primary shard drained.",
    "before the cut-off window closed.", "once the checksum matched.",
    "until the operator acknowledged it.", "as soon as the rate limit reset.",
)

_HINGLISH_LINES = (
    "KYC file kal tak bhej dena, {n} records pending hain.",
    "Payment gateway ne {n} transactions reject kar diye, reason check karo.",
    "Settlement report upload ho gayi hai, {n} entries reconcile karni hain.",
    "UPI mandate expire ho raha hai, customer ko remind kar do.",
    "Refund batch {n} minute mein chalega, ledger sync rakhna.",
    "Merchant onboarding ka pura set verify karke bhej dena.",
    "Aaj ka reconciliation {n} rows ka hai, mismatch mat chhodna.",
    "Webhook retries {n} baar aaye hain, idempotency check karo.",
    "Risk team ne {n} accounts hold kiye hain, details share karo.",
    "Chargeback ka evidence kal shaam tak upload karna hai.",
)
_DEVANAGARI_LINES = (
    "केवाईसी दस्तावेज़ कल तक जमा कर दीजिए।",
    "भुगतान की रिपोर्ट अपलोड हो गई है, {n} प्रविष्टियाँ मिलानी हैं।",
    "रिफंड बैच {n} मिनट में चलेगा, खाता जाँच लीजिए।",
    "ग्राहक का मोबाइल नंबर सत्यापित कर लें।",
    "वेबहुक {n} बार आया है, दोबारा जाँच करें।",
    "जोखिम टीम ने {n} खाते रोके हैं।",
)


def _word(rng: random.Random) -> str:
    return rng.choice(_WORDS)


def _name(rng: random.Random) -> str:
    return f"{_word(rng)}_{_word(rng)}"


def _ident(rng: random.Random, prefix: str) -> str:
    return f"{prefix}_{_word(rng)}_{_word(rng)}_{rng.randint(10, 999)}"


def _hex(rng: random.Random, length: int) -> str:
    value = "".join(rng.choice(_HEX) for _ in range(length))
    return value if value.strip("0") else _hex(rng, length)


def _uuid4(rng: random.Random) -> str:
    return str(_uuid.UUID(int=rng.getrandbits(128), version=4))


def _stamp(rng: random.Random) -> str:
    start = int(datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())
    end = int(datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp())
    return datetime.fromtimestamp(rng.randint(start, end), tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _date(rng: random.Random) -> str:
    start = datetime(2026, 1, 1)
    return (start + timedelta(days=rng.randint(0, 364))).strftime("%Y-%m-%d")


def _clock(rng: random.Random) -> str:
    return f"{rng.randint(8, 21):02d}:{rng.randint(0, 59):02d}"


def _amount(rng: random.Random) -> str:
    return f"{rng.uniform(10, 250000):.2f}"


def _sentence(rng: random.Random) -> str:
    return f"{rng.choice(_SUBJECTS)} {rng.choice(_VERBS)} {rng.choice(_OBJECTS)} {rng.choice(_TAILS)}"


def _title(rng: random.Random) -> str:
    return f"{_word(rng).title()} {rng.choice(('Reconciliation', 'Settlement', 'Payout', 'Risk'))}"


# --- fillers -----------------------------------------------------------------


def _code_unit(rng: random.Random, language: str) -> str:
    fn = _ident(rng, rng.choice(("handle", "build", "parse", "reconcile", "load", "emit", "verify")))
    arg = rng.choice(("record", "payload", "entry", "row", "event"))
    return (
        f"def {fn}({arg}: dict) -> dict:\n"
        f'    """{_sentence(rng)}"""\n'
        f'    ref = {arg}.get("id") or "{_uuid4(rng)}"\n'
        f'    amount = round(float({arg}.get("amount", 0)) * {rng.choice(("1", "0.01", "100", "1.18"))}, 2)\n'
        f'    {arg}["ref"] = f"{{ref}}:{_hex(rng, 6)}"\n'
        f'    {arg}["settled_at"] = "{_stamp(rng)}"\n'
        f'    {arg}["amount"] = amount\n'
        f"    return {arg}\n\n"
    )


def _yaml_unit(rng: random.Random, language: str) -> str:
    return (
        f"  - name: {_name(rng)}\n"
        f"    image: registry.internal/{_word(rng)}:{rng.randint(1, 9)}.{rng.randint(0, 20)}.{rng.randint(0, 9)}\n"
        f"    replicas: {rng.randint(1, 6)}\n"
        "    env:\n"
        f'      LOG_LEVEL: "{rng.choice(("info", "debug", "warn"))}"\n'
        f'      UPSTREAM: "http://{_name(rng)}:8080/{_word(rng)}"\n'
        "    resources:\n"
        f'      cpu: "{rng.choice(("250m", "500m", "1"))}"\n'
        f'      memory: "{rng.choice(("256Mi", "512Mi", "1Gi"))}"\n'
    )


def _json_record(rng: random.Random) -> dict:
    return {
        "id": _uuid4(rng),
        "merchant": _name(rng),
        "amount_inr": _amount(rng),
        "currency": "INR",
        "status": rng.choice(_STATUS),
        "captured_at": _stamp(rng),
    }


def _json_unit(rng: random.Random, language: str) -> str:
    return "    " + json.dumps(_json_record(rng), separators=(",", ":")) + ",\n"


def _log_unit(rng: random.Random, language: str) -> str:
    service = _name(rng)
    trace = _hex(rng, 16)
    return "".join(
        f'{_stamp(rng)} {rng.choice(_LEVELS)} {service} trace={trace} '
        f'msg="{_sentence(rng)}" latency_ms={rng.randint(1, 900)} '
        f'status={rng.choice(("OK", "OK", "RETRY", "FAILED"))}\n'
        for _ in range(5)
    )


def _diff_unit(rng: random.Random, language: str) -> str:
    path = f"config/{_name(rng)}.yaml"
    return (
        f"diff --git a/{path} b/{path}\n"
        f"index {_hex(rng, 7)}..{_hex(rng, 7)} 100644\n"
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        f"@@ -{rng.randint(1, 40)},{rng.randint(3, 9)} +{rng.randint(1, 40)},{rng.randint(4, 10)} @@\n"
        f" service: {_name(rng)}\n"
        f"-  timeout_ms: {rng.choice((100, 250, 500))}\n"
        f"+  timeout_ms: {rng.choice((300, 750, 1000))}\n"
        f"   retries: {rng.randint(1, 5)}\n"
        f"-  endpoint: http://{_name(rng)}:8080/{_word(rng)}\n"
        f"+  endpoint: http://{_name(rng)}:8080/{_word(rng)}\n"
        f"+  batch_size: {rng.randint(50, 5000)}\n"
    )


def _table_unit(rng: random.Random, language: str) -> str:
    rows = "".join(
        f"| {_name(rng)} | {_amount(rng)} | {rng.choice(_STATUS)} | {_stamp(rng)} |\n"
        for _ in range(rng.randint(3, 6))
    )
    return (
        f"### Settlements {_date(rng)}\n\n"
        "| merchant | amount_inr | status | captured_at |\n"
        "|---|---|---|---|\n"
        f"{rows}\n"
    )


def _prose_unit(rng: random.Random, language: str) -> str:
    return f"{_sentence(rng)} {_sentence(rng)} {_sentence(rng)}\n\n"


def _env_unit(rng: random.Random, language: str) -> str:
    key = f"{_word(rng).upper()}_{_word(rng).upper()}"
    return (
        f"# {_word(rng)} settings\n"
        f"{key}={rng.choice((_amount(rng), _uuid4(rng), _hex(rng, 16), _word(rng)))}\n"
        f"{_word(rng).upper()}_ENABLED={rng.choice(('true', 'false'))}\n"
        f"{_word(rng).upper()}_TIMEOUT_MS={rng.choice((100, 250, 500, 1000, 2500))}\n"
    )


def _hinglish_unit(rng: random.Random, language: str) -> str:
    speaker = rng.choice(_SPEAKERS)
    if language == "devanagari" and rng.random() < 0.5:
        line = rng.choice(_DEVANAGARI_LINES).format(n=rng.randint(2, 90))
    else:
        line = rng.choice(_HINGLISH_LINES).format(n=rng.randint(2, 90))
    return f"[{_clock(rng)}] {speaker}: {line}\n"


# --- headers, footers, anchors ----------------------------------------------


def _code_header(rng: random.Random, language: str) -> str:
    return (
        f'"""{_title(rng)} helpers.\n\n'
        "Internal module generated from seeded templates.\n"
        '"""\n'
        "from __future__ import annotations\n\n"
        "import json\n"
        "from decimal import Decimal\n\n"
        f'SERVICE = "{_name(rng)}"\n'
        f'ENDPOINT = "https://{_name(rng)}.example.invalid/v1/{_word(rng)}"\n'
        f"BATCH_SIZE = {rng.randint(50, 5000)}\n\n"
    )


def _yaml_header(rng: random.Random, language: str) -> str:
    return (
        "apiVersion: v1\n"
        "kind: ServiceCatalog\n"
        "metadata:\n"
        f"  name: {_name(rng)}\n"
        "  namespace: payments\n"
        "  annotations:\n"
        f'    revision: "{_hex(rng, 12)}"\n'
        f'    owner: "{_word(rng)}-platform"\n'
        "services:\n"
    )


def _json_header(rng: random.Random, language: str) -> str:
    meta = {
        "request_id": _uuid4(rng),
        "generated_at": _stamp(rng),
        "page": rng.randint(1, 9),
        "page_size": rng.randint(20, 200),
    }
    return (
        "{\n"
        f'  "meta": {json.dumps(meta, separators=(",", ":"))},\n'
        '  "records": [\n'
    )


def _json_footer(rng: random.Random, language: str) -> str:
    return '    {"id": "end", "status": "ok"}\n  ]\n}\n'


def _log_header(rng: random.Random, language: str) -> str:
    return f"# host {_name(rng)} journal, {_date(rng)}\n"


def _diff_header(rng: random.Random, language: str) -> str:
    return f"# review bundle {_ident(rng, 'bundle')}\n"


def _table_header(rng: random.Random, language: str) -> str:
    return f"# {_title(rng)}: weekly operations report\n\n"


def _table_footer(rng: random.Random, language: str) -> str:
    return "\n_End of report._\n"


def _prose_header(rng: random.Random, language: str) -> str:
    return (
        f"# {_title(rng)}: incident review\n\n"
        f"Prepared by {_name(rng)} on {_date(rng)}. Distribution: internal.\n\n"
    )


def _prose_footer(rng: random.Random, language: str) -> str:
    return f"\n_End of note. Ref {_hex(rng, 8)}._\n"


def _env_header(rng: random.Random, language: str) -> str:
    return (
        f"# {_name(rng)} runtime configuration\n"
        f"# revision {_hex(rng, 10)}\n"
        f"APP_ENV={rng.choice(('staging', 'production', 'preprod'))}\n"
        "REGION=ap-south-1\n"
        f"LOG_LEVEL={rng.choice(('info', 'warn', 'debug'))}\n"
    )


def _hinglish_header(rng: random.Random, language: str) -> str:
    if language == "devanagari":
        return (
            f"[{_clock(rng)}] {rng.choice(_SPEAKERS)}: नमस्ते, आज का काम शुरू करते हैं।\n"
        )
    return f"[{_clock(rng)}] {rng.choice(_SPEAKERS)}: Namaste, {_word(rng)} team se bol raha hoon.\n"


def _code_anchor(rng: random.Random, field: str | None, token: str, multiline: bool, language: str) -> str:
    key = field or "value"
    fn = _ident(rng, "load")
    return (
        f"def {fn}(record: dict) -> dict:\n"
        f'    """{_sentence(rng)}"""\n'
        f'    record["{key}"] = "{token}"\n'
        f'    record["trace_id"] = "{_uuid4(rng)}"\n'
        "    return record\n\n"
    )


def _yaml_anchor(rng: random.Random, field: str | None, token: str, multiline: bool, language: str) -> str:
    key = field or "value"
    return (
        f"  - name: {_name(rng)}\n"
        f"    image: registry.internal/{_word(rng)}:{rng.randint(1, 9)}.{rng.randint(0, 9)}\n"
        "    env:\n"
        f'      {key}: "{token}"\n'
        f"    replicas: {rng.randint(1, 4)}\n"
    )


def _json_anchor(rng: random.Random, field: str | None, token: str, multiline: bool, language: str) -> str:
    record = {
        "id": _uuid4(rng),
        field or "value": token,
        "status": rng.choice(_STATUS),
        "amount_inr": _amount(rng),
    }
    return "    " + json.dumps(record, separators=(",", ":")) + ",\n"


def _log_anchor(rng: random.Random, field: str | None, token: str, multiline: bool, language: str) -> str:
    return (
        f'{_stamp(rng)} {rng.choice(_LEVELS)} {_name(rng)} '
        f'{field or "value"}="{token}" trace={_hex(rng, 16)} status=OK\n'
    )


def _diff_anchor(rng: random.Random, field: str | None, token: str, multiline: bool, language: str) -> str:
    path = f"config/{_name(rng)}.yaml"
    return (
        f"diff --git a/{path} b/{path}\n"
        f"index {_hex(rng, 7)}..{_hex(rng, 7)} 100644\n"
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        f"@@ -{rng.randint(1, 20)},6 +{rng.randint(1, 20)},7 @@\n"
        f" service: {_name(rng)}\n"
        f"-  timeout_ms: {rng.choice((100, 250, 500))}\n"
        f"+  timeout_ms: {rng.choice((300, 750, 1000))}\n"
        f'+  {field or "value"}: "{token}"\n'
        f"   retries: {rng.randint(1, 5)}\n"
    )


def _table_anchor(rng: random.Random, field: str | None, token: str, multiline: bool, language: str) -> str:
    return (
        "### Record extract\n\n"
        "| field | value |\n"
        "|---|---|\n"
        f'| {field or "value"} | "{token}" |\n\n'
    )


def _prose_anchor(rng: random.Random, field: str | None, token: str, multiline: bool, language: str) -> str:
    if multiline or field is None:
        return (
            f"{_sentence(rng)} The note quoted the material exactly:\n\n"
            f"{token}\n\n"
            f"{_sentence(rng)}\n\n"
        )
    return (
        f'{_sentence(rng)} The record lists {(field or "value").replace("_", " ")} '
        f'as "{token}". {_sentence(rng)}\n\n'
    )


def _env_anchor(rng: random.Random, field: str | None, token: str, multiline: bool, language: str) -> str:
    if multiline or field is None:
        return f"{token}\n"
    return f"{field.upper()}={token}\n"


def _hinglish_anchor(rng: random.Random, field: str | None, token: str, multiline: bool, language: str) -> str:
    speaker = rng.choice(_SPEAKERS)
    if language == "devanagari":
        return f"[{_clock(rng)}] {speaker}: {field or 'detail'} {token} है, कृपया जाँच कर लें।\n"
    return f"[{_clock(rng)}] {speaker}: {field or 'detail'} {token} hai, check kar lena.\n"


_HEADERS: dict[str, Callable[[random.Random, str], str]] = {
    "code": _code_header,
    "yaml": _yaml_header,
    "json": _json_header,
    "log": _log_header,
    "diff": _diff_header,
    "table": _table_header,
    "prose": _prose_header,
    "env": _env_header,
    "hinglish": _hinglish_header,
}
_FOOTERS: dict[str, Callable[[random.Random, str], str]] = {
    "code": lambda rng, language: "\n# end of module\n",
    "yaml": lambda rng, language: "",
    "json": _json_footer,
    "log": lambda rng, language: "",
    "diff": lambda rng, language: "",
    "table": _table_footer,
    "prose": _prose_footer,
    "env": lambda rng, language: "",
    "hinglish": lambda rng, language: "",
}
_UNITS: dict[str, Callable[[random.Random, str], str]] = {
    "code": _code_unit,
    "yaml": _yaml_unit,
    "json": _json_unit,
    "log": _log_unit,
    "diff": _diff_unit,
    "table": _table_unit,
    "prose": _prose_unit,
    "env": _env_unit,
    "hinglish": _hinglish_unit,
}
_ANCHORS: dict[str, Callable[..., str]] = {
    "code": _code_anchor,
    "yaml": _yaml_anchor,
    "json": _json_anchor,
    "log": _log_anchor,
    "diff": _diff_anchor,
    "table": _table_anchor,
    "prose": _prose_anchor,
    "env": _env_anchor,
    "hinglish": _hinglish_anchor,
}


def _target(rng: random.Random, long: bool, bucket: int) -> int:
    if long:
        low, high = _LONG_TARGETS[bucket % len(_LONG_TARGETS)]
    else:
        low, high = _SHORT_TARGETS[bucket % len(_SHORT_TARGETS)]
    return rng.randint(low, high)


def _build(
    carrier: str,
    rng: random.Random,
    target: int,
    anchor: str,
    language: str,
) -> str:
    if carrier not in CARRIERS:
        raise ValueError(f"unknown carrier: {carrier!r}")
    header = _HEADERS[carrier](rng, language)
    footer = _FOOTERS[carrier](rng, language)
    unit = _UNITS[carrier]
    parts = [header]
    size = len(header.encode("utf-8"))
    cut = int(target * rng.uniform(0.25, 0.6))
    inserted = False
    while size < target:
        if not inserted and size >= cut:
            parts.append(anchor)
            size += len(anchor.encode("utf-8"))
            inserted = True
            continue
        chunk = unit(rng, language)
        if not chunk:
            raise ValueError(f"{carrier}: filler unit is empty")
        parts.append(chunk)
        size += len(chunk.encode("utf-8"))
    if not inserted:
        parts.append(anchor)
    parts.append(footer)
    return "".join(parts)


def render_many(
    carrier: str,
    values: list[tuple[str | None, str]],
    rng: random.Random,
    *,
    long: bool = False,
    bucket: int = 0,
    language: str = "hinglish",
    target: int | None = None,
) -> tuple[str, list[Span]]:
    """Insert values into one carrier; return the text and one Span per value.

    Spans are code-point offsets into the returned text, in the same order as
    ``values``.
    """
    if not values:
        raise ValueError("values must not be empty")
    if language not in LANGUAGES:
        raise ValueError(f"language must be one of {LANGUAGES!r}")
    anchor = "".join(
        _ANCHORS[carrier](rng, field, _token(index), "\n" in value, language)
        for index, (field, value) in enumerate(values)
    )
    text = _build(carrier, rng, target or _target(rng, long, bucket), anchor, language)

    spans: list[Span] = []
    for index, (_, value) in enumerate(values):
        token = _token(index)
        if text.count(token) != 1:
            raise ValueError(f"{carrier}: token {index} does not occur exactly once")
        start = text.index(token)
        text = text[:start] + value + text[start + len(token) :]
        spans.append(Span(start, start + len(value)))
    if any(_token(index) in text for index in range(len(values))):
        raise ValueError(f"{carrier}: an uninserted token remains")
    for (_, value), span in zip(values, spans):
        if text[span.start : span.end] != value:
            raise ValueError(f"{carrier}: span does not match the inserted value")
    return text, spans


def render(
    carrier: str,
    value: str,
    rng: random.Random,
    *,
    field: str | None = "value",
    long: bool = False,
    bucket: int = 0,
    language: str = "hinglish",
    target: int | None = None,
) -> tuple[str, Span]:
    """Insert one value into a carrier; return ``(text, span)``."""
    text, spans = render_many(
        carrier,
        [(field, value)],
        rng,
        long=long,
        bucket=bucket,
        language=language,
        target=target,
    )
    return text, spans[0]


def render_pair(
    carrier: str,
    first: str,
    second: str,
    rng: random.Random,
    *,
    first_field: str | None,
    second_field: str | None,
    long: bool = False,
    bucket: int = 0,
    language: str = "hinglish",
    target: int | None = None,
) -> tuple[str, tuple[Span, Span]]:
    """Insert a negative and its matched positive into the same carrier."""
    text, spans = render_many(
        carrier,
        [(first_field, first), (second_field, second)],
        rng,
        long=long,
        bucket=bucket,
        language=language,
        target=target,
    )
    return text, (spans[0], spans[1])
