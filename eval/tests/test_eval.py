"""Fixtures run on offsets and types only; no raw values appear in this file."""
import json

import pytest

from eval.actions import evaluate_actions
from eval.match import (
    Span,
    canonical_type,
    load_taxonomy,
    match_spans,
    require_types,
)
from eval.score import EVAL_VERSION, build_records, score_rows

TAX = load_taxonomy()
EXPECTED_TYPES = {
    "AADHAAR", "VID", "PAN", "GSTIN", "IFSC", "UPI", "CARD", "ACCOUNT",
    "CKYC", "BOID", "UAN", "EPIC", "PASSPORT", "DRIVING_LICENCE", "NAME",
    "ADDRESS", "DOB", "PHONE", "EMAIL", "CUSTOMER_ID", "IP", "SECRET",
    "MEDICAL_RECORD_NUMBER", "EMPLOYEE_ID", "SALARY", "LOAN_REFERENCE",
    "CREDIT_SCORE", "SSN", "NATIONAL_ID", "PII", "OTHER",
}


def S(kind: str, start: int, end: int) -> Span:
    return Span(kind, start, end)


# Four gold spans, four predictions chosen to separate the four matchers.
GOLD = [
    S("EMAIL", 10, 20),   # exact match
    S("PHONE", 30, 40),   # pred starts one byte late
    S("PERSON", 50, 60),  # pred has exact boundaries but the wrong type
    S("SECRET", 70, 80),  # never predicted
]
PRED = [
    S("EMAIL", 10, 20),
    S("PHONE", 31, 40),
    S("ADDRESS", 50, 60),
    S("PERSON", 52, 58),
]


def test_eval_version_matches_taxonomy_minor():
    assert EVAL_VERSION == TAX["taxonomy_version"].removeprefix("v")


@pytest.mark.parametrize(
    "matcher,precision,recall,f1,tp_p,tp_r",
    [
        ("strict", 0.25, 0.25, 0.25, 1, 1),
        ("exact", 0.5, 0.5, 0.5, 2, 2),
        ("partial", 0.75, 0.75, 0.75, 3, 3),
        ("containment", 1.0, 0.5, 0.666667, 4, 2),
    ],
)
def test_four_matchers_known_prf(matcher, precision, recall, f1, tp_p, tp_r):
    result = match_spans(GOLD, PRED, matcher)
    assert result["precision"] == pytest.approx(precision)
    assert result["recall"] == pytest.approx(recall)
    assert result["f1"] == pytest.approx(f1)
    assert result["tp_p"] == tp_p
    assert result["tp_r"] == tp_r
    assert result["gold"] == 4
    assert result["pred"] == 4


def test_exact_boundary_rate_among_recalled_spans():
    # strict and exact recall only exact-boundary pairs; partial recalls the
    # one-byte-late phone and the short person prediction, while containment
    # recall needs the gold inside the prediction, which only the equal spans do.
    assert match_spans(GOLD, PRED, "strict")["exact_boundary_rate"] == 1.0
    assert match_spans(GOLD, PRED, "exact")["exact_boundary_rate"] == 1.0
    assert match_spans(GOLD, PRED, "partial")["exact_boundary_rate"] == pytest.approx(
        1 / 3
    )
    assert match_spans(GOLD, PRED, "containment")["exact_boundary_rate"] == 1.0


def test_empty_predictions():
    result = match_spans(GOLD[:2], [], "strict")
    assert result["pred"] == 0
    assert result["precision"] is None
    assert result["recall"] == 0.0
    assert result["f1"] is None
    assert result["precision_ci"] == [None, None]

    rows = [
        {
            "id": "r-empty",
            "gold": GOLD[:2],
            "pred": [],
            "bucket": "le_2k",
            "slice": "fixture",
            "cluster": "c1",
        }
    ]
    scored = score_rows(rows, TAX, bootstrap=50, seed=1)
    assert scored["spans"]["strict"]["micro"]["f1"] is None
    assert scored["spans"]["strict"]["macro"]["f1"] == 0.0
    assert scored["counts"]["pred_spans"] == 0
    assert scored["bootstrap"]["ci95"] is None  # one cluster cannot be resampled
    json.dumps(scored)  # must stay JSON-serialisable


def test_repeated_span_and_duplicate_prediction():
    gold = [S("EMAIL", 100, 110), S("EMAIL", 200, 210)]

    # The same surface at two offsets is two entities; both can be matched.
    both = match_spans(
        gold,
        [S("EMAIL", 100, 110), S("EMAIL", 200, 210)],
        "strict",
    )
    assert (both["precision"], both["recall"], both["f1"]) == (1.0, 1.0, 1.0)

    # A byte-identical duplicate prediction inside one document is one finding,
    # not free precision. The same offsets in another document are not merged.
    row = {
        "id": "r-dup",
        "gold": gold,
        "pred": [S("EMAIL", 100, 110), S("EMAIL", 100, 110)],
        "bucket": "le_2k",
        "slice": "fixture",
        "cluster": "c1",
    }
    scored = score_rows([row], TAX, bootstrap=0)
    strict = scored["spans"]["strict"]["micro"]
    assert strict["pred"] == 1
    assert strict["tp_p"] == 1
    assert strict["precision"] == 1.0
    assert strict["recall"] == 0.5
    assert strict["f1"] == pytest.approx(2 / 3)
    assert scored["counts"]["duplicate_pred_spans"] == 1


def test_action_confusion_leak_and_overblock():
    gold = ["block", "mask", "allow", "allow", "allow", "block"]
    pred = ["allow", "mask", "block", "mask", "allow", "timeout"]
    result = evaluate_actions(gold, pred, groups={"bucket": ["b"] * 6})

    assert result["n"] == 6
    assert result["matrix"] == {
        "allow": {"allow": 1, "mask": 1, "block": 1},
        "mask": {"allow": 0, "mask": 1, "block": 0},
        "block": {"allow": 1, "mask": 0, "block": 1},
    }
    assert result["leak"]["count"] == 1
    assert result["leak"]["rate"] == pytest.approx(1 / 3)
    assert result["over_block"]["count"] == 1
    assert result["over_block"]["rate"] == pytest.approx(1 / 3)
    assert result["over_mask"]["count"] == 1
    assert result["over_mask"]["rate"] == pytest.approx(1 / 3)
    assert result["indeterminate"]["count"] == 1
    assert result["indeterminate"]["by_gold"]["block"]["timeout"] == 1
    assert result["indeterminate"]["scored_as_block"] is True
    assert result["by_group"]["bucket"]["b"]["n"] == 6
    # Wilson intervals are attached to every rate.
    assert result["over_block"]["ci95"][0] is not None


def test_aadhaar_predicted_as_pan_is_typed_error_and_exact_match():
    rows = [
        {
            "id": "r-aadhaar-as-pan",
            "gold": [S("AADHAAR", 10, 20)],
            "pred": [S("PAN", 10, 20)],
            "bucket": "le_2k",
            "slice": "fixture",
            "cluster": "c1",
        }
    ]
    scored = score_rows(rows, TAX, bootstrap=0)

    strict = scored["spans"]["strict"]["micro"]
    assert strict["tp_p"] == 0
    assert strict["tp_r"] == 0
    assert strict["precision"] == 0.0
    assert strict["recall"] == 0.0
    assert strict["f1"] is None

    exact = scored["spans"]["exact"]["micro"]
    assert exact["tp_p"] == 1
    assert exact["tp_r"] == 1
    assert (exact["precision"], exact["recall"], exact["f1"]) == (1.0, 1.0, 1.0)

    by_type = scored["spans"]["strict"]["by_type"]
    assert by_type["AADHAAR"]["recall"] == 0.0
    assert by_type["PAN"]["precision"] == 0.0


def test_taxonomy_is_frozen_and_maps_every_inventory():
    assert set(TAX["canonical_types"]) == EXPECTED_TYPES
    assert canonical_type("private_person", TAX) == "NAME"
    assert canonical_type("account_number", TAX) == "ACCOUNT"
    assert canonical_type("private_date", TAX) == "DOB"
    assert canonical_type("private_url", TAX) == "OTHER"
    assert canonical_type("AADHAAR", TAX) == "AADHAAR"
    assert canonical_type("PAN", TAX) == "PAN"
    assert canonical_type("CARD", TAX) == "CARD"
    assert canonical_type("ACCOUNT", TAX) == "ACCOUNT"
    assert canonical_type("secret", TAX) == "SECRET"
    assert canonical_type("SALARY", TAX) == "SALARY"
    assert canonical_type("CREDIT_SCORE", TAX) == "CREDIT_SCORE"
    assert canonical_type("MEDICAL_RECORD_NUMBER", TAX) == "MEDICAL_RECORD_NUMBER"
    assert canonical_type("EMPLOYEE_ID", TAX) == "EMPLOYEE_ID"
    assert canonical_type("LOAN_REFERENCE", TAX) == "LOAN_REFERENCE"
    assert canonical_type("INJECTION", TAX) == "OTHER"
    assert canonical_type("NOT_A_LABEL", TAX) == "OTHER"
    # OPF keys can carry ": value"; only the label part is taxonomy input.
    assert canonical_type("account_number: synthetic-placeholder", TAX) == "ACCOUNT"
    assert len(TAX["sha256"]) == 64
    assert load_taxonomy()["sha256"] == TAX["sha256"]


def test_require_types_helper():
    assert require_types(TAX, ["AADHAAR", "PAN", "ACCOUNT", "CARD"]) is None
    with pytest.raises(ValueError, match="missing"):
        require_types(TAX, ["AADHAAR", "NOT_A_TYPE"])
    # A canonical type with no label mapping is dead and must fail too.
    with pytest.raises(ValueError, match="unreachable"):
        require_types({**TAX, "_map": {}}, ["AADHAAR"])


def test_offsets_are_document_local():
    # Identical offsets in different documents are different entities. A gold
    # span in one row must never be matched to a prediction in another row.
    rows = [
        {
            "id": "r-gold",
            "gold": [S("EMAIL", 10, 20)],
            "pred": [],
            "bucket": "le_2k",
            "slice": "fixture",
            "cluster": "c1",
        },
        {
            "id": "r-pred",
            "gold": [],
            "pred": [S("EMAIL", 10, 20)],
            "bucket": "le_2k",
            "slice": "fixture",
            "cluster": "c2",
        },
    ]
    scored = score_rows(rows, TAX, bootstrap=0)
    for matcher in ("strict", "exact", "partial", "containment"):
        micro = scored["spans"][matcher]["micro"]
        assert micro["tp_p"] == 0
        assert micro["tp_r"] == 0
    assert scored["counts"]["gold_spans"] == 1
    assert scored["counts"]["pred_spans"] == 1


def test_opf_prediction_shape_loads():
    text = "x" * 40
    gold = [
        {
            "text": text,
            "spans": {"private_email": [[10, 20]]},
            "info": {"id": "r-opf", "slice": "fixture"},
        }
    ]
    pred = [
        {
            "example_id": "r-opf",
            "text": text,
            "predicted_spans": {"private_email: placeholder": [[10, 20]]},
        }
    ]
    records, meta, errors = build_records(gold, pred, TAX)
    assert meta["join"] == "positional"
    assert errors["text_mismatch"]["count"] == 0
    assert len(records) == 1
    assert records[0]["gold"][0].type == "EMAIL"
    assert records[0]["pred"][0].type == "EMAIL"

    scored = score_rows(records, TAX, bootstrap=0)
    strict = scored["spans"]["strict"]["micro"]
    assert (strict["tp_p"], strict["precision"], strict["recall"]) == (1, 1.0, 1.0)


def test_out_of_bounds_span_is_invalid_not_scored():
    text = "x" * 40
    gold = [{"id": "r-oob", "text": text, "spans": {"EMAIL": [[10, 20]]}}]
    pred = [
        {
            "id": "r-oob",
            "text": text,
            "predicted_spans": {"EMAIL": [[10, 400]]},
        }
    ]
    records, _, _ = build_records(gold, pred, TAX)
    assert records[0]["invalid_pred"] == 1
    assert records[0]["pred"] == []

    scored = score_rows(records, TAX, bootstrap=0)
    assert scored["counts"]["invalid_pred_spans"] == 1
    assert scored["spans"]["strict"]["micro"]["pred"] == 0


def test_json_output_round_trip(tmp_path):
    rows = [
        {
            "id": "r1",
            "gold": [S("EMAIL", 10, 20)],
            "pred": [S("EMAIL", 10, 20)],
            "bucket": "le_2k",
            "slice": "s1",
            "cluster": "c1",
            "action_gold": "mask",
            "action_pred": "mask",
        },
        {
            "id": "r2",
            "gold": [S("PHONE", 30, 40)],
            "pred": [],
            "bucket": "le_2k",
            "slice": "s2",
            "cluster": "c2",
            "action_gold": "block",
            "action_pred": "allow",
        },
    ]
    output = score_rows(rows, TAX, bootstrap=200, seed=7)

    path = tmp_path / "score.json"
    path.write_text(json.dumps(output), encoding="utf-8")
    loaded = json.loads(path.read_text(encoding="utf-8"))

    assert loaded["taxonomy"]["sha256"] == output["taxonomy"]["sha256"]
    assert loaded["taxonomy"]["version"] == TAX["taxonomy_version"]
    assert loaded["counts"]["rows"] == 2
    assert loaded["spans"]["strict"]["micro"]["tp_p"] == 1
    assert loaded["spans"]["strict"]["micro"]["f1"] == pytest.approx(2 / 3)
    assert loaded["spans"]["strict"]["by_bucket"]["le_2k"]["rows"] == 2
    assert loaded["actions"]["leak"]["count"] == 1
    assert loaded["actions"]["leak"]["rate"] == 0.5
    assert loaded["bootstrap"]["seed"] == 7
    assert loaded["bootstrap"]["clusters"] == 2
    assert loaded["bootstrap"]["ci95"] is not None


def test_v51_4_runtime_alias_inventory_and_sensitivity():
    assert TAX["taxonomy_version"] == "v5.1.4"
    expected = {
        "PII": "PII",
        "SSN": "SSN",
        "SSN_NUMBER": "SSN",
        "NATIONAL_ID": "NATIONAL_ID",
        "NATIONAL_ID_NUMBER": "NATIONAL_ID",
        "DATE_OF_BIRTH": "DOB",
        "PHONE_NUMBER": "PHONE",
        "ACCOUNT_NUMBER": "ACCOUNT",
        "CARD_NUMBER": "CARD",
        "DL": "DRIVING_LICENCE",
        "API_KEY": "SECRET",
        "CLOUD_KEY": "SECRET",
        "ACCESS_KEY": "SECRET",
        "PRIVATE_KEY": "SECRET",
        "PEM": "SECRET",
        "JWT": "SECRET",
        "TOKEN": "SECRET",
        "PASSWORD": "SECRET",
        "PASSWD": "SECRET",
        "CREDENTIAL": "SECRET",
        "CREDENTIALS": "SECRET",
        "DB_URI": "SECRET",
        "DATABASE_URL": "SECRET",
        "CONNECTION_STRING": "SECRET",
        "ENV": "SECRET",
        "ENV_FILE": "SECRET",
        "CLIENT_SECRET": "SECRET",
        "SIGNING_KEY": "SECRET",
        "IP_ADDRESS": "IP",
    }
    for alias, target in expected.items():
        assert canonical_type(alias, TAX) == target, alias
    for kind in ("PII", "SSN", "NATIONAL_ID"):
        assert TAX["sensitivity"][kind] == "direct_identifier"


def test_out_of_bounds_span_dropped_even_when_text_is_missing_or_empty():
    gold = [{"id": "r-oob-empty", "spans": {"EMAIL": [[0, 5]]}}]
    pred = [{"id": "r-oob-empty", "predicted_spans": {"EMAIL": [[0, 5]]}}]
    records, _meta, _errors = build_records(gold, pred, TAX)
    assert records[0]["gold"] == []
    assert records[0]["pred"] == []
    assert records[0]["invalid_gold"] == 1
    assert records[0]["invalid_pred"] == 1
    scored = score_rows(records, TAX, bootstrap=0)
    assert scored["spans"]["strict"]["micro"]["tp_p"] == 0
    assert scored["spans"]["strict"]["micro"]["gold"] == 0
    assert scored["spans"]["strict"]["micro"]["pred"] == 0


def test_v51_2_variant_mappings():
    assert canonical_type("AADHAAR_DOTTED", TAX) == "AADHAAR"
    assert canonical_type("HEX_SECRET", TAX) == "SECRET"
    assert canonical_type("BASE64_SECRET", TAX) == "SECRET"
    assert canonical_type("OTP", TAX) == "SECRET"
    assert canonical_type("JWT", TAX) == "SECRET"
    assert canonical_type("CREDENTIAL_URL", TAX) == "SECRET"
    assert canonical_type("CUSTOMER_UUID", TAX) == "CUSTOMER_ID"
    assert canonical_type("CUSTOMER_EVENT", TAX) == "CUSTOMER_ID"
    assert canonical_type("IBAN", TAX) == "ACCOUNT"
    assert canonical_type("PUBLIC_IP", TAX) == "IP"
    assert canonical_type("TEST_IBAN", TAX) == "OTHER"
    assert canonical_type("JWT_LIKE", TAX) == "OTHER"


def test_non_ascii_offsets_are_character_offsets_in_composed():
    from eval.composed import compose
    text = "नमस्ते a@b.co दुनिया"
    gold = [{"id": "u1", "text": text, "action": "mask", "spans": [
        {"type": "EMAIL", "start": 7, "end": 13, "action": "mask"}
    ]}]
    pred = [{"id": "u1", "findings": [
        {"type": "EMAIL", "start": 7, "end": 13, "detector": "rule:email"}
    ]}]
    records, _ = compose(gold, [{"findings": {"id:u1": pred[0]["findings"]}, "detected": True}], TAX) if False else (None, None)
    from eval.composed import load_prediction_set
    import json, tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "pred.jsonl"
        p.write_text(json.dumps({"id": "u1", "findings": pred[0]["findings"]}) + "\n", encoding="utf-8")
        records, _ = compose(gold, [load_prediction_set(p)], TAX)
    assert records[0]["pred"][0].start == 7 and records[0]["pred"][0].end == 13


def test_score_action_reads_label_action_and_does_not_positional_align_empty_text():
    from eval.score import _gold_action, build_records
    assert _gold_action({"label": {"action": "mask"}}) == "mask"
    gold = [{"id": "a", "spans": []}, {"id": "b", "spans": []}]
    pred = [{"id": "b", "findings": []}, {"id": "a", "findings": []}]
    records, meta, errors = build_records(gold, pred, TAX)
    assert meta["join"] == "id"
    assert [r["id"] for r in records] == ["a", "b"]


def test_score_bounds_are_character_offsets_on_unicode():
    from eval.score import build_records
    text = "नमस्ते a@b.co दुनिया"
    gold = [{"id": "u", "text": text, "spans": [{"type": "EMAIL", "start": 7, "end": 13}]}]
    pred = [{"id": "u", "text": text, "findings": [{"type": "EMAIL", "start": 7, "end": 13}]}]
    records, _meta, _errors = build_records(gold, pred, TAX)
    assert records[0]["gold"] == [S("EMAIL", 7, 13)]
    assert records[0]["pred"] == [S("EMAIL", 7, 13)]
    assert records[0]["invalid_pred"] == 0
    # end=len(text) in chars is valid even when UTF-8 bytes are longer
    assert records[0]["text_bytes"] > len(text)
