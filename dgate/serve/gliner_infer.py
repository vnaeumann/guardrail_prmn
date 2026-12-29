"""M2 inference adapter for the eval harness and the proxy.

`artifact` is the ONNX file. The directory beside it holds the GLiNER config and
tokenizer that the export wrote.
"""

from __future__ import annotations

import json
from pathlib import Path

LABELS = {
    "NAME": "person",
    "ADDRESS": "address",
    "DOB": "date of birth",
    "CUSTOMER_ID": "customer id",
    "SECRET": "secret",
}


def load(artifact: Path):
    from gliner import GLiNER

    artifact = Path(artifact)
    meta = json.loads((artifact.parent / "export.json").read_text()) \
        if (artifact.parent / "export.json").is_file() else {}
    return GLiNER.from_pretrained(
        str(artifact.parent),
        runtime="onnxruntime",
        onnx_model_file=artifact.name,
        max_length=meta.get("max_length", 512),
    )


def predict(rows, artifact: Path):
    model = load(artifact)
    inverse = {label: name for name, label in LABELS.items()}
    out = []
    for row in rows:
        entities = model.predict_entities(row.text, list(LABELS.values()), threshold=0.5)
        findings = []
        for entity in entities:
            name = inverse.get(entity["label"])
            if name is None:
                continue
            findings.append({
                "type": name,
                "start": int(entity["start"]),
                "end": int(entity["end"]),
                "detector": "m2:pii_spans",
                "score": float(entity.get("score", 0.0)),
            })
        out.append({"findings": findings, "heads": {}, "probs": {}})
    return out
