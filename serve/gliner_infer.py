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


class WindowedGLiNER:
    """Run GLiNER over overlapping token windows so long prompts are not truncated."""

    def __init__(self, model, tokenizer, max_length: int = 512) -> None:
        self.model = model
        self.tokenizer = tokenizer
        self.max_length = max(64, int(max_length))
        self.budget = max(32, self.max_length - 64)
        self.overlap = self.budget // 4

    def predict_entities(
        self,
        text: str,
        labels,
        flat_ner: bool = True,
        threshold: float = 0.5,
        multi_label: bool = False,
        return_class_probs: bool = False,
        *,
        return_vectors: bool = False,
        return_label_vectors: bool = False,
        **kwargs,
    ):
        options = dict(
            flat_ner=flat_ner,
            threshold=threshold,
            multi_label=multi_label,
            return_class_probs=return_class_probs,
            return_vectors=return_vectors,
            return_label_vectors=return_label_vectors,
            **kwargs,
        )
        if not isinstance(text, str) or not text:
            return self.model.predict_entities(text, labels, **options)
        encoded = self.tokenizer(
            text,
            add_special_tokens=False,
            return_offsets_mapping=True,
        )
        offsets = encoded["offset_mapping"]
        if len(offsets) <= self.budget:
            return self.model.predict_entities(text, labels, **options)
        out = []
        seen: set[tuple[str, int, int]] = set()
        token_start = 0
        while token_start < len(offsets):
            token_end = min(token_start + self.budget, len(offsets))
            char_start = int(offsets[token_start][0])
            char_end = int(offsets[token_end - 1][1])
            if char_end > char_start:
                chunk = text[char_start:char_end]
                for entity in self.model.predict_entities(chunk, labels, **options):
                    start = char_start + int(entity["start"])
                    end = char_start + int(entity["end"])
                    if not (0 <= start < end <= len(text)):
                        continue
                    key = (str(entity["label"]), start, end)
                    if key in seen:
                        continue
                    seen.add(key)
                    item = dict(entity)
                    item["start"], item["end"] = start, end
                    item["text"] = text[start:end]
                    out.append(item)
            if token_end >= len(offsets):
                break
            token_start += self.budget - self.overlap
        out.sort(key=lambda item: (item["start"], item["end"], str(item["label"])))
        return out


def load(artifact: Path):
    from gliner import GLiNER
    from transformers import AutoTokenizer

    artifact = Path(artifact)
    if not artifact.is_absolute():
        artifact = Path(__file__).resolve().parents[1] / artifact
    if not artifact.is_file():
        raise FileNotFoundError(f"GLiNER ONNX artifact not found: {artifact}")
    for required in ("gliner_config.json", "tokenizer.json", "tokenizer_config.json"):
        if not (artifact.parent / required).is_file():
            raise FileNotFoundError(
                f"GLiNER artifact missing {required}: {artifact.parent}"
            )
    meta = json.loads((artifact.parent / "export.json").read_text()) \
        if (artifact.parent / "export.json").is_file() else {}
    max_length = int(meta.get("max_length", 512))
    model = GLiNER.from_pretrained(
        str(artifact.parent),
        runtime="onnxruntime",
        onnx_model_file=artifact.name,
        max_length=max_length,
        local_files_only=True,
    )
    tokenizer = AutoTokenizer.from_pretrained(
        str(artifact.parent), local_files_only=True
    )
    return WindowedGLiNER(model, tokenizer, max_length=max_length)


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
