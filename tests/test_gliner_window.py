from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from serve.gliner_infer import WindowedGLiNER  # noqa: E402


class _Tokenizer:
    def __call__(self, text, **kwargs):
        offsets = []
        pos = 0
        for word in text.split(" "):
            offsets.append((pos, pos + len(word)))
            pos += len(word) + 1
        return {"offset_mapping": offsets}


class _Model:
    def __init__(self):
        self.calls = []

    def predict_entities(self, text, labels, **kwargs):
        self.calls.append(text)
        marker = text.find("secret-token")
        if marker < 0:
            return []
        return [{
            "start": marker,
            "end": marker + len("secret-token"),
            "label": "secret",
            "text": "secret-token",
            "score": 0.9,
        }]


def test_windowed_gliner_finds_entities_past_first_window():
    model = _Model()
    wrapper = WindowedGLiNER(model, _Tokenizer(), max_length=64)
    text = " ".join(["word"] * 120) + " secret-token"
    entities = wrapper.predict_entities(text, ["secret"], threshold=0.5)
    assert len(model.calls) > 1
    assert len(entities) == 1
    start = entities[0]["start"]
    assert text[start:entities[0]["end"]] == "secret-token"
