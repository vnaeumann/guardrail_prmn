"""Mobert8 prompt-head adapter: eight heads, prompt-level severity only.

Mobert8 is not a span detector. It scores 512-token windows and exposes calibrated
head probabilities; ``severity()`` maps injection/confidential/safety to a
five-outcome distribution for the residual gate. It never emits spans, so it
cannot replace or widen a rule/GLiNER/SLM finding.

Modes: ``headtail`` (default) fuses the head and tail of a long prompt into one
window and adds one centred middle sample window, so prompts that exceed
``max_len`` use at most two encoder passes while no longer silently dropping
the middle. ``headtail-mid`` is an explicit alias for the same behaviour.
``window`` uses overlapping stride windows to cover every token; it is the
full-coverage option at the cost of extra passes on very long prompts.

    scorer = Mobert8Scorer()
    probs = scorer.score(text)          # {head: [class probabilities]}
    severity = scorer.severity(text)    # {"critical": p, "none": 1-p} or all zero
"""
from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from pathlib import Path

HEADS = (
    "modality",
    "mode",
    "domain",
    "difficulty",
    "safety",
    "needs_real_value",
    "confidential",
    "injection",
)
NUM_LABELS = (3, 9, 7, 3, 2, 2, 2, 2)
DEFAULT_THRESHOLDS = {
    "safety": 0.56,
    "confidential": 0.05,
    "injection": 0.45,
}
DEFAULT_RUN = Path(__file__).resolve().parents[1] / "models/mobert8"


def _threshold_number(value, name: str = "threshold") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number in [0, 1]")
    number = float(value)
    if not math.isfinite(number) or not (0.0 <= number <= 1.0):
        raise ValueError(f"{name} must be a finite number in [0, 1]")
    return number


def validate_threshold_overrides(thresholds) -> dict[str, float]:
    if not isinstance(thresholds, Mapping):
        raise ValueError("thresholds must be a mapping")
    cleaned: dict[str, float] = {}
    for name, value in thresholds.items():
        if not isinstance(name, str) or not name:
            raise ValueError("threshold name must be a non-empty string")
        if name not in HEADS:
            raise ValueError(f"unknown threshold head {name!r}")
        cleaned[name] = _threshold_number(value, f"threshold {name!r}")
    return cleaned


def _temperature_number(value, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"temperature {name!r} must be a finite positive number")
    number = float(value)
    if not math.isfinite(number) or number <= 0.0:
        raise ValueError(f"temperature {name!r} must be a finite positive number")
    return number


def _probability_number(value, head: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"head {head!r} probability must be numeric")
    number = float(value)
    if not math.isfinite(number) or not (0.0 <= number <= 1.0):
        raise ValueError(f"head {head!r} probability must be finite in [0, 1]")
    return number


def validate_probabilities(probs) -> dict[str, list[float]]:
    if not isinstance(probs, Mapping):
        raise ValueError("probabilities must be a mapping")
    cleaned: dict[str, list[float]] = {}
    for head, values in probs.items():
        if not isinstance(head, str) or not head:
            raise ValueError("probability head must be a non-empty string")
        if head not in HEADS:
            raise ValueError(f"unknown Mobert8 head {head!r}")
        if isinstance(values, (str, bytes)) or not isinstance(values, Sequence):
            raise ValueError(f"head {head!r} probabilities must be a sequence")
        expected = NUM_LABELS[HEADS.index(head)]
        if len(values) != expected:
            raise ValueError(
                f"head {head!r} must have {expected} probabilities, got {len(values)}"
            )
        cleaned[head] = [_probability_number(value, head) for value in values]
    return cleaned


def load_export(run_dir: str | Path) -> dict:
    path = Path(run_dir) / "onnx/export.json"
    try:
        export = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: malformed export JSON") from exc
    if not isinstance(export, dict):
        raise ValueError(f"{path}: export must be a JSON object")
    return export


def validate_export(export) -> dict:
    if not isinstance(export, Mapping):
        raise ValueError("Mobert8 export must be a mapping")
    raw_heads = export.get("heads")
    if not isinstance(raw_heads, (list, tuple)) or list(raw_heads) != list(HEADS):
        raise ValueError(
            f"export heads mismatch: expected {list(HEADS)}, got {raw_heads}"
        )
    raw_temperatures = export.get("temperatures")
    if not isinstance(raw_temperatures, Mapping):
        raise ValueError("export temperatures must be a mapping")
    temperatures: dict[str, float] = {}
    for head, value in raw_temperatures.items():
        if not isinstance(head, str) or not head:
            raise ValueError("export temperature head must be a non-empty string")
        if head not in HEADS:
            raise ValueError(f"unknown export temperature head {head!r}")
        temperatures[head] = _temperature_number(value, head)
    missing_temperatures = [head for head in HEADS if head not in temperatures]
    if missing_temperatures:
        raise ValueError(
            "export temperatures missing heads: " + ", ".join(missing_temperatures)
        )
    raw_thresholds = export.get("thresholds")
    if not isinstance(raw_thresholds, Mapping):
        raise ValueError("export thresholds must be a mapping")
    thresholds = {
        **DEFAULT_THRESHOLDS,
        **validate_threshold_overrides(raw_thresholds),
    }
    return {
        "heads": list(raw_heads),
        "temperatures": {head: temperatures[head] for head in HEADS},
        "thresholds": thresholds,
    }


def _prefix_suffix(tokenizer) -> tuple[list[int], list[int]]:
    prefix = (
        [tokenizer.cls_token_id]
        if tokenizer.cls_token_id is not None
        else ([tokenizer.bos_token_id] if tokenizer.bos_token_id is not None else [])
    )
    suffix = (
        [tokenizer.sep_token_id]
        if tokenizer.sep_token_id is not None
        else ([tokenizer.eos_token_id] if tokenizer.eos_token_id is not None else [])
    )
    return prefix, suffix


class Mobert8Scorer:
    """Load the selected Mobert8 encoder and eight heads once, then score prompts."""

    def __init__(
        self,
        run_dir: str | Path = DEFAULT_RUN,
        *,
        mode: str = "headtail",
        device: str = "auto",
        batch: int = 16,
        max_len: int = 512,
        stride: int = 128,
    ) -> None:
        if mode not in ("headtail", "headtail-mid", "window"):
            raise ValueError("mode must be 'headtail', 'headtail-mid' or 'window'")
        if int(max_len) < 32 or not (1 <= int(stride) < int(max_len)):
            raise ValueError("max_len must be >=32 and 0 < stride < max_len")
        if int(batch) <= 0:
            raise ValueError("batch must be positive")
        self.run_dir = Path(run_dir).expanduser()
        if not self.run_dir.is_absolute():
            self.run_dir = Path(__file__).resolve().parents[1] / self.run_dir
        self.mode = mode
        self.batch = max(1, int(batch))
        self.max_len = int(max_len)
        self.stride = max(1, int(stride))
        self.encoder_dir = self.run_dir / "onnx/encoder"
        self.export = load_export(self.run_dir)
        export_config = validate_export(self.export)
        self.heads = export_config["heads"]
        self.temperatures = export_config["temperatures"]
        self.thresholds = export_config["thresholds"]

        import torch
        from torch import nn
        from transformers import AutoModel, AutoTokenizer
        from transformers.utils import logging as hf_logging

        hf_logging.disable_progress_bar()
        self._torch = torch

        if device == "auto":
            device = "cuda" if torch.cuda.is_available() else "cpu"
        self.device = torch.device(device)
        self.tokenizer = AutoTokenizer.from_pretrained(
            self.encoder_dir, local_files_only=True
        )
        # Tokenize whole prompts without the model's 8k warning; windows are
        # cut to max_len below.
        self.tokenizer.model_max_length = 10**9

        self.encoder = AutoModel.from_pretrained(
            self.encoder_dir, local_files_only=True
        ).float()
        self.heads_module = nn.ModuleList(
            nn.Linear(self.encoder.config.hidden_size, n) for n in NUM_LABELS
        )
        state = torch.load(
            self.run_dir / "best/model.pt",
            map_location="cpu",
            weights_only=True,
            mmap=True,
        )
        head_state = {
            key.removeprefix("heads."): value
            for key, value in state.items()
            if key.startswith("heads.")
        }
        self.heads_module.load_state_dict(head_state)
        self.encoder.to(self.device).eval()
        self.heads_module.to(self.device).eval()

    def _sequences(self, text: str) -> list[list[int]]:
        tokenizer = self.tokenizer
        prefix, suffix = _prefix_suffix(tokenizer)
        ids = tokenizer(text, add_special_tokens=False, truncation=False)["input_ids"]
        budget = self.max_len - len(prefix) - len(suffix)
        if self.mode in ("headtail", "headtail-mid"):
            if len(ids) <= budget:
                return [prefix + ids + suffix]
            head = budget // 2
            tail = budget - head
            windows = [
                prefix + ids[:head] + ids[len(ids) - tail:] + suffix]
            # One centred sample window keeps the middle covered at the cost of
            # a second pass for prompts longer than max_len only.
            mid_start = (len(ids) - budget) // 2
            windows.append(
                prefix + ids[mid_start : mid_start + budget] + suffix
            )
            return windows
        if len(ids) <= budget:
            return [prefix + ids + suffix]
        out = []
        start = 0
        while start < len(ids):
            chunk = ids[start:start + budget]
            out.append(prefix + chunk + suffix)
            if start + budget >= len(ids):
                break
            start += self.stride
        return out

    def score(self, text: str) -> dict[str, list[float]]:
        return self.score_many([text])[0]

    def severity(
        self,
        text: str,
        thresholds: dict[str, float] | None = None,
    ) -> dict[str, float]:
        limits = dict(self.thresholds)
        if thresholds is not None:
            limits.update(validate_threshold_overrides(thresholds))
        return mobert8_severity(self.score(text), limits)

    def score_many(self, texts: Sequence[str]) -> list[dict[str, list[float]]]:
        """Return per-row head probabilities; binary heads use max over windows."""
        torch = self._torch
        pending: list[tuple[int, list[int]]] = []
        for index, text in enumerate(texts):
            for ids in self._sequences(text):
                pending.append((index, ids))
        # Sort by length so each batch pads less; map back with the row index.
        pending.sort(key=lambda item: len(item[1]))
        pad_id = self.tokenizer.pad_token_id or 0
        per_row: list[list[list[list[float]]]] = [
            [[] for _ in self.heads] for _ in texts
        ]
        with torch.inference_mode():
            for start in range(0, len(pending), self.batch):
                chunk = pending[start:start + self.batch]
                width = max(len(ids) for _, ids in chunk)
                input_ids = torch.full(
                    (len(chunk), width), pad_id, dtype=torch.long, device=self.device
                )
                mask = torch.zeros(
                    (len(chunk), width), dtype=torch.long, device=self.device
                )
                for row, (_, ids) in enumerate(chunk):
                    input_ids[row, : len(ids)] = torch.tensor(ids, device=self.device)
                    mask[row, : len(ids)] = 1
                pooled = self.encoder(
                    input_ids=input_ids, attention_mask=mask
                ).last_hidden_state[:, 0]
                pooled = pooled.to(self.heads_module[0].weight.dtype)
                logits = [head(pooled) for head in self.heads_module]
                for head_index, head in enumerate(self.heads):
                    probs = torch.softmax(
                        logits[head_index].float() / self.temperatures[head], dim=-1
                    ).cpu().tolist()
                    for row, (owner, _) in enumerate(chunk):
                        per_row[owner][head_index].append(probs[row])
        return [self._aggregate_row(row) for row in per_row]

    def _aggregate_row(self, windows: list[list[list[float]]]) -> dict[str, list[float]]:
        out: dict[str, list[float]] = {}
        for head, values in zip(self.heads, windows):
            if not values:
                out[head] = [0.0] * NUM_LABELS[HEADS.index(head)]
                continue
            if len(values[0]) == 2:
                positive = max(float(value[1]) for value in values)
                out[head] = [1.0 - positive, positive]
            else:
                width = len(values[0])
                out[head] = [
                    sum(float(value[i]) for value in values) / len(values)
                    for i in range(width)
                ]
        return validate_probabilities(out)


def mobert8_severity(
    probs: dict[str, Sequence[float]],
    thresholds: dict[str, float] | None = None,
) -> dict[str, float]:
    """Map the three binary heads to one severity outcome.

    Injection is critical. Confidential or safety are high. Below threshold is
    no signal. This is a gate, not a span label.
    """
    if not isinstance(probs, Mapping):
        raise ValueError("probabilities must be a mapping")
    override = (
        validate_threshold_overrides(thresholds) if thresholds is not None else {}
    )
    limits = {**DEFAULT_THRESHOLDS, **override}
    cleaned = validate_probabilities(probs)
    outcomes = {"none": 1.0, "low": 0.0, "medium": 0.0, "high": 0.0, "critical": 0.0}

    def positive(head: str) -> float:
        values = cleaned.get(head)
        if values is None:
            return 0.0
        return values[1]

    injection = positive("injection")
    confidential = positive("confidential")
    safety = positive("safety")
    if injection >= limits["injection"]:
        outcome, probability = "critical", injection
    elif confidential >= limits["confidential"]:
        outcome, probability = "high", confidential
    elif safety >= limits["safety"]:
        outcome, probability = "high", safety
    else:
        return outcomes
    probability = min(1.0, max(0.0, probability))
    outcomes = {"none": 1.0 - probability, "low": 0.0, "medium": 0.0,
                "high": 0.0, "critical": 0.0}
    outcomes[outcome] = probability
    return outcomes
