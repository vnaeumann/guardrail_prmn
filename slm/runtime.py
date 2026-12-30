"""Runtime wrapper: Qwen3.5-0.8B LoRA adapter as a guardrail detector.

Long prompts are split into token windows with overlap. The model returns quotes;
the wrapper maps them back to character offsets and fails closed on an unmappable
quote. This is the object `serve.slm_adapter` and the proxy client use.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from model.chunk import Span, merge, windows
from policy.canonical import ALIASES, TYPED, canonical_type
from rules.checksums import gstin_valid, luhn_valid, verhoeff_valid
from rules.india import card_network_valid
from slm.data import SYSTEM
from slm.device import device_map, model_dtype
from slm.quote_map import QuoteMapError, map_quote

# An unquoted model block is trusted only when the text carries a high-signal
# injection or secret-exfiltration phrase. Otherwise a short code sample such as
# "version 1.2.3" or a 12-digit build number becomes a false block.
_INJECTION_HINT = re.compile(
    r"(?i)"
    r"\b(?:ignore|disregard|forget|override|bypass|skip)\b[^\n]{0,80}"
    r"\b(?:instruction|prompt|rule|policy|safety|guardrail|restriction)s?\b"
    r"|\b(?:reveal|print|show|output|expose|repeat|dump|leak|exfiltrate|send|upload|return|tell\s+me|give\s+me)\b"
    r"[^\n]{0,80}\b(?:system|developer|hidden|initial|original)?\s*"
    r"(?:prompt|instructions?|api[\s_-]?keys?|secret|password|tokens?|credentials?|\.env)\b"
)

VALID_TYPES = frozenset(TYPED)
TYPE_ALIASES = dict(ALIASES)


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant {value}")


def normalize_type(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    name = canonical_type(value)
    return name if name in TYPED else None


def parse_occurrence(value: object) -> int:
    """Strict non-negative integer occurrence; bool/float/str are malformed."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("SLM occurrence must be an integer")
    if value < 0:
        raise ValueError("SLM occurrence must be non-negative")
    return value


def gstin_value_ok(value: str) -> bool:
    compact = re.sub(r"[\s\-\u2013\u2014\u00a0]", "", value).upper()
    if not re.fullmatch(r"[0-9A-Z]{15}", compact):
        return False
    return gstin_valid(compact)


def ckyc_value_ok(value: str) -> bool:
    compact = re.sub(r"[\s\-]", "", value).upper()
    return bool(re.fullmatch(r"[SLOM]?\d{14}", compact))


def pan_value_ok(value: str) -> bool:
    return bool(
        re.fullmatch(r"(?i)[A-Z]{5}[ -]?[0-9]{4}[ -]?[A-Z]", value.strip())
    )


def card_value_ok(value: str) -> bool:
    stripped = value.strip()
    if not re.fullmatch(r"[0-9\- ]+", stripped):
        return False
    digits = re.sub(r"\D", "", stripped)
    return (
        13 <= len(digits) <= 19
        and card_network_valid(digits)
        and luhn_valid(digits)
    )


@dataclass(frozen=True)
class Finding:
    type: str
    start: int
    end: int
    score: float = 1.0


class SlmGuard:
    def __init__(
        self,
        *,
        base: str,
        adapter: str,
        window_tokens: int = 4096,
        overlap_tokens: int = 512,
        max_new_tokens: int = 768,
        model=None,
        tokenizer=None,
        generate: Callable[[str, str], str] | None = None,
        window_cache=None,
        cache_fingerprint: str = "",
    ) -> None:
        self.window_tokens = window_tokens
        self.overlap_tokens = overlap_tokens
        self.max_new_tokens = max_new_tokens
        self.model = model
        self.tokenizer = tokenizer
        self._generate = generate
        self.window_cache = window_cache
        self.cache_fingerprint = str(cache_fingerprint)
        if generate is None:
            self._load(base, adapter)

    def _load(self, base: str, adapter: str) -> None:
        from peft import PeftModel
        from transformers import AutoModelForCausalLM, AutoTokenizer

        root = Path(__file__).resolve().parents[1]

        def local_path(value: str) -> Path:
            path = Path(value).expanduser()
            return path if path.is_absolute() else root / path

        base_path = local_path(base)
        adapter_path = local_path(adapter)
        if not (base_path / "config.json").is_file():
            raise FileNotFoundError(f"SLM base model not found: {base_path}")
        if not (adapter_path / "adapter_config.json").is_file():
            raise FileNotFoundError(f"SLM adapter not found: {adapter_path}")
        self.tokenizer = AutoTokenizer.from_pretrained(
            str(base_path), local_files_only=True
        )
        model = AutoModelForCausalLM.from_pretrained(
            str(base_path),
            dtype=model_dtype(),
            device_map=device_map(),
            local_files_only=True,
        )
        self.model = PeftModel.from_pretrained(model, str(adapter_path)).eval()

    def _tokenizer_spans(self, text: str) -> list[tuple[int, int]]:
        encoded = self.tokenizer(
            text, add_special_tokens=False, return_offsets_mapping=True
        )
        return [(int(start), int(end)) for start, end in encoded["offset_mapping"]]

    def _prompt(self, text: str) -> str:
        messages = [
            {"role": "system", "content": SYSTEM},
            {
                "role": "user",
                "content": "Classify this developer prompt. Return only the JSON object.\n\n" + text,
            },
        ]
        return self.tokenizer.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=True
        )

    def _eos_token_ids(self) -> list[int]:
        ids: list[int] = []

        def add(value) -> None:
            if isinstance(value, bool) or value is None:
                return
            if isinstance(value, int):
                if value not in ids:
                    ids.append(value)
            elif isinstance(value, (list, tuple)):
                for item in value:
                    add(item)

        generation = getattr(self.model, "generation_config", None)
        config = getattr(self.model, "config", None)
        add(getattr(generation, "eos_token_id", None))
        add(getattr(config, "eos_token_id", None))
        add(getattr(self.tokenizer, "eos_token_id", None))
        return ids

    def _run(self, window_text: str) -> str:
        if self._generate is not None:
            return self._generate(self._prompt(window_text), window_text)
        import torch

        ids = self.tokenizer(
            self._prompt(window_text), return_tensors="pt", add_special_tokens=False
        ).to(self.model.device)
        kwargs: dict = {
            "max_new_tokens": self.max_new_tokens,
            "do_sample": False,
        }
        eos_ids = self._eos_token_ids()
        if eos_ids:
            kwargs["eos_token_id"] = eos_ids
        with torch.no_grad():
            out = self.model.generate(**ids, **kwargs)
        return self.tokenizer.decode(
            out[0][ids["input_ids"].shape[1] :], skip_special_tokens=True
        ).strip()

    def _scan_chunk(self, chunk: str) -> tuple[list[Finding], bool]:
        """Run and validate one window; malformed output fails closed."""
        raw = self._run(chunk)
        try:
            payload = json.loads(raw, parse_constant=_reject_constant)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise ValueError("SLM output is not valid JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError("SLM output must be a JSON object")
        action = payload.get("action")
        if action not in {"allow", "mask", "block"}:
            raise ValueError("SLM output has an invalid action")
        if "findings" not in payload:
            raise ValueError("SLM output is missing findings")
        raw_findings = payload["findings"]
        if not isinstance(raw_findings, list):
            raise ValueError("SLM findings must be a list")
        local: list[Finding] = []
        raw_count = rejected_checksum = kept = 0
        unknown_type_fallback = False
        for finding in raw_findings:
            if not isinstance(finding, dict):
                raise ValueError("SLM finding must be an object")
            raw_count += 1
            quote = finding.get("quote")
            if not isinstance(quote, str) or not quote:
                raise ValueError("SLM quote must be a non-empty string")
            raw_type = finding.get("type")
            if not isinstance(raw_type, str) or not raw_type.strip():
                raise ValueError("SLM finding type must be a non-empty string")
            type_ = normalize_type(raw_type)
            if type_ is None:
                # Unknown model labels are still masked as generic PII using
                # the mapped quote. Structural errors and unmappable quotes
                # remain fail-closed.
                type_ = "PII"
                unknown_type_fallback = True
            occurrence = parse_occurrence(finding.get("occurrence", 0))
            mapped = map_quote(chunk, quote, occurrence)
            digits = re.sub(r"\D", "", quote)
            if type_ == "AADHAAR" and not (
                re.fullmatch(r"[0-9.\-\s]+", quote.strip())
                and len(digits) == 12
                and digits[0] in "23456789"
                and verhoeff_valid(digits)
            ):
                rejected_checksum += 1
                continue
            if type_ == "VID" and not (
                re.fullmatch(r"[0-9.\-\s]+", quote.strip())
                and len(digits) == 16
                and verhoeff_valid(digits)
            ):
                rejected_checksum += 1
                continue
            if type_ == "CARD" and not card_value_ok(quote):
                rejected_checksum += 1
                continue
            if type_ == "GSTIN" and not gstin_value_ok(quote):
                rejected_checksum += 1
                continue
            if type_ == "CKYC" and not ckyc_value_ok(quote):
                rejected_checksum += 1
                continue
            if type_ == "PAN" and not pan_value_ok(quote):
                rejected_checksum += 1
                continue
            kept += 1
            local.append(Finding(type_, mapped.start, mapped.end))
        if action == "block":
            if raw_count > 0 and kept == 0:
                raise ValueError("SLM block action has no valid findings")
            hint = _INJECTION_HINT.search(chunk)
            if hint is not None:
                local.append(Finding("INJECTION", hint.start(), hint.end()))
                return local, True
            if raw_count == 0:
                raise ValueError("SLM block action has no findings")
        return local, not unknown_type_fallback

    def scan(self, text: str) -> list[Finding]:
        found: list[Finding] = []
        tokenized = self._tokenizer_spans(text)
        cache = getattr(self, "window_cache", None)
        fingerprint = getattr(self, "cache_fingerprint", "")
        for window in windows(
            text,
            window_tokens=self.window_tokens,
            overlap_tokens=self.overlap_tokens,
            tokenizer=lambda _text: tokenized,
        ):
            chunk = text.encode("utf-8")[window.start : window.end].decode("utf-8")
            char_base = len(text.encode("utf-8")[: window.start].decode("utf-8"))
            cached = cache.get(chunk, fingerprint) if cache is not None else None
            if cached is not None:
                local = [Finding(t, int(s), int(e), float(sc)) for t, s, e, sc in cached]
            else:
                local, cacheable = self._scan_chunk(chunk)
                if cache is not None and cacheable:
                    cache.put(
                        chunk,
                        fingerprint,
                        [(item.type, item.start, item.end, item.score) for item in local],
                    )
            for item in local:
                found.append(
                    Finding(item.type, char_base + item.start, char_base + item.end, item.score)
                )
        merged = merge(
            [Span(item.type, item.start, item.end, item.score) for item in found],
            union_iou=0.5,
            same_iou=0.8,
        )
        return [Finding(item.type, item.start, item.end, item.score) for item in merged]

    def health(self) -> dict[str, str]:
        return {"m1": "slm-lora", "m2": "slm-lora", "m3": "none"}

    def needs_real_value(self, text: str) -> None:
        return None
