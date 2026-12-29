"""Portable torch device selection for the SLM.

CUDA is used when present. Set ``GUARDRAIL_DEVICE=cpu`` to force CPU, or
``GUARDRAIL_DEVICE=cuda`` to require it. CPU inference uses float32; CUDA uses
bfloat16. Training on CPU is possible but slow, so the guide recommends a GPU
for SFT.
"""

from __future__ import annotations

import os


def _torch():
    import torch

    return torch


def has_cuda() -> bool:
    try:
        return bool(_torch().cuda.is_available())
    except Exception:
        return False


def use_cuda() -> bool:
    choice = os.environ.get("GUARDRAIL_DEVICE", "").strip().lower()
    if choice == "cpu":
        return False
    if choice == "cuda":
        return True
    return has_cuda()


def device_map() -> dict[str, object]:
    return {"": 0} if use_cuda() else {"": "cpu"}


def model_dtype():
    torch = _torch()
    return torch.bfloat16 if use_cuda() else torch.float32


def use_bf16() -> bool:
    return use_cuda()
