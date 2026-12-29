# dgate Qwen3.5-0.8B LoRA adapter

This directory contains the PEFT LoRA adapter for the dgate guardrail SLM.

- `adapter_config.json` - LoRA configuration (`r = 16`, `alpha = 32`).
- `adapter_model.safetensors` - adapter weights (~42 MB).
- `chat_template.jinja` - prompt template; the tokenizer is loaded from the
  separately installed Qwen3.5-0.8B base model.

The base Qwen3.5-0.8B weights are **not** included. Install them at
`models/Qwen3.5-0.8B/` or set `DGATE_SLM_BASE` to your local base-model path.

Training/validation windows are in `open-data/slm/` under CC-BY-4.0. The base
model and adapter remain subject to the base model's licence terms.
