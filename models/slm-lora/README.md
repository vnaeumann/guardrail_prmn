# dgate Qwen3.5-0.8B LoRA adapter

This directory contains the PEFT LoRA adapter for the dgate guardrail SLM.

- `adapter_config.json` - LoRA configuration (`r = 16`, `alpha = 32`).
- `adapter_model.safetensors` - adapter weights (~42 MB).
- `chat_template.jinja` - prompt template; the tokenizer is loaded from the
  separately downloaded Qwen3.5-0.8B base model.

The base Qwen3.5-0.8B weights are **not** included. `./setup.sh` downloads
them to `models/Qwen3.5-0.8B/`, or set `DGATE_SLM_BASE` to your local
base-model path. This adapter is also published in the Hugging Face model repo
`vnaemann/guardrail_prmn` under `slm-lora/`.

## Attach to the base model

dgate attaches the adapter automatically with `PeftModel.from_pretrained` when
`DGATE_SLM_BASE` and `DGATE_SLM_ADAPTER` are set. The CLI defaults to
`models/Qwen3.5-0.8B` and `models/slm-lora`; the gateway requires the paths to
be set in `.env` or its JSON config. To attach it manually:

```python
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer

base = "models/Qwen3.5-0.8B"
adapter = "models/slm-lora"
tokenizer = AutoTokenizer.from_pretrained(base, trust_remote_code=True)
model = AutoModelForCausalLM.from_pretrained(
    base, dtype="auto", device_map="auto", trust_remote_code=True
)
model = PeftModel.from_pretrained(model, adapter).eval()
```

Use the tokenizer files from the Qwen3.5-0.8B base model so the chat template
matches training. `adapter_config.json` records `base_model_name_or_path` as
`models/Qwen3.5-0.8B`; pass the explicit base path if your copy lives
elsewhere.

Training/validation windows are in `open-data/slm/` under CC-BY-4.0. The base
model and adapter remain subject to the base model's licence terms.
