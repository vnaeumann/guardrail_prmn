# Models

Runtime artifacts are hosted at
[`vnaemann/guardrail_prmn`](https://huggingface.co/vnaemann/guardrail_prmn) on
Hugging Face. Run `./setup.sh` (or `make setup`) to create `.venv`, install
dependencies and download everything into the gitignored `models/` paths.

| Artifact | Path used by dgate | Size | Source |
|---|---|---:|---|
| GLiNER ONNX | `models/gliner/model.onnx` | ~350 MB quantized export | HF `vnaemann/guardrail_prmn/gliner/` |
| Mobert8 runtime | `models/mobert8/` | ~600 MB (encoder + heads) | HF `vnaemann/guardrail_prmn/mobert8/` |
| SLM LoRA adapter | `models/slm-lora/` | ~42 MB | Included in this repo and HF `slm-lora/` |
| Qwen3.5-0.8B base | `models/Qwen3.5-0.8B/` | ~1.7 GB | HF `Qwen/Qwen3.5-0.8B` |

The base Qwen3.5-0.8B model is downloaded separately from the public Hugging
Face repository and is not redistributed inside this repo.

## Included in git

- `models/slm-lora/` — PEFT LoRA adapter (configuration, weights, chat
  template; tokenizer comes from the base model).
- `open-data/slm/` — synthetic SLM training/validation windows under
  CC-BY-4.0, with manifest and verifier.

## Manual model download

```bash
hf download vnaemann/guardrail_prmn --local-dir models \
  --include "gliner/*" "mobert8/*" "slm-lora/*"
hf download Qwen/Qwen3.5-0.8B --local-dir models/Qwen3.5-0.8B
make check-models
```

Or use the bootstrap script:

```bash
.venv/bin/python scripts/bootstrap.py
```

## Three ways to run

1. **Rules-only (no model weights):**
   ```bash
   .venv/bin/pip install -e ".[dev]"
   .venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 \
     --text "email a@b.co" --json
   ```
   The gateway is also rules-only when no `DGATE_*` model paths are set.

2. **Rules + SLM:**
   ```bash
   .venv/bin/pip install -e ".[dev,slm]"
   export DGATE_SLM_BASE=models/Qwen3.5-0.8B
   export DGATE_SLM_ADAPTER=models/slm-lora
   .venv/bin/python ./dgate --no-gliner --no-mobert8 \
     --text "email a@b.co" --json
   ```

3. **Full stack:**
   ```bash
   .venv/bin/pip install -e ".[dev,models,slm]"
   export DGATE_GLINER_ONNX=models/gliner/model.onnx
   export DGATE_MOBERT8_RUN=models/mobert8
   export DGATE_SLM_BASE=models/Qwen3.5-0.8B
   export DGATE_SLM_ADAPTER=models/slm-lora
   .venv/bin/python ./dgate --text "email a@b.co" --json
   ```

Missing artifacts fail closed at runtime; dgate never silently substitutes a
different model or tokenizer. Check setup with `make check-models`.
