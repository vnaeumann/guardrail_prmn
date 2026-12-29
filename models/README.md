# Models

Models are split into what is small enough to ship in this repository and what
must be supplied by the deployment.

## Included

| Path | What | Size |
|---|---|---:|
| `models/slm-lora/` | LoRA adapter for the Qwen3.5-0.8B guardrail SLM | ~42 MB |

The adapter is the fine-tuned LoRA delta; it does not contain the base model
weights. Training/validation data is in `open-data/slm/` under CC-BY-4.0.

## Install separately

| Artifact | Expected default path | Size | Why not in git |
|---|---|---:|---|
| Qwen3.5-0.8B base model | `models/Qwen3.5-0.8B/` | ~1.7 GB | Large pretrained weights with separate licence |
| GLiNER ONNX | `runs/m2/edge-epoch2/onnx/model.onnx` | ~1.1 GB | Large binary artifact |
| Mobert8 runtime | `runs/m1/control-/` | ~1.3 GB | Large encoder/head checkpoint |

Get the base Qwen3.5-0.8B model from your approved model source (for example
your Hugging Face cache, internal model registry, or a local copy) and place it
at `models/Qwen3.5-0.8B/`, or point `DGATE_SLM_BASE` at it. The LoRA adapter is
already at `models/slm-lora/`; set `DGATE_SLM_ADAPTER=models/slm-lora` (default).

For the larger detector artifacts, use any deployment mechanism your
organisation already has: object storage, a release asset, Hugging Face, or
Git LFS. Then point `DGATE_GLINER_ONNX` and `DGATE_MOBERT8_RUN` at the copied
paths.

## Three ways to run

1. **Rules-only (no model weights):**
   ```bash
   pip install -e ".[dev]"
   .venv/bin/python ./dgate --no-gliner --no-slm --no-mobert8 \
     --text "email a@b.co" --json
   ```
   The gateway is also rules-only when no `DGATE_*` model paths are set.

2. **Rules + SLM (base Qwen3.5-0.8B + included LoRA):**
   ```bash
   pip install -e ".[dev,slm]"
   export DGATE_SLM_BASE=models/Qwen3.5-0.8B
   export DGATE_SLM_ADAPTER=models/slm-lora
   .venv/bin/python ./dgate --no-gliner --no-mobert8 \
     --text "email a@b.co" --json
   ```

3. **Full stack (also GLiNER and Mobert8):**
   ```bash
   pip install -e ".[dev,models,slm]"
   export DGATE_SLM_BASE=models/Qwen3.5-0.8B
   export DGATE_SLM_ADAPTER=models/slm-lora
   export DGATE_GLINER_ONNX=runs/m2/edge-epoch2/onnx/model.onnx
   export DGATE_MOBERT8_RUN=runs/m1/control-
   .venv/bin/python ./dgate --text "email a@b.co" --json
   ```

Check which artifacts are present:

```bash
make check-models
# or
.venv/bin/python scripts/check_models.py
```

Missing artifacts fail closed at runtime; dgate never silently substitutes a
different model or tokenizer.
