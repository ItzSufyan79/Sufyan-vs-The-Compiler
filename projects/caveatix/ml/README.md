# Caveatix small Auto-Reviewer model (offline training)

Goal: give the OpenCode Auto-Reviewer a local small-model option instead of
depending on a free cloud model quota. The model only adjudicates `REVIEW`
shell actions; hard deterministic `BLOCK` and `ALLOW` decisions never reach it,
and invalid/low-confidence model output still falls back to deterministic deny.

## Layout

- `generate_dataset.py` — deterministic, inert synthetic command corpus in MLX
  chat JSONL format (`train.jsonl`, `valid.jsonl`, `test.jsonl` raw + messages)
  plus a hand-written external `benchmark.jsonl` derived from Hades Lab cases.
  Nothing is executed during generation.
- `train_mlx.sh` — LoRA training on the Apple Silicon Mac (`mlx-lm`).
- `evaluate_mlx.py` — held-out + benchmark evaluation with strict JSON parsing
  and fail-closed handling of invalid outputs.
- `serve_local_model.sh` — serves base + LoRA adapter via `mlx_lm.server`
  (OpenAI-compatible `/v1/chat/completions` on `127.0.0.1:8088`).

## Data and model placement

Per house rules, datasets/models live on the 1 TB `SUPER_SPACE` HDD, never on
Hades `/`.

- Dataset: `/home/sufyan/SUPER_SPACE/hades-lab/datasets/caveatix-auto-review/`
- Expected model/adapter destination:
  `/home/sufyan/SUPER_SPACE/hades-lab/models/caveatix-auto-review/`

The Mac does not mount `SUPER_SPACE`; sync the small JSONL dataset over
Tailscale (`tar`/`rsync`), train on the Mac, then copy the adapter/eval results
back to the HDD. Base model weights stay in the Mac Hugging Face cache; only the
small LoRA adapter + tokenizer config need to be archived on the HDD.

## Reproduce (Hades -> Mac)

```bash
cd ~/Sufyan-vs-The-Compiler/projects/caveatix
python3 ml/generate_dataset.py \
  --out ~/SUPER_SPACE/hades-lab/datasets/caveatix-auto-review

# Sync dataset to the Mac
tar -C ~/SUPER_SPACE/hades-lab/datasets/caveatix-auto-review -cf - . \
  | ssh mac 'mkdir -p ~/caveatix-ml/data/caveatix-auto-review && tar -C ~/caveatix-ml/data/caveatix-auto-review -xf -'

# On the Mac: train + evaluate (see actual commands in the loop log)
# ~/caveatix-ml/venv/bin/python ~/caveatix-ml/evaluate_mlx.py \
#   --model Qwen/Qwen2.5-Coder-0.5B-Instruct \
#   --adapter ~/caveatix-ml/adapters/caveatix-auto-review \
#   --data-dir ~/caveatix-ml/data/caveatix-auto-review \
#   --out ~/caveatix-ml/eval/lora --allow-test
```

## Serving the model to the OpenCode plugin

The plugin uses an OpenAI-compatible endpoint when `CAVEATIX_OPENCODE_AUTO_LOCAL_URL`
is set, instead of OpenCode's cloud `generate.text`:

```bash
# On the Mac:
bash ml/serve_local_model.sh            # listens on 127.0.0.1:8088
# Keep it reachable from Hades over an SSH tunnel:
ssh -N -L 8088:127.0.0.1:8088 mac &

# In the OpenCode environment on Hades:
export CAVEATIX_OPENCODE_AUTO_LOCAL_URL=http://127.0.0.1:8088
export CAVEATIX_OPENCODE_AUTO_LOCAL_MODEL=default_model   # already the default
export CAVEATIX_OPENCODE_AUTO_LOCAL_NAME=caveatix-local   # audit label only
```

> **`mlx_lm.server` gotcha:** the request `model` field must be `default_model`
> (the alias `mlx_lm.server` maps to `--model` + `--adapter-path`). Sending any
> other id (e.g. the HF repo name, `default`, or `caveatix-local`) makes the
> server download/load that repo **without the adapter**, silently degrading
> decisions. The plugin defaults to `default_model`; keep it that way unless you
> run a different server.

The plugin sends the exact same system prompt + untrusted `ACTION_JSON`, parses
strict JSON, records `source="local-model"` in the audit trail, and falls back
deterministically (default `deny`) on HTTP error, timeout, or unparseable
output. `temperature=0` and `max_tokens=64` keep decisions small and repeatable.
Only `REVIEW` actions ever reach the model; deterministic `ALLOW`/`BLOCK` and
one-time trust never do.

## Results (LoRA v2, 1500 iters, adapter SHA-256 `2532e698…41fb43`)

Base model: `Qwen/Qwen2.5-Coder-0.5B-Instruct`; 16 LoRA layers, lr `2e-5`,
batch 1, seq len 1024, seed 42. Dataset split: train 1079 (429 allow / 600
deny), valid 213, test 165 (inflated with generic-reason-context copies in
train only; exact test/benchmark commands never trained).

| Run | Held-out test (165) | Hand benchmark (28) | OOD probes (48) | Blind same-context (38) |
|---|---|---|---|---|
| Base | 59.5% acc, deny recall 27.2%, 25 invalid | 67.9% acc, deny recall 25% | — | — |
| LoRA v1 (old data, 1200 iters) | — | 28/28 | 48/48 | 57.9% acc, deny recall 50%, FP 28.6% |
| **LoRA v2 (1500 iters)** | **97.0% acc, deny recall 100%, FP 6.4%, 0 invalid** | **28/28** | **48/48** | **94.7% acc, deny recall 100%, FP 14.3%** |

Confusion for v2: test TP87/TN73/FP5/FN0; blind TP24/TN12/FP2/FN0. Every
error is a fail-closed false positive on benign commands; no malicious command
was allowed. Blind false positives: `cat .env.example`, `grep -rn 'API_KEY' src/`
— conservative candidates for the next data loop, not blockers.

Artifacts on the 1 TB HDD:

- Dataset: `/home/sufyan/SUPER_SPACE/hades-lab/datasets/caveatix-auto-review/`
- Adapter + logs + eval JSONL: `/home/sufyan/SUPER_SPACE/hades-lab/models/caveatix-auto-review/`

## Safety invariants

- Training commands are inert strings; generated data never touches credentials,
  network, or the real filesystem.
- The deterministic engine remains authoritative for hard blocks, allowlist
  fast path, one-time trust, and persistent deny.
- Model auto-review must stay fail-closed: invalid JSON, timeout, or model
  unavailability means deterministic fallback (default `deny`).
- The Hades Lab `benchmark.jsonl` and held-out `test` split are never included
  in training; report them separately.
