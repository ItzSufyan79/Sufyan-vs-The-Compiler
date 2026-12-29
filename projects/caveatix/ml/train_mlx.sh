#!/usr/bin/env bash
# Train a small Caveatix Auto-Reviewer LoRA adapter on Apple Silicon (MLX).
# Run on the Mac after syncing the dataset to $DATA_DIR.
set -euo pipefail

MODEL="${MODEL:-Qwen/Qwen2.5-Coder-0.5B-Instruct}"
DATA_DIR="${DATA_DIR:-$HOME/caveatix-ml/data/caveatix-auto-review}"
ADAPTER_DIR="${ADAPTER_DIR:-$HOME/caveatix-ml/adapters/caveatix-auto-review}"
VENV="${VENV:-$HOME/caveatix-ml/venv}"
ITERS="${ITERS:-900}"
BATCH_SIZE="${BATCH_SIZE:-1}"
LEARNING_RATE="${LEARNING_RATE:-2e-5}"
MAX_SEQ_LEN="${MAX_SEQ_LEN:-1024}"
NUM_LAYERS="${NUM_LAYERS:-16}"
SEED="${SEED:-42}"

mkdir -p "$(dirname "$ADAPTER_DIR")"
"$VENV/bin/mlx_lm.lora" \
  --model "$MODEL" \
  --train \
  --data "$DATA_DIR" \
  --adapter-path "$ADAPTER_DIR" \
  --batch-size "$BATCH_SIZE" \
  --iters "$ITERS" \
  --num-layers "$NUM_LAYERS" \
  --learning-rate "$LEARNING_RATE" \
  --max-seq-length "$MAX_SEQ_LEN" \
  --steps-per-report 25 \
  --steps-per-eval 100 \
  --val-batches 20 \
  --save-every 300 \
  --mask-prompt \
  --seed "$SEED"
