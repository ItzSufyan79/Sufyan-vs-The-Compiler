#!/usr/bin/env bash
# Serve the local Caveatix Auto-Reviewer on Apple Silicon via mlx_lm.server.
#
# Exposes an OpenAI-compatible /v1/chat/completions endpoint. The OpenCode
# plugin consumes it when CAVEATIX_OPENCODE_AUTO_LOCAL_URL is set, for example:
#
#   # On the Mac:
#   bash ml/serve_local_model.sh                 # 127.0.0.1:8088
#   # On Hades (SSH tunnel keeps the model off the network):
#   ssh -N -L 8088:127.0.0.1:8088 mac &
#   export CAVEATIX_OPENCODE_AUTO_LOCAL_URL=http://127.0.0.1:8088
#   export CAVEATIX_OPENCODE_AUTO_LOCAL_MODEL=default_model   # mlx_lm.server alias
#   export CAVEATIX_OPENCODE_AUTO_LOCAL_NAME=caveatix-local   # audit label only
#
# IMPORTANT: mlx_lm.server maps the request model "default_model" to the
# --model + --adapter-path above. Any other model string makes the server
# fetch/load a different HF repo without the adapter.
#
# If the server is down or slow, the plugin's deterministic fallback still
# decides (default deny); hard blocks never reach the model in any case.
set -euo pipefail

MODEL="${MODEL:-Qwen/Qwen2.5-Coder-0.5B-Instruct}"
ADAPTER="${ADAPTER:-$HOME/caveatix-ml/adapters/caveatix-auto-review-v2}"
VENV="${VENV:-$HOME/caveatix-ml/venv}"
HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8088}"

exec "$VENV/bin/mlx_lm.server" \
  --model "$MODEL" \
  --adapter-path "$ADAPTER" \
  --host "$HOST" \
  --port "$PORT" \
  --temp 0 \
  --max-tokens 64
