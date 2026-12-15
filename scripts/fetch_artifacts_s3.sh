#!/usr/bin/env bash
set -euo pipefail

# Fetch DVC/ONNX model artifacts before Docker builds or cloud container startup.
# Priority:
#   1. Existing local ml/export/model.onnx (noop)
#   2. AWS S3 URI via GUARDURL_ARTIFACTS_S3_URI (e.g. s3://guardurl-ml-artifacts/v1)
#   3. DVC remote pull (`dvc pull`)

MODEL_PATH="ml/export/model.onnx"

if [ -f "$MODEL_PATH" ]; then
  echo "[fetch_artifacts] Found $MODEL_PATH locally."
  exit 0
fi

if [ -n "${GUARDURL_ARTIFACTS_S3_URI:-}" ]; then
  echo "[fetch_artifacts] Syncing model artifacts from ${GUARDURL_ARTIFACTS_S3_URI}..."
  mkdir -p ml/export ml/models
  aws s3 sync "${GUARDURL_ARTIFACTS_S3_URI%/}/export" ml/export --only-show-errors
  aws s3 sync "${GUARDURL_ARTIFACTS_S3_URI%/}/models" ml/models --only-show-errors || true
elif command -v dvc >/dev/null 2>&1 && [ -f "ml/export/model.onnx.dvc" ]; then
  echo "[fetch_artifacts] Pulling DVC-tracked artifacts..."
  dvc pull ml/export/model.onnx.dvc
fi

if [ ! -f "$MODEL_PATH" ]; then
  echo "[fetch_artifacts] ERROR: $MODEL_PATH not found. Sync ml/export to S3 or configure DVC remote." >&2
  exit 1
fi

echo "[fetch_artifacts] Ready: $MODEL_PATH"
