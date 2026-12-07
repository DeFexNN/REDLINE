#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -d frontend/dist ]]; then
  (cd frontend && npm ci --ignore-scripts --no-audit --no-fund && npm run build)
fi
cd backend
uv sync --frozen
exec uv run --frozen uvicorn center.main:app --host 127.0.0.1 --port "${CENTER_PORT:-8000}" --workers 1 --ws-max-size 1048576
