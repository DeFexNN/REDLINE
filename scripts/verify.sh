#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
(cd backend && uv sync --frozen && uv run ruff check center && uv run ruff format --check center tests && uv run pytest -q)
(cd frontend && npm ci --ignore-scripts --no-audit --no-fund && npm run build && npx playwright test)
docker compose config --quiet
