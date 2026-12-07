#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -t adcc-worker-browser:local -f workers/Dockerfile.browser workers
