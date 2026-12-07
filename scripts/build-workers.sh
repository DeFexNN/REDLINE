#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
for lang in python bash javascript go traffic; do
  docker build --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg ALL_PROXY --build-arg NO_PROXY -t "adcc-worker-$lang:local" -f "workers/Dockerfile.$lang" workers
done
