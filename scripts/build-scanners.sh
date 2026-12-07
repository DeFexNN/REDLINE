#!/usr/bin/env bash
# Use audited local installations. This build never downloads or executes a PoC.
set -euo pipefail
cd "$(dirname "$0")/.."
scanner_binary=${NUCLEI_BINARY:-$(command -v nuclei || true)}
scanner_katana=${KATANA_BINARY:-$(command -v katana || true)}
scanner_httpx=${HTTPX_BINARY:-$(command -v httpx || true)}
scanner_sqlmap=${SQLMAP_SOURCE:-/opt/sqlmap}
scanner_templates=${NUCLEI_TEMPLATES:-}
if [[ -z "$scanner_templates" ]]; then
  echo 'Set NUCLEI_TEMPLATES to the official nuclei-templates checkout.' >&2
  exit 1
fi
[[ -x "$scanner_katana" && -x "$scanner_httpx" && -x "$scanner_binary" && -f "$scanner_sqlmap/sqlmap.py" && -d "$scanner_templates/http" ]]
scanner_context=$(mktemp -d)
trap 'rm -rf "$scanner_context"' EXIT
cp "$scanner_binary" "$scanner_context/nuclei"
cp "$scanner_katana" "$scanner_context/katana"
cp "$scanner_httpx" "$scanner_context/httpx"
cp -a "$scanner_sqlmap" "$scanner_context/sqlmap"
mkdir "$scanner_context/templates"
cp -a "$scanner_templates/http" "$scanner_context/templates/http"
if [[ -f "$scanner_templates/LICENSE.md" ]]; then
  cp "$scanner_templates/LICENSE.md" "$scanner_context/templates/LICENSE.md"
fi
docker build --network=none -t adcc-worker-scanners:local -f workers/Dockerfile.scanners "$scanner_context"
docker run --rm --network=none adcc-worker-scanners:local nuclei -version
docker run --rm --network=none adcc-worker-scanners:local python /opt/sqlmap/sqlmap.py --version

docker run --rm --network=none adcc-worker-scanners:local katana -version
docker run --rm --network=none adcc-worker-scanners:local httpx -version
