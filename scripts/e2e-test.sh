#!/bin/bash
# Start a throwaway copy of the stack with a stand-in vault, run the end-to-end
# test against it and remove it again. The real deployment is not touched.
set -euo pipefail
cd "$(dirname "$0")/.."

export COMPOSE_PROJECT_NAME=bmtest NAME_PREFIX=bmtest
export MCP_PORT=18931 VIEW_PORT=16080
export DATA_DIR=./.test-data VAULT_DIR=./.test-vault
export GATEWAY_TOKEN=test-token VIEW_PASSWORD=testtest
COMPOSE="docker compose -f docker-compose.yml -f gateway/tests/compose.test.yml"

cleanup() {
    $COMPOSE down --remove-orphans >/dev/null 2>&1 || true
    docker run --rm -v "$PWD":/w busybox rm -rf /w/.test-data /w/.test-vault >/dev/null 2>&1 || true
}
trap cleanup EXIT

mkdir -p .test-data/output .test-vault
docker run --rm -v "$PWD":/w busybox chown -R 1000:1000 /w/.test-data /w/.test-vault
$COMPOSE up -d --build 2>&1 | tail -3
docker exec -d bmtest-gateway python -m http.server 9000 --directory /app/tests/pages

for _ in $(seq 1 30); do
    curl -s -o /dev/null -m 2 "http://127.0.0.1:$MCP_PORT/mcp" && break
    sleep 1
done
python3 gateway/tests/e2e.py "http://127.0.0.1:$MCP_PORT/mcp" "$GATEWAY_TOKEN"
