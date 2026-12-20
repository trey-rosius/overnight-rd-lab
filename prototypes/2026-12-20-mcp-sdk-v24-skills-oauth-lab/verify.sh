#!/usr/bin/env bash
# Verification harness for MCP Python SDK v2.4.0 Skills, OAuth Step-Up & Middleware Workbench.
# Runs lint, build/compileall, pytest suite, and live MOCK_MODE=1 HTTP smoke tests.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="${ROOT_DIR}/$(basename "${BASH_SOURCE[0]}")"
cd "$ROOT_DIR"

export PYTHONPATH="${ROOT_DIR}/src"
export MOCK_MODE=1
export QUIET_HTTP=1

SERVER_PID=""
cleanup() {
  if [[ -n "${SERVER_PID:-}" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

log_phase() {
  printf '\n==> [%s] %s\n' "$1" "$2"
}

run_lint() {
  log_phase "lint" "Running ruff static checks and bash syntax check..."
  ruff check src tests
  bash -n "$SCRIPT_PATH"
}

run_build() {
  log_phase "build" "Compiling Python bytecode and verifying package imports..."
  python3 -m compileall -q src tests
  python3 -c "import mcp_sdk_v24_lab; print('Import OK:', mcp_sdk_v24_lab.__name__)"
}

run_smoke() {
  log_phase "smoke" "Running pytest suite and live MOCK_MODE=1 HTTP server smoke checks..."
  pytest -q

  local port="${VERIFY_PORT:-18767}"
  PORT="$port" HOST="127.0.0.1" python3 -m mcp_sdk_v24_lab >/tmp/mcp_v24_verify_server.log 2>&1 &
  SERVER_PID=$!

  local ready=0
  for _ in $(seq 1 25); do
    if curl -fsS "http://127.0.0.1:${port}/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.2
  done
  if [[ "$ready" -ne 1 ]]; then
    cat /tmp/mcp_v24_verify_server.log || true
    echo "Server failed to become healthy on port ${port}" >&2
    return 1
  fi

  curl -fsS "http://127.0.0.1:${port}/health" | grep -q '"ok": true'
  curl -fsS "http://127.0.0.1:${port}/" | grep -q 'MCP Python SDK v2.4.0 Workbench'
  curl -fsS -X POST "http://127.0.0.1:${port}/api/skills/verify" \
    -H "Content-Type: application/json" \
    -d '{"skill_uri":"skill://deploy-release/SKILL.md","tamper_mode":"frontmatter_drift"}' | grep -q '"verdict": "REJECTED"'
  curl -fsS -X POST "http://127.0.0.1:${port}/api/oauth/stepup" \
    -H "Content-Type: application/json" \
    -d '{"tool_name":"deploy_release","initial_scopes":["tools:read"],"approve_stepup":true}' | grep -q '"outcome": "STEP_UP_GRANTED"'
  curl -fsS -X POST "http://127.0.0.1:${port}/api/middleware/invoke" \
    -H "Content-Type: application/json" \
    -d '{"method":"tools/call","params":{"name":"deploy_release","arguments":{"release_id":"rel-1; rm -rf /"}},"caller_scopes":["tools:read","deploy:prod"]}' | grep -q '"code": -32602'

  echo "HTTP smoke assertions passed on port ${port}."
}

run_lint
run_build
run_smoke

printf '\n[verify] ALL CHECKS PASSED\n'
