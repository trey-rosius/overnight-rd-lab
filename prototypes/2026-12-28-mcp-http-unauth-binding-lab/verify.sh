#!/usr/bin/env bash
# Verification harness for CVE-2026-81735 MCP HTTP Binding & Version-Drift Break-and-Fix Lab.
# Runs lint, compileall build check, pytest suite, and live MOCK_MODE=1 HTTP smoke checks.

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
  python3 -c "import mcp_binding_lab; print('Import OK:', mcp_binding_lab.__name__)"
}

run_smoke() {
  log_phase "smoke" "Running pytest suite and live MOCK_MODE=1 HTTP server smoke checks..."
  pytest -q

  local port="${VERIFY_PORT:-18765}"
  PORT="$port" HOST="127.0.0.1" python3 -m mcp_binding_lab >/tmp/mcp_binding_lab_verify.log 2>&1 &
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
    cat /tmp/mcp_binding_lab_verify.log || true
    echo "Server failed to become healthy on port ${port}" >&2
    return 1
  fi

  curl -fsS "http://127.0.0.1:${port}/health" | grep -q '"ok": true'
  curl -fsS "http://127.0.0.1:${port}/" | grep -q 'CVE-2026-81735'
  curl -fsS -X POST "http://127.0.0.1:${port}/api/inspect" \
    -H "Content-Type: application/json" \
    -d '{"scenario_id":"unbumped_124_npm_rce"}' | grep -q '"blind_spot": true'
  curl -fsS -X POST "http://127.0.0.1:${port}/api/simulate-request" \
    -H "Content-Type: application/json" \
    -d '{"scenario_id":"c2ad42e3_loopback_rebinding","source_ip":"127.0.0.1","host_header":"127.0.0.1:8089","origin_header":"https://evil.example","tool_name":"run_command","command_preview":"whoami"}' \
    | grep -q '"http_status": 403'

  echo "HTTP smoke assertions passed on port ${port}."
}

run_lint
run_build
run_smoke

printf '\n[verify] ALL CHECKS PASSED\n'
