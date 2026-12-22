#!/usr/bin/env bash
# Verification harness for CI/CD Trust-Boundary Break-and-Fix Workbench.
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
  python3 -c "import ci_pr_trust_lab; print('Import OK:', ci_pr_trust_lab.__name__)"
}

run_smoke() {
  log_phase "smoke" "Running pytest suite and live MOCK_MODE=1 HTTP server smoke checks..."
  pytest -q

  local port="${VERIFY_PORT:-18766}"
  PORT="$port" HOST="127.0.0.1" python3 -m ci_pr_trust_lab >/tmp/ci_pr_trust_verify_server.log 2>&1 &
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
    cat /tmp/ci_pr_trust_verify_server.log || true
    echo "Server failed to become healthy on port ${port}" >&2
    return 1
  fi

  curl -fsS "http://127.0.0.1:${port}/health" | grep -q '"ok": true'
  curl -fsS "http://127.0.0.1:${port}/" | grep -q 'CI/CD Trust-Boundary Break-and-Fix Workbench'
  curl -fsS -X POST "http://127.0.0.1:${port}/api/simulate" \
    -H "Content-Type: application/json" \
    -d '{"scenario_id":"workflow_run_gemini_cli","controls":[]}' | grep -q '"outcome": "EXPOSED"'
  curl -fsS -X POST "http://127.0.0.1:${port}/api/simulate" \
    -H "Content-Type: application/json" \
    -d '{"scenario_id":"workflow_run_gemini_cli","controls":["artifact_only_split","env_approval_gate"]}' | grep -q '"outcome": "BLOCKED"'
  curl -fsS -X POST "http://127.0.0.1:${port}/api/simulate" \
    -H "Content-Type: application/json" \
    -d '{"scenario_id":"pyproject_build_backend_genesis","controls":["isolated_build_backend_allowlist","unprivileged_sandbox_split"]}' | grep -q '"outcome": "BLOCKED"'

  echo "HTTP smoke assertions passed on port ${port}."
}

run_lint
run_build
run_smoke

printf '\n[verify] ALL CHECKS PASSED\n'
