#!/usr/bin/env bash
# Verification script for prototypes/2026-12-21-pydantic-ai-guardrail-authority-lab

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="${ROOT_DIR}/$(basename "${BASH_SOURCE[0]}")"
cd "$ROOT_DIR"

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
  log_phase "build" "Compiling Python sources and verifying package import..."
  python3 -m compileall -q src tests
  PYTHONPATH=src python3 -c "import pydantic_ai_guardrail_lab; print('import ok')"
}

run_smoke() {
  log_phase "smoke" "Running pytest suite and live MOCK_MODE=1 HTTP smoke assertions..."
  PYTHONPATH=src pytest -q

  local port=4391
  MOCK_MODE=1 PORT="${port}" PYTHONPATH=src python3 -m pydantic_ai_guardrail_lab &
  SERVER_PID=$!

  local ready=0
  for _ in $(seq 1 20); do
    if curl -fsS "http://127.0.0.1:${port}/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.25
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "Server failed to become healthy on port ${port}" >&2
    exit 1
  fi

  local health_json index_html scenarios_json run_json otel_json
  health_json="$(curl -fsS "http://127.0.0.1:${port}/health")"
  grep -q '"ok": true' <<<"$health_json"
  index_html="$(curl -fsS "http://127.0.0.1:${port}/")"
  grep -q 'PydanticAI v2.83.0' <<<"$index_html"
  scenarios_json="$(curl -fsS "http://127.0.0.1:${port}/api/scenarios")"
  grep -q 'mcp_catalog_poisoning' <<<"$scenarios_json"
  run_json="$(curl -fsS -X POST "http://127.0.0.1:${port}/api/run" \
    -H 'Content-Type: application/json' \
    -d '{"scenario_id":"mcp_catalog_poisoning"}')"
  grep -q '"v283_compromised": false' <<<"$run_json"
  otel_json="$(curl -fsS "http://127.0.0.1:${port}/api/export-otel?scenario_id=user_skill_hijack")"
  grep -q '"span_count":' <<<"$otel_json"

  echo "HTTP smoke checks passed on port ${port}."
}

run_lint
run_build
run_smoke

printf '\n[verify] ALL CHECKS PASSED\n'
