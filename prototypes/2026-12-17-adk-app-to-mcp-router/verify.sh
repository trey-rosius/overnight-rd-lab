#!/usr/bin/env bash
# Verification script for prototypes/2026-12-17-adk-app-to-mcp-router.
# Derived from scripts/verify_template.sh. Exits non-zero on the first failing phase.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="${ROOT_DIR}/$(basename "${BASH_SOURCE[0]}")"
cd "$ROOT_DIR"

# Track any background process so it always cleans up on exit or signal.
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

ensure_venv() {
  if [[ ! -x ".venv/bin/pytest" || ! -x ".venv/bin/ruff" ]]; then
    log_phase "setup" "Bootstrapping .venv and installing editable package with dev extras..."
    uv venv .venv
    uv pip install --python .venv/bin/python -e ".[dev]"
  fi
}

# -----------------------------------------------------------------------------
# Phase 1: Lint / Static Checks
# -----------------------------------------------------------------------------
run_lint() {
  log_phase "lint" "Running ruff static checks and bash syntax validation..."
  .venv/bin/ruff check src tests
  bash -n "$SCRIPT_PATH"
}

# -----------------------------------------------------------------------------
# Phase 2: Build / Bytecode Compile & Import Smoke Check
# -----------------------------------------------------------------------------
run_build() {
  log_phase "build" "Compiling Python bytecode and verifying package imports..."
  .venv/bin/python -m compileall -q src tests
  CLASSIFIER_MODE=mock .venv/bin/python -c "import adk_mcp_router; from adk_mcp_router import classifier, workflow, server, demo_client; print('Import OK:', adk_mcp_router.__name__, server.TOOL_NAME)"
}

# -----------------------------------------------------------------------------
# Phase 3: Smoke Tests (100% offline mock mode, zero paid APIs)
# -----------------------------------------------------------------------------
run_smoke() {
  log_phase "smoke" "Running pytest suite and live MCP stdio demo client in mock mode..."
  CLASSIFIER_MODE=mock .venv/bin/pytest -q
  CLASSIFIER_MODE=mock .venv/bin/python -m adk_mcp_router.demo_client
}

# -----------------------------------------------------------------------------
# Execute All Phases
# -----------------------------------------------------------------------------
ensure_venv
run_lint
run_build
run_smoke

printf '\n[verify] ALL CHECKS PASSED\n'
