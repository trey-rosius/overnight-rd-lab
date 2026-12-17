#!/usr/bin/env bash
# Reusable verification template for Overnight Autonomous R&D Lab prototypes.
# Copy to `prototypes/YYYY-MM-DD-<slug>/verify.sh`, customize the phases below,
# and run `./verify.sh`. Exits non-zero on the first failing phase.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="${ROOT_DIR}/$(basename "${BASH_SOURCE[0]}")"
cd "$ROOT_DIR"

# Track any background process (e.g., local demo server) so it always cleans up.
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

# -----------------------------------------------------------------------------
# Phase 1: Lint / Static Checks
# -----------------------------------------------------------------------------
run_lint() {
  log_phase "lint" "Running static checks..."

  if [[ -f "package.json" ]]; then
    if node -e "const p=require('./package.json'); process.exit(p.scripts && p.scripts.lint ? 0 : 1)"; then
      npm run lint
      return
    fi
  fi

  if [[ -f "pyproject.toml" || -f "requirements.txt" ]]; then
    if command -v ruff >/dev/null 2>&1; then
      ruff check .
      return
    fi
    python3 -m compileall -q .
    return
  fi

  if [[ -f "go.mod" ]]; then
    go vet ./...
    return
  fi

  echo "No language-specific linter configured; verifying shell scripts syntax..."
  bash -n "$SCRIPT_PATH"
}

# -----------------------------------------------------------------------------
# Phase 2: Build / Typecheck
# -----------------------------------------------------------------------------
run_build() {
  log_phase "build" "Building project artifacts..."

  if [[ -f "package.json" ]]; then
    if node -e "const p=require('./package.json'); process.exit(p.scripts && p.scripts.build ? 0 : 1)"; then
      npm run build
      return
    fi
  fi

  if [[ -f "pyproject.toml" || -f "requirements.txt" ]]; then
    python3 -m compileall -q .
    return
  fi

  if [[ -f "go.mod" ]]; then
    go build ./...
    return
  fi

  echo "No separate build step required."
}

# -----------------------------------------------------------------------------
# Phase 3: Smoke Tests (must run locally with mockable fallbacks, zero paid APIs)
# -----------------------------------------------------------------------------
run_smoke() {
  log_phase "smoke" "Running local smoke tests..."

  if [[ -f "package.json" ]]; then
    if node -e "const p=require('./package.json'); process.exit(p.scripts && p.scripts.test ? 0 : 1)"; then
      npm test
      return
    fi
  fi

  if [[ -f "pyproject.toml" || -f "requirements.txt" ]]; then
    if command -v pytest >/dev/null 2>&1 && ls test_*.py tests/ >/dev/null 2>&1; then
      pytest -q
      return
    fi
  fi

  if [[ -f "go.mod" ]]; then
    go test ./...
    return
  fi

  # Replace with prototype-specific HTTP/CLI smoke assertions, e.g.:
  #   PORT=4319 MOCK_MODE=1 node server.js &
  #   SERVER_PID=$!
  #   sleep 1
  #   curl -fsS "http://127.0.0.1:${PORT}/health" | grep -q '"ok":true'
  echo "Template smoke check passed (customize run_smoke for prototype assertions)."
}

# -----------------------------------------------------------------------------
# Execute All Phases
# -----------------------------------------------------------------------------
run_lint
run_build
run_smoke

printf '\n[verify] ALL CHECKS PASSED\n'
