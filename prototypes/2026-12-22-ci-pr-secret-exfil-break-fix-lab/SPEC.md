# SPEC: CI/CD Trust-Boundary Break-and-Fix Workbench

## 1. Opportunity & Source
- **Title**: Unmerged-PR CI/CD Secret-Exfiltration Break-and-Fix Lab (`workflow_run`, Build Backends & Preview Builds)
- **Source**: [The Hacker News (Dec 21, 2026)](https://thehackernews.com/2026/12/attackers-run-malicious-code-in-gemini.html) — SafeDep, StepSecurity, and OX Security disclosures across two Dec 18–20 attack waves
- **Radar Score**: `9.15 / 10` (`cybersecurity` — Novelty: `8.5`, Buildability: `9.5`, Leverage: `9.5`, Demoability: `9.0`)
- **Why Now**: Attackers bypassed GitHub's Dec 2 `pull_request_target` restriction by opening and immediately closing unmerged fork PRs that still triggered privileged `workflow_run` jobs (exposing `GEMINI_API_KEY` in Gemini CLI), PEP 517 `_build_backend.py` install hooks (Genesis), and unprotected Vercel/Netlify preview builds (Supabase, tRPC, Excalidraw).

## 2. Vertical Slice Goal (`< 30s` Demo Flow)
1. Launch the local workbench (`MOCK_MODE=1`, zero network calls).
2. Pick one of 3 real-world attack vectors (`workflow_run` fork checkout, PEP 517 `_build_backend.py`, or unprotected fork preview deploy) — or paste custom workflow/config files.
3. Click **Simulate Unmerged Fork PR Trace** to watch an opened-and-closed fork PR traverse CI trust boundaries and reach `MOCK_*` secrets in a safe offline dry-run.
4. Toggle one-click hardening controls (artifact-only split, build-backend allowlist, environment approval gate, fork-preview gating) to inspect unified config diffs and verify the attack trace turns **BLOCKED** at the exact trust boundary.

## 3. Architecture
- **Zero-dependency Python 3.12** (`src/ci_pr_trust_lab/`):
  - `parsers.py`: Indentation-aware GitHub Actions YAML subset parser + stdlib `tomllib` (`pyproject.toml` / `netlify.toml`) + `json` (`vercel.json`) + AST scanner for PEP 517 build hooks.
  - `analyzer.py`: Trust-zone graph & deterministic dry-run simulator (`UNTRUSTED_FORK_PR` → `TRIGGER` → `EXEC_SINK` → `SECRET_SCOPE`), finding detector, remediation patch engine, and `difflib` unified diff generator.
  - `scenarios.py`: 3 multi-file synthetic break-and-fix scenarios modeled on the Dec 2026 disclosures.
  - `server.py` + `static/index.html`: Local `ThreadingHTTPServer` REST API (`/health`, `/api/scenarios`, `/api/simulate`) and interactive dark-mode trust-boundary UI.

## 4. Local & Mockable Fallback
- Defaults to `MOCK_MODE=1` with deterministic synthetic workflow YAML, `pyproject.toml`, preview configs, and placeholder tokens (`MOCK_GEMINI_API_KEY`, `MOCK_PYPI_PUBLISH_TOKEN`, `MOCK_VERCEL_DEPLOY_TOKEN`, `MOCK_SUPABASE_SERVICE_ROLE`).
- Zero GitHub API mutations, zero external network calls, zero paid cloud infrastructure, and zero real credentials.

## 5. Acceptance Criteria (`verify.sh`)
- **Lint**: `ruff check src tests` and `bash -n verify.sh` exit `0`.
- **Build**: `python3 -m compileall -q src tests` and package import check exit `0`.
- **Smoke**: `pytest -q` passes all parser, simulation, patch-diff, and E2E server tests; live `MOCK_MODE=1` server responds `200` on `/health`, `/`, `/api/scenarios`, and `/api/simulate` proving vulnerable runs report `EXPOSED` and hardened runs report `BLOCKED`.

## 6. Out of Scope
- Live GitHub repository scanning or automated PR creation against external repos.
- Executing untrusted build scripts inside Docker containers (simulation uses static AST + workflow graph tracing for safe, fast determinism).
- Full YAML 1.2 specification (anchors/aliases/tags beyond CI workflow constructs).
