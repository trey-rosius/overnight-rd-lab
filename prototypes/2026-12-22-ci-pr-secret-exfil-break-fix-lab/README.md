# CI/CD Trust-Boundary Break-and-Fix Workbench

Safe, 100% offline break-and-fix simulator modeling the December 2026 wave of unmerged-PR CI/CD secret-exfiltration attacks (`workflow_run` fork checkouts, PEP 517 `_build_backend.py` install hooks, and unprotected fork preview builds).

## Quickstart (One Command)

```bash
cd prototypes/2026-12-22-ci-pr-secret-exfil-break-fix-lab
MOCK_MODE=1 PYTHONPATH=src python3 -m ci_pr_trust_lab
```

Then open `http://127.0.0.1:8765` in your browser.

## Run Verification Harness

```bash
cd prototypes/2026-12-22-ci-pr-secret-exfil-break-fix-lab
./verify.sh
```

## Scenarios Included
1. **`workflow_run` Fork Checkout (`Gemini CLI` pattern)** — An unmerged fork PR is opened and immediately closed, triggering a privileged `workflow_run` job that checks out `head_sha` alongside `MOCK_GEMINI_API_KEY`.
2. **PEP 517 `_build_backend.py` Hook (`Genesis` pattern)** — A fork PR alters `pyproject.toml` `build-backend` and `backend-path`; running `pip install -e .` in a secret-bearing job executes untrusted Python at install time.
3. **Unprotected Fork Preview Build (`Supabase / tRPC / Excalidraw` pattern)** — Fork PRs execute `buildCommand` with `MOCK_VERCEL_DEPLOY_TOKEN` and `MOCK_SUPABASE_SERVICE_ROLE` exposed in preview build env.

## Environment Variables
See `.env.example` — all defaults run locally in `MOCK_MODE=1` with placeholder tokens only.
