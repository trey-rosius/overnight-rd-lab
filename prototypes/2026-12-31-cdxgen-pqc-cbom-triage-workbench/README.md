# CycloneDX v13.12 CBOM: Entry-Point Call-Path & PQC Config-vs-Code Triage Workbench

Local, offline vertical-slice prototype inspired by [`cdxgen v13.12.0`](https://github.com/cdxgen/cdxgen/releases/tag/v13.12.0) CycloneDX 1.7 CBOM capabilities and Pre-Q-Day P-256 CA chain tracking.

## Quickstart (Local, Zero Cloud, `MOCK_MODE=1`)

```bash
cd prototypes/2026-12-31-cdxgen-pqc-cbom-triage-workbench
PYTHONPATH=src MOCK_MODE=1 python3 -m cbom_triage
```

Then open `http://127.0.0.1:8731` in your browser.

### Optional Environment Variables

Copy `.env.example` if overriding defaults:
- `HOST` (default `127.0.0.1`)
- `PORT` (default `8731`)
- `MOCK_MODE` (default `1` — runs offline deterministic scanner and simulated registry-egress checks)

## Verification

```bash
./verify.sh
```

Runs:
1. **Lint**: `ruff check src tests` and `bash -n verify.sh`
2. **Build**: `python3 -m compileall -q src tests` and package import check
3. **Smoke**: `pytest -q` plus live `MOCK_MODE=1` HTTP checks against `/health`, `/`, `/api/scan`, `/api/remediate`, and `/api/fixture-file`
