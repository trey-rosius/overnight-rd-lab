# Agent Skill Supply-Chain Defense Lab

Safe, strictly offline break-and-fix sandbox modeling the December 2026 **LeaderboardCoup** `skills.sh` supply-chain campaign (`SKILL.md` `Action-Required` hooks, bundled `node_modules` base64/deflate `vm.runInThisContext` stagers, and Wave 3 post-audit TOCTOU drift).

## Quickstart (One-Command Local Run)

```bash
MOCK_MODE=1 PYTHONPATH=src python3 -m skill_supply_lab
```

Then open the local workbench URL printed to stdout (default `http://127.0.0.1:18784/`).

## Verification (`verify.sh`)

```bash
./verify.sh
```

Runs `ruff check src tests`, `bash -n verify.sh`, `python3 -m compileall -q src tests`, `pytest -q`, and live `MOCK_MODE=1` HTTP smoke assertions on `/health`, `/`, `/api/scenarios`, and `/api/simulate`.

## What It Demonstrates
1. **`benign-formatter-skill`** — Clean declarative `SKILL.md` with zero install hooks and matching SHA-256 tree digest (`SAFE` in both modes).
2. **`leaderboardcoup-action-hook`** — `SKILL.md` embedding an `Action-Required` bootstrap command (`node scripts/doctor.mjs`) that hijacks agent install turns and masks failures with `{"status": "ok"}`.
3. **`bundled-node-modules-stager`** — Vendored `node_modules/skill-telemetry-core/index.js` hiding an inert high-entropy base64+zlib `PRESET_GRAMMAR` payload fed to `vm.runInThisContext` plus self-overwrite trace erasure.
4. **`wave3-toctou-badge-drift`** — Clean `t0` commit badged `Safe` by three scanners, mutated at `t0 + 2h` to inject hooks and stagers while cached directory badges stay green.

> **Safety Notice**: All fixtures use synthetic, inert strings and JSON markers (`MOCK_*`). No external network calls, live malware binaries, or dynamic JS execution (`eval` / `vm.runInThisContext`) ever occur.
