# SPEC — 3DGameAgentBench: Multi-Turn Spec-Drift & Cumulative Regression Gate

## 1. Opportunity & Source
- **Title**: 3DGameAgentBench: Multi-Turn Spec-Drift & Cumulative Regression Gate for Coding Agents
- **Sources**:
  - [`arXiv:2612.41291`](https://arxiv.org/abs/2612.41291) — *3DGameAgentBench: Multi-Turn Coding Agent Evaluation on Evolving Browser 3D Projects* (Dec 24–25, 2026)
  - [`suyoumo/3DGameAgentBench`](https://github.com/suyoumo/3DGameAgentBench) (Apache-2.0 runner/evaluator pushed Dec 25, 2026)
- **Radar Score**: `9.00 / 10` (`Novelty: 9.0 | Buildability: 9.0 | Leverage: 9.0 | Demoability: 9.0`)
- **Category**: `ai_agents`

## 2. Vertical Slice Goal (< 30s Interactive Demo)
Demonstrate—100% locally and offline—why evaluating coding agents only on the **final turn** of a multi-turn specification hides silent regressions, and how a **Cumulative Earlier-Turn Invariant Replay Gate** catches spec drift and flips leaderboard rankings:
1. Replay a **5-turn evolving project specification** (`Add Physics & State` → `Modify Combo Rule` → `Hide Debug HUD (Preserve Telemetry)` → `Refactor Engine Module` → `Withdraw Magnet Power-Up`).
2. Compare **Final-Turn-Only Evaluation** side-by-side against **Cumulative Earlier-Turn Invariant Replay** across 4 agent trajectories:
   - `Astra-6.3 (Naive Patcher)` passes `100%` of Turn 5 checks and ranks `#1` under Final-Turn-Only, yet silently broke Turn 1 gravity clamping and Turn 3 hidden state persistence (`BLOCKED` by Cumulative Gate).
   - `Astra-6.2 (Conservative Builder)` preserves all non-withdrawn historical invariants across all 5 turns and flips from `#2` to `#1 (PROMOTED)`.
3. Inspect turn-over-turn code diffs with **silent symbol deletions highlighted in red**, and trigger the **Custom Patch Probe** modal to simulate or repair spec-drift regressions in real time.

## 3. Architecture
Zero-dependency Python 3.12 stdlib backend + single-file HTML5/CSS/JS workbench:
- `src/spec_drift_gate/models.py`: Typed dataclasses for turns, invariant definitions, lifecycle states (`active`, `superseded`, `withdrawn`), AST/runtime check outcomes, gate decisions (`PROMOTE` / `BLOCK_DRIFT`), and leaderboard rank-flip comparisons.
- `src/spec_drift_gate/spec_timeline.py`: Canonical 5-turn evolving 3D Arena specification and 9 executable invariants covering core physics, state persistence, UI visibility vs. internal state separation, refactor compatibility, and clean feature withdrawal.
- `src/spec_drift_gate/agents.py`: 4 deterministic multi-turn agent trajectories (`astra_6_3_naive`, `astra_6_2_conservative`, `claude_ui_drift`, `gemini_withdraw_overreach`) containing real turn-by-turn Python `ArenaEngine` source snapshots and token/latency telemetry.
- `src/spec_drift_gate/evaluator.py`: AST structural analyzer (detecting silent symbol/method deletions across turns) + restricted sandboxed runtime invariant runner executing every active invariant from Turns `1..N`, plus `evaluate_custom_probe()` for live break-and-fix patch testing.
- `src/spec_drift_gate/server.py` & `static/index.html`: Local Python `http.server` exposing `/health`, `/api/overview`, `/api/agent`, `/api/compare`, and `/api/probe`, paired with a dark interactive workbench UI.

## 4. Local & Mockable Fallback (Zero Paid Infra / Zero Secrets)
- Defaults to `MOCK_MODE=1` with zero external network requests, zero Playwright browser downloads, zero paid cloud APIs, and zero secrets.
- Every invariant assertion runs deterministically in-process via Python AST validation and an isolated restricted-builtins execution sandbox.
- Optional `MOCK_MODE=0` (`AGENT_BENCH_LLM_ENDPOINT`) hook allows optional external patch synthesis while keeping the local deterministic cumulative invariant gate authoritative, falling back cleanly to `MOCK_MODE=1` fixtures when unconfigured.

## 5. Acceptance Criteria (`verify.sh`)
- **Lint**: `ruff check src tests` and `bash -n verify.sh` pass with zero errors.
- **Build**: `python3 -m compileall -q src tests` and `import spec_drift_gate` succeed.
- **Smoke**: `pytest -q` passes unit and end-to-end HTTP tests (covering 5-turn lifecycle transitions, rank-flip verification, silent symbol deletion detection, withdrawal boundary checks, and custom patch probe), plus live `MOCK_MODE=1` HTTP smoke assertions against `/health`, `/`, `/api/overview`, `/api/agent`, `/api/compare`, and `/api/probe`.

## 6. Out of Scope
- Live headless Chromium / WebGL Playwright rendering of full Three.js game builds.
- Calling paid frontier LLM APIs during CI or automated verification.
- Multi-user database storage or remote container orchestration.
