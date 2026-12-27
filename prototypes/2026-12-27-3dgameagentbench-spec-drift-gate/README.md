# 3DGameAgentBench: Multi-Turn Spec-Drift & Cumulative Regression Gate

Local, zero-dependency vertical slice inspired by [`arXiv:2612.41291` (`3DGameAgentBench`)](https://arxiv.org/abs/2612.41291). Demonstrates how coding agents that pass **100% of final-turn checks** frequently introduce **silent regressions** in earlier-turn invariants (physics bounds, state persistence, hidden telemetry, and withdrawal boundaries)—and how enforcing a **Cumulative Earlier-Turn Invariant Replay Gate** flips leaderboard rankings.

## Quickstart (Local, Zero Secrets, `MOCK_MODE=1`)

```bash
cd prototypes/2026-12-27-3dgameagentbench-spec-drift-gate
PYTHONPATH=src MOCK_MODE=1 python3 -m spec_drift_gate
```

Open `http://127.0.0.1:8767` in a browser.

## Verification

```bash
cd prototypes/2026-12-27-3dgameagentbench-spec-drift-gate
./verify.sh
```

## Key Capabilities
1. **5-Turn Evolving Spec Replay**: `Add Physics & Score` → `Modify Combo Rule` → `Hide Debug HUD (Keep Internal State)` → `Refactor Engine Module` → `Withdraw Magnet Power-Up`.
2. **Naive Final-Turn-Only vs. Cumulative Gate Comparison**: Shows why `Astra-6.3 (Naive Patcher)` ranks `#1` on final-turn checks (`100%` Turn 5 pass) yet gets `BLOCKED` when Turn 1–3 invariants are replayed, promoting `Astra-6.2 (Conservative Builder)` to `#1`.
3. **AST Silent-Deletion & Runtime Sandbox Evaluator**: Parses turn-by-turn Python `ArenaEngine` snapshots via `ast`, flags silently deleted methods/fields in red, and executes real behavioral invariants in an isolated sandbox.
4. **Interactive Custom Patch Probe**: Toggle realistic drift regressions or test custom patch code in the browser modal to watch the cumulative gate catch or promote changes live.
