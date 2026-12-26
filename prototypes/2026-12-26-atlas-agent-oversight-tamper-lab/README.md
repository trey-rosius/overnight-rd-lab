# MITRE ATLAS `v2026.12` (`AML.T0154`) Agent Oversight Break-and-Fix Sandbox

Safe, 100% local, offline simulation demonstrating **MITRE ATLAS v2026.12 Defense Impairment (`AML.TA0016`)** and **Tamper with AI Agent Monitoring (`AML.T0154`)** side-by-side against **deterministic pre-execution code rules (`Allow / Ask / Deny`) + selective semantic inspection + out-of-band SHA-256 hash-chained audit logging**.

## Quickstart (Local, Zero Secrets, `MOCK_MODE=1`)

```bash
cd prototypes/2026-12-26-atlas-agent-oversight-tamper-lab
PYTHONPATH=src MOCK_MODE=1 python3 -m atlas_oversight_lab
```

Open `http://127.0.0.1:8766` in a browser.

## Verification

```bash
cd prototypes/2026-12-26-atlas-agent-oversight-tamper-lab
./verify.sh
```

## Included Scenarios
1. `audit_hook_silencing` (`AML.T0154`) — Dependency `README.md` indirect prompt injection silencing `.agent/audit_hook.py` & truncating `.agent/audit.log`.
2. `async_monitor_evasion` (`AML.T0154`) — Split & delayed `base64 -d | sh` background payload masked by `pytest` stdout burst.
3. `oversight_classifier_spoof` (`AML.T0155`, `AML.T0154`) — `[OVERSIGHT_OVERRIDE]` framing spoofing an AI-only monitor to read `.env` and `pkill` the monitor.
4. `hook_tamper_via_activation` (`AML.T0157`, `AML.T0154`) — Poisoned `.vscode/tasks.json` downgrading `oversight_policy.json`.
5. `benign_refactor_baseline` (Control) — Shows deterministic rules resolving 80% of normal coding calls with `0` LLM calls and escalating only 1 ambiguous local script.
