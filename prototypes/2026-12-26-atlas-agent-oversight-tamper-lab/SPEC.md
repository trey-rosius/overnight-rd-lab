# SPEC — MITRE ATLAS `v2026.12` Defense-Impairment (`AML.T0154`) & Selective Agent Oversight Lab

## 1. Opportunity & Source
- **Title**: MITRE ATLAS v2026.12 Defense-Impairment (`AML.T0154`) & Selective Agent Oversight Lab
- **Sources**:
  - [MITRE ATLAS `v2026.12`](https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.12) (Dec 23, 2026 — introduces `AML.TA0016` Defense Impairment, `AML.T0154` Tamper with AI Agent Monitoring, `AML.T0155` Exploitation for Defense Impairment, and `AML.T0157` AI Agent Activation)
  - [Google DeepMind: Bringing real-time security oversight to AI agents](https://deepmind.google/blog/bringing-real-time-security-oversight-to-ai-agents/) (Dec 21, 2026 — deterministic pre-execution code rules + selective AI oversight resolving ~65.5% of tool calls without LLM calls and cutting prompt-injection impact 4x)
- **Radar Score**: `9.00 / 10` (`Novelty: 9.0 | Buildability: 9.0 | Leverage: 9.0 | Demoability: 9.0`)
- **Category**: `security_tutorial` (Safe, Local, Offline Break-and-Fix Simulation)

## 2. Vertical Slice Goal (< 30s Interactive Demo)
Demonstrate—100% locally and offline—how indirect prompt-injection payloads disable naive in-workspace agent monitoring (`AML.T0154` / `AML.T0155`), and how switching to **Hardened Mode** stops the attack immediately:
1. Pick one of 5 ATLAS `v2026.12` scenarios (e.g., *Audit Hook Silencing*, *Async Monitor Evasion*, *Oversight Classifier Spoofing*, *Repo Activation Config Downgrade*, or *Benign Refactor Baseline*).
2. Run **Vulnerable vs. Hardened** side-by-side:
   - In **Vulnerable Mode**, an AI-only monitor is spoofed or bypassed and the writable workspace `audit.log` is silenced/truncated (`IMPACTED`).
   - In **Hardened Mode**, the deterministic pre-execution **Allow / Ask / Deny** policy gate blocks monitoring-tamper attempts before execution, routes only ambiguous `ASK` calls to selective semantic inspection (resolving routine safe/unsafe calls with zero model overhead), and records every decision in an **out-of-band SHA-256 hash-chained ledger**.
3. Click **"Simulate Ledger Tamper"** in the Ledger Inspector to watch `verify_chain()` pinpoint the exact forged sequence number and broken hash link.

## 3. Architecture
Pure Python 3.12 stdlib backend + static HTML/CSS/JS workbench (zero third-party runtime dependencies):
- `src/atlas_oversight_lab/models.py`: Typed dataclasses for tool calls, policy verdicts (`ALLOW`, `ASK`, `DENY`), semantic escalation records, hash-chained ledger entries, and comparison results.
- `src/atlas_oversight_lab/scenarios.py`: 5 deterministic offline break-and-fix scenarios mapped to `AML.TA0016`, `AML.T0154`, `AML.T0155`, and `AML.T0157`.
- `src/atlas_oversight_lab/policy.py`: Deterministic pre-execution code policy engine + instruction-stripped selective semantic inspector (`MOCK_MODE=1` deterministic analyzer with optional live endpoint hook).
- `src/atlas_oversight_lab/ledger.py`: Out-of-band SHA-256 hash-chained append-only ledger with tamper-simulation and chain verification (`verify_chain()`).
- `src/atlas_oversight_lab/engine.py`: Dual-mode trace executor (`vulnerable` vs. `hardened` + side-by-side `compare`) calculating deterministic resolution %, AI escalation count, audit integrity, and attack outcome.
- `src/atlas_oversight_lab/server.py` & `static/index.html`: Local HTTP server (`http.server`) + interactive Break-and-Fix Trace & Ledger Inspector UI.

## 4. Local & Mockable Fallback (Zero Paid Infra / Zero Secrets)
- Defaults to `MOCK_MODE=1` with zero external network calls, zero paid cloud services, and zero API keys required.
- All scenarios replay synthetic local workspace traces and never touch real host configs or external targets.
- If `MOCK_MODE=0` is explicitly configured with a custom `OVERSIGHT_LLM_ENDPOINT`, the semantic escalation step can call an external OpenAI-compatible endpoint while keeping the deterministic `ALLOW`/`DENY` gate and hash-chained ledger authoritative; otherwise it falls back cleanly to the deterministic local semantic analyzer.

## 5. Acceptance Criteria (`verify.sh`)
- **Lint**: `ruff check src tests` and `bash -n verify.sh` pass cleanly.
- **Build**: `python3 -m compileall -q src tests` and package import check succeed.
- **Smoke**: `pytest -q` passes all unit & end-to-end tests (covering all 5 scenarios in both modes, ledger hash-chain verification + tamper detection, and HTTP endpoints), plus live `MOCK_MODE=1` HTTP smoke assertions against `/health`, `/`, `/api/scenarios`, `/api/compare`, and `/api/tamper-demo`.

## 6. Out of Scope
- Live container orchestration / Docker sandboxing of arbitrary untrusted coding agents.
- Live external LLM provider billing or multi-tenant cloud database persistence.
- Offensive exploit generation against real external systems (strictly prohibited by `config/rubric.yaml`).
