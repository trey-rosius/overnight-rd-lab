# PydanticAI v2.83.0: Guardrail Decision Telemetry & Authority-Framed MCP Sandbox

Local interactive workbench demonstrating **PydanticAI v2.83.0** guardrail telemetry (`ctx.instrumentation`), `<pyai:data>` authority framing, single-bridge `'none'`-authority MCP routing, `'user'`-workspace `Skills` isolation, and immediate `CodeMode` `ToolBlocked` halts.

Runs 100% locally in deterministic `MOCK_MODE=1` using only the Python 3.12 standard library (zero API keys, zero paid cloud infrastructure).

## Quick Start

```bash
cd prototypes/2026-12-21-pydantic-ai-guardrail-authority-lab
MOCK_MODE=1 PORT=4321 PYTHONPATH=src python3 -m pydantic_ai_guardrail_lab
```

Open `http://127.0.0.1:4321` in your browser to inspect:
1. **Untrusted MCP Catalog Poisoning** (`#14985`, `#14477`): Single-bridge routing + `<pyai:data>` framing vs. unframed prompt hijacking.
2. **User-Workspace Skill Hijack** (`#18199`, `#18533`, `#18530`): `'user'` `Skills` loaded strictly as data + `ArtifactScanning` + `Permissions` blocking `read_only=False` deletes.
3. **CodeMode `ToolBlocked` Immediate Halt** (`#18366`, `#18368`, `#18425`): Parallel `InputGuardrail` wait + immediate run termination when a nested tool raises `ToolBlocked`.
4. **Loop Detection & ToolBudget Wrap-Up** (`#16791`, `#18526`): Typed `CapabilityState` budget exhaustion + `DetectLoops` span waterfall.
5. **Custom Payload Sandbox**: Test your own untrusted MCP tool descriptions or `SKILL.md` snippets at `'none'`, `'user'`, or `'operator'` authority.

## Verify

```bash
./verify.sh
```

Runs `ruff check src tests`, `bash -n verify.sh`, `python3 -m compileall -q src tests`, `pytest -q`, and live HTTP smoke checks against `/health`, `/`, `/api/scenarios`, `/api/run`, and `/api/export-otel`.
