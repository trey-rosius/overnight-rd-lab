# SPEC — PydanticAI v2.83.0 Guardrail Decision Telemetry & Authority-Framed MCP Sandbox

## Opportunity & Source
- **Title**: PydanticAI v2.83.0: Guardrail Decision Telemetry & Authority-Framed MCP Sandbox
- **Source**: [pydantic/pydantic-ai v2.83.0](https://github.com/pydantic/pydantic-ai/releases/tag/v2.83.0) (released Dec 19, 2026)
- **Radar Score**: `9.00 / 10` (`Novelty: 9.0 | Buildability: 9.0 | Leverage: 9.0 | Demoability: 9.0`)
- **Why Now**: Release `v2.83.0` unifies OpenTelemetry guardrail decision spans across `PromptInjectionDefender`, `DetectLoops`, `ToolBudgets`, `WrapUpAtLimits`, `Permissions`, `PlanMode`, and `ArtifactScanning` via `ctx.instrumentation` (`#14249`, `#18526`, `#18527`, `#18530`), enforces strict `<pyai:data>` no-authority framing and single-bridge routing for `'none'`-authority MCP servers and `'user'`-workspace `Skills` (`#14477`, `#14985`, `#18199`), and halts `CodeMode` immediately on `ToolBlocked` (`#18366`, `#18368`).

## Vertical Slice Goal
Provide a self-contained, local **Guardrail Telemetry & Authority-Boundary Inspector** demonstrable in `< 30 seconds`:
1. Select any of 4 realistic attack/failure scenarios (or paste a custom untrusted MCP catalog / `SKILL.md` payload).
2. Run a deterministic side-by-side comparison of **Legacy Unframed Execution** vs. **PydanticAI v2.83.0 Authority-Framed Execution**.
3. Inspect the exact `<pyai:data>` wire frame, `mcp_bridge_<server>` routing, `CodeMode` immediate `ToolBlocked` halt, and an interactive **OpenTelemetry Guardrail Decision Span Waterfall** (`ctx.instrumentation`).

## Architecture
- **Stack**: Pure Python 3.12 standard library (`dependencies = []`), `ThreadingHTTPServer` backend + zero-build dark-slate interactive HTML/JS UI, `ruff` + `pytest` verification.
- **Modules** (`src/pydantic_ai_guardrail_lab/`):
  - `telemetry.py`: `Span`, `CapabilityState`, and `InstrumentationRecorder` modeling `ctx.instrumentation` with parent-child OTEL spans, `attributed_capability_id`, `deciding_guard`, and OTel JSON export.
  - `authority.py`: `AuthorityLevel` (`operator` | `user` | `none`), `render_pyai_data_frame` (`<pyai:data>` escaping + no-authority preamble), `McpBridgeTool` single-bridge proxy for `'none'` MCP servers, and `SkillLoader` for `'user'`-workspace skills.
  - `guardrails.py`: `PromptInjectionDefender`, `DetectLoops`, `ToolBudgets`, `WrapUpAtLimits`, `Permissions` (`auto` / `read-only` / `strict` with DNS exfil, infra delete, and `read_only=False` checks), `ArtifactScanning`, `ToolBlocked`, and `CodeModeSandbox` (parallel `InputGuardrail` wait + immediate halt on `ToolBlocked`).
  - `scenarios.py`: Deterministic scripted agent trajectories (modeling `TestModel`/`FunctionModel` behavior) for 4 v2.83.0 scenarios plus custom payload evaluation.
  - `server.py` & `static/index.html`: Local web workbench (`/`, `/health`, `/api/scenarios`, `/api/run`, `/api/export-otel`).

## Local & Mockable Fallback
- Defaults to `MOCK_MODE=1` with deterministic scripted trajectories and zero external LLM API keys, zero live MCP network calls, and zero paid cloud infrastructure.
- All security scenarios run as safe, offline policy/framing simulations against synthetic payloads.

## Acceptance Criteria
- **Lint**: `ruff check src tests` exits `0` with zero warnings, and `bash -n verify.sh` passes.
- **Build**: `python3 -m compileall -q src tests` and package import succeed cleanly.
- **Smoke**: `pytest -q` passes all unit and E2E tests, and live `MOCK_MODE=1` HTTP smoke checks verify `/health`, `/`, `/api/scenarios`, `/api/run`, and `/api/export-otel`.

## Out of Scope
- Live calls to hosted OpenAI/Anthropic/Gemini models or external MCP servers.
- Persistent SQLite session compaction (`pax sessions compact`) or Temporal/DBOS durable task orchestration.
- Full AST/Monty sandbox execution of arbitrary untrusted Python code.
