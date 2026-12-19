# SPEC: Google ADK Python v1.40.0 Security Hardening Break-and-Fix Lab

## 1. Opportunity & Source
- **Title**: Google ADK Python v1.40.0: Agent Tool & Config Security Hardening Break-and-Fix Lab
- **Source**: [google/adk-python v1.40.0 (#8745)](https://github.com/google/adk-python/releases/tag/v1.40.0) (released Dec 18, 2026)
- **Radar Score**: `9.03 / 10` (Novelty: 8.5 | Buildability: 9.5 | Leverage: 9.0 | Demoability: 9.0)
- **Why Now**: On Dec 18, 2026, Google ADK Python `v1.40.0` shipped an 8-part security hardening release (#8745) closing critical agent-boundary attack paths: SSRF IP-pinning & redirect blocking (`RestApiTool`, `OpenAPIToolset`, `load_web_page`, `ComputerUseToolset`), YAML/`ruamel` deserialization & private tool/toggle blocking in agent configs, whole-shell-token matching in `ExecuteBashTool`, and allowlist-restricted legacy v0 `events.actions` session unpickling. Builders upgrading from `v1.39.1` need an immediate, safe, visual way to verify why old tool boundaries fail and how the new `v1.40.0` guards stop each vector without breaking benign agent calls.

## 2. Vertical Slice Goal (< 30 Second Demo)
A developer opens the local **ADK v1.40.0 Security Break-and-Fix Lab** (`http://127.0.0.1:8766`), runs the one-click 8-case suite or selects any of the 4 attack vectors (or edits a live custom payload), and sees within seconds:
1. **Side-by-Side Execution Verdict**: **Vulnerable (`v1.39.1`-style)** (`EXPLOITED / BREACHED`) vs. **Hardened (`v1.40.0`-style)** (`BLOCKED` on attacks, `ALLOWED` on benign controls).
2. **Forensic Trace Inspector**: Exact HTTP redirect hops & DNS rebind resolution, YAML tag/gadget AST findings, `shlex` whole-shell token breakdown, and live `pickletools.genops()` opcode disassembly.
3. **Policy Diff & Remediation Panel**: Side-by-side comparison of the vulnerable `v1.39.1` rule vs. the `v1.40.0` (#8745) guard invariant.

## 3. Architecture
100% Python 3.12 standard library + static HTML/CSS/JS (zero external runtime dependencies, zero paid infra):
- `src/adk_security_lab/guards.py`: Side-by-side `VulnerableGuard` (`v1.39.1`-style) and `HardenedGuard` (`v1.40.0`-style) implementations for:
  1. `evaluate_ssrf(...)` — offline mock DNS + HTTP redirect simulator, CIDR blocklist, IP pinning, redirect blocking, and `allow_private_network_access` opt-in.
  2. `evaluate_yaml_config(...)` — structural YAML scanner detecting `!!python`/`!ruamel` tags, internal ADK toggles, execution gadgets, and private built-in tool names.
  3. `evaluate_bash_allowlist(...)` — `shlex` whole-shell-token matcher and shell metacharacter/substitution guard (never invokes a real shell).
  4. `evaluate_session_pickle(...)` — real pickle payload disassembler via `pickletools.genops()` + `RestrictedUnpickler` symbol allowlist (never executes `pickle.loads` on untrusted payloads).
- `src/adk_security_lab/scenarios.py`: 4 deterministic exploit vectors + 4 benign regression controls + `run_full_suite()`.
- `src/adk_security_lab/server.py` & `src/adk_security_lab/static/index.html`: Local `ThreadingHTTPServer` (`/health`, `/api/scenarios`, `/api/suite`, `/api/evaluate`, `/`) and interactive break-and-fix dashboard.

## 4. Local & Mockable Fallback
- Runs 100% locally and offline in `MOCK_MODE=1` (default) with zero external network requests, zero shell execution, zero unsafe `pickle.loads`, and zero API keys.
- All SSRF targets resolve against a deterministic in-memory DNS and HTTP redirect fixture table (`93.184.216.34`, `169.254.169.254`, `127.0.0.1`).
- Legacy session pickle exploit bytes are constructed deterministically in-memory and inspected strictly via `pickletools.genops()` static opcode analysis.

## 5. Acceptance Criteria (`verify.sh`)
- **Lint**: `ruff check src tests` passes cleanly with zero warnings/errors; `bash -n verify.sh` passes.
- **Build**: `python3 -m compileall -q src tests` succeeds and `import adk_security_lab` succeeds.
- **Smoke**:
  - `pytest -q` passes unit tests for all 4 vectors (exploit + benign + custom edge cases) and live HTTP E2E tests.
  - Live `MOCK_MODE=1` HTTP server starts, responds `200` on `/health`, `/`, `/api/scenarios`, `/api/suite`, and `/api/evaluate`, asserts `Vulnerable=EXPLOITED` & `Hardened=BLOCKED` across all 4 attack vectors with `0` benign false positives, and shuts down cleanly via `trap` cleanup.

## 6. Out of Scope
- Installing or executing live `google-adk` LLM agent loops against Gemini/Vertex AI endpoints.
- BigQuery SQL AST parser / Spanner `CREATE DATABASE` grammar validator (documented as complementary #8745 controls; focus here is the 4 core runtime tool/config/session boundaries).
- Scanning external hosts or executing real subprocesses.
