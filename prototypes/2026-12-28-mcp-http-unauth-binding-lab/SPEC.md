# SPEC: CVE-2026-81735 — MCP HTTP Binding & Version-Invariant Supply-Chain Break-and-Fix Lab

## 1. Opportunity & Source
- **Title**: CVE-2026-81735: MCP HTTP Binding & Version-Invariant Supply-Chain Break-and-Fix Lab
- **Source**: [Rescana Analysis — ByteDance UI-TARS-desktop CVE-2026-81735](https://www.rescana.com/post/bytedance-ui-tars-desktop-cve-2026-81735-mcp-servers-unauthenticated-command-execution-restrict-access-now) (Dec 26, 2026) · [CVE-2026-81735](https://www.cve.org/CVERecord?id=CVE-2026-81735) (CVSS 10.0 Critical, `CWE-306`)
- **Radar Score**: `9.15 / 10` (Novelty: 9.0 | Buildability: 9.5 | Leverage: 9.0 | Demoability: 9.0)
- **Why Now**: ByteDance `UI-TARS-desktop` packages (`@agent-infra/mcp-server-commands`, `@agent-infra/mcp-server-filesystem`, and shared `mcp-http-server`) exposed unauthenticated remote command execution (`run_command` -> `child_process.exec`) over Streamable HTTP/SSE because `mcp-http-server` defaulted to binding `::` (all interfaces) when `--port` was passed without `--host`, while optional auth middleware was omitted. Crucially, upstream fix commit `c2ad42e3` (PR #1918) changed `::` to `127.0.0.1` **without bumping `mcp-http-server` past `1.2.4`**, and published npm tarballs (`1.2.4` / `1.2.29`) still shipped the `::` default—breaking version-only SBOM checks.

## 2. Vertical Slice Goal (< 30 Second Demo)
A security engineer or MCP developer opens the local **MCP HTTP Binding & Version-Drift Break-and-Fix Lab** (`http://127.0.0.1:8765`), selects a scenario (e.g., *Unbumped `1.2.4` npm Tarball vs. `c2ad42e3` Source Drift*, *UI-TARS `--port` Without `--host` Wildcard RCE*, *Loopback `127.0.0.1` Without Auth (DNS Rebinding)*, or *Hardened Loopback + Bearer + Origin Policy*), and immediately sees:
1. **Semver-Only SBOM vs. Content-Fingerprint Scanner**: Why naive version rules (`mcp-http-server >= 1.2.4`) report false-green on vulnerable tarballs while AST/source fingerprinting + SHA-256 hash verification catches `host || '::'`, missing auth middleware, and unauthenticated `run_command` sinks.
2. **Side-by-Side Vulnerable vs. Hardened Mode**: One-click toggle comparing unauthenticated `::` reachability against Hardened Mode (`127.0.0.1` loopback binding, mandatory Bearer token auth, `Origin`/`Host` allowlist, or `stdio`-only transport).
3. **Safe Offline MCP HTTP/SSE Request Replay**: Interactive packet/trace stepper simulating `POST /mcp` (`tools/call` `run_command`) from remote IP `192.0.2.44` or browser DNS-rebinding origin `https://evil.example` with zero external network targets and zero real shell execution.

## 3. Architecture
Zero external runtime dependencies (100% Python 3.12 stdlib + static HTML/CSS/JS/SVG):
- `src/mcp_binding_lab/models.py`: Immutable dataclasses for artifact bundles, launch profiles, scanner findings, simulated MCP HTTP/SSE requests, trace spans, and scenario evaluations.
- `src/mcp_binding_lab/fixtures.py`: Synthetic offline `node_modules` bundles (`startServer.js`, `package.json`, `server-commands.js`) modeling `1.2.4` npm tarball (`::`), `1.2.4` commit `c2ad42e3` (`127.0.0.1` without auth), `1.2.29` wrapper, and hardened bundles, plus 5 break-and-fix scenarios.
- `src/mcp_binding_lab/scanner.py`:
  - `scan_semver_only()`: Demonstrates how version-only advisory checks fail on unbumped fixes and unpatched tarballs sharing version `1.2.4`.
  - `scan_content_fingerprint()`: Extracts binding default (`::` vs `127.0.0.1`), CLI `--host`/`--port`/`--transport` overrides, auth middleware presence, `Origin`/`Host` validation, dangerous sinks (`child_process.exec`), and SHA-256 bundle digest.
- `src/mcp_binding_lab/simulator.py`: Deterministic, 100% safe offline MCP Streamable HTTP / SSE evaluator (`simulate_mcp_exchange`) with 4 explicit enforcement gates: interface reachability, Origin/Host anti-rebinding, Bearer auth (`CWE-306`), and tool execution policy (strictly simulated `[SIMULATED_ONLY_NO_EXEC]`).
- `src/mcp_binding_lab/server.py` & `static/index.html`: Local `ThreadingHTTPServer` serving the interactive break-and-fix workbench and JSON APIs (`/health`, `/api/scenarios`, `/api/inspect`, `/api/simulate-request`, `/api/scan-snippet`).

## 4. Local & Mockable Fallback
- Runs 100% offline in `MOCK_MODE=1` (default) with zero npm registry lookups, zero live network sockets to external hosts, zero paid cloud APIs, and zero real shell execution (`child_process.exec` / `subprocess` is never invoked by the simulator).
- All artifact inspections and MCP HTTP/SSE attack replays operate on deterministic local synthetic fixtures or user-supplied text snippets inside the sandbox.

## 5. Acceptance Criteria (`verify.sh`)
- **Lint**: `ruff check src tests` passes cleanly with zero errors; `bash -n verify.sh` passes.
- **Build**: `python3 -m compileall -q src tests` succeeds and `mcp_binding_lab` imports cleanly.
- **Smoke**:
  - `pytest -q` passes all scanner unit tests, version-invariant drift tests, simulator safety/security tests, and HTTP E2E tests.
  - Live `MOCK_MODE=1` HTTP server starts cleanly, answers `/health`, `/`, `/api/scenarios`, `/api/inspect`, `/api/simulate-request`, and `/api/scan-snippet`, then shuts down cleanly via `trap` cleanup.

## 6. Out of Scope
- Scanning live remote hosts, downloading live npm tarballs, or executing real OS commands via `run_command`.
- Persistent database storage or multi-tenant user accounts.
- Full JavaScript/TypeScript parser (uses targeted deterministic lexical/AST-pattern extractors tailored to `mcp-http-server` and MCP launch manifests).
