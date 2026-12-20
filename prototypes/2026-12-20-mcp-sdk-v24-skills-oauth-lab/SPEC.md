# SPEC: MCP Python SDK v2.4.0 — Agent Skills (SEP-2640), Scope Step-Up OAuth & Typed Middleware Sandbox

## 1. Opportunity & Source
- **Title**: MCP Python SDK v2.4.0: Agent Skills (SEP-2640), Scope Step-Up OAuth & Typed Middleware Sandbox
- **Source**: [modelcontextprotocol/python-sdk v2.4.0](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.4.0) (released Dec 18, 2026 at 23:33 UTC)
- **Radar Score**: `9.15 / 10` (Novelty: 9.0 | Buildability: 9.5 | Leverage: 9.0 | Demoability: 9.0)
- **Why Now**: `mcp==2.4.0` introduces four major platform shifts simultaneously: provisional **Agent Skills (`SEP-2640`)** with SHA-256 and byte-size manifest verification (`SkillsClientExtension`), a batteries-included `mcp.client.oauth` client (`BrowserAuth`, `OAuthApp`, `ClientCredentialsAuth`, `FileOAuthStore`) with scope step-up and issuer/client binding, public extension points (`SEP-3371` `Extension` + `Method`), and typed `MethodMiddleware` / `OutgoingMiddleware` hooks—alongside breaking `v2.3.0 -> v2.4.0` wire changes (compact JSON serialization, omitted schema titles, HTTP 200 handler errors on `2026-07-28`, and sanitized `-32603` internal errors) already driving downstream migration work (`modelcontextprotocol/servers#5989`).

## 2. Vertical Slice Goal (< 30 Second Demo)
A developer starts the local **MCP v2.4.0 Skills, OAuth Step-Up & Middleware Workbench** (`http://127.0.0.1:8767`) and can immediately exercise four interactive flows in under 30 seconds:
1. **SEP-2640 Skills Integrity & Frontmatter Drift Gate**: Request `skill://deploy-release/SKILL.md` cleanly (`VERIFIED`), then inject byte tampering, size mismatch, or `allowed-tools` frontmatter drift to watch `SkillsClientExtension` reject the bundle before it reaches an agent.
2. **OAuth Scope Step-Up & Issuer-Bound `FileOAuthStore`**: Call a privileged tool (`deploy_release` requiring `deploy:prod`) with a read-only token, trigger a `401` `WWW-Authenticate` scope challenge, execute an interactive PKCE scope step-up, persist `bound_issuer` + `bound_client_id`, and confirm cross-issuer token replay is rejected.
3. **SEP-3371 Extension & Typed `MethodMiddleware` / `OutgoingMiddleware`**: Watch an ordered JSON-RPC 2.0 middleware trace (`ClientMiddleware` -> `MethodMiddleware.on_call_tool` -> `OutgoingMiddleware`) enforce tool argument policies via `MCPError` (keeping the session alive) and stamp `_meta.audit` / `_meta.cost_credits`.
4. **`v2.3.0 -> v2.4.0` Wire & Schema Migration Diff (`servers#5989`)**: Compare indented vs. compact JSON payloads, Pydantic schema title stripping, sanitized `-32603` exception handling, and strict duplicate `Host`/`Origin` validation.

## 3. Architecture
100% Python 3.12 standard library + static HTML/CSS/JS (zero external PyPI runtime dependencies, zero network access required):
- `src/mcp_sdk_v24_lab/skills.py`: `SkillDefinition`, `SkillFileManifest`, `SkillsServerExtension` (`skills/list`, `skills/get`, `resources/read`), `SkillsClientExtension` (URI membership, byte-size, SHA-256 digest, and YAML frontmatter `allowed-tools` parity checks).
- `src/mcp_sdk_v24_lab/oauth.py`: `OAuthTokenRecord` (with `bound_issuer` and `bound_client_id`), `FileOAuthStore`, `MockOAuthAuthServer`, and `BrowserAuth` / `ClientCredentialsAuth` / `BearerAuth` step-up simulator.
- `src/mcp_sdk_v24_lab/middleware.py`: `Method`, `Extension` (`SEP-3371`), `MethodMiddleware` (`on_list_tools`, `on_call_tool`), `OutgoingMiddleware`, `ClientMiddleware`, `MCPError` session-preserving handler, and `compare_sdk_versions()` migration diff engine.
- `src/mcp_sdk_v24_lab/scenarios.py`: 5 deterministic pre-built scenarios showcasing every `v2.4.0` primitive and edge case.
- `src/mcp_sdk_v24_lab/server.py` & `static/index.html`: Local `ThreadingHTTPServer` + 4-panel interactive workbench UI.

## 4. Local & Mockable Fallback
- Runs 100% locally in `MOCK_MODE=1` (default) with zero paid cloud infrastructure, zero live OAuth identity providers, and zero external LLM API keys.
- All MCP JSON-RPC 2.0 frames, SHA-256 skill manifests, OAuth PKCE exchanges, and `FileOAuthStore` persistence operate deterministically in-process/tmp-dir.

## 5. Acceptance Criteria (`verify.sh`)
- **Lint**: `ruff check src tests` passes cleanly with zero errors; `bash -n verify.sh` passes.
- **Build**: `python3 -m compileall -q src tests` succeeds and `import mcp_sdk_v24_lab` succeeds.
- **Smoke**:
  - `pytest -q` passes all unit, security-gate (tamper rejection, cross-issuer rejection, middleware refusal), migration-diff, and HTTP E2E tests.
  - Live `MOCK_MODE=1` HTTP server starts cleanly, passes `/health`, `/`, `/api/scenarios`, `/api/skills/verify`, `/api/oauth/stepup`, `/api/middleware/invoke`, and `/api/migration/diff`, and shuts down cleanly via `trap`.

## 6. Out of Scope
- Live browser OAuth redirects against external third-party identity providers (GitHub, Google, Auth0).
- Live OpenTelemetry collector export over gRPC/HTTP.
- Multi-process stdio/HTTP transport fuzzing against external `modelcontextprotocol/servers` binaries.
