# SPEC: LiteLLM AI Gateway & MCP OAuth SSRF Break-and-Fix Security Lab

## 1. Opportunity & Source
- **Title**: LiteLLM AI Gateway & MCP OAuth SSRF Break-and-Fix Security Lab
- **Sources**:
  - [GHSA-6g5v-v6mm-qqfv](https://github.com/BerriAI/litellm/security/advisories/GHSA-6g5v-v6mm-qqfv) (CVSS 9.9, CWE-436 — Mixed-Case `Content-Type` Parser Differential)
  - [GHSA-w3rf-r5cc-8jcg](https://github.com/BerriAI/litellm/security/advisories/GHSA-w3rf-r5cc-8jcg) (CVSS 8.8, CWE-943 — Untyped Spend-Log Query Injection to `proxy_admin`)
  - [GHSA-9wxp-g93x-vmcv](https://github.com/BerriAI/litellm/security/advisories/GHSA-9wxp-g93x-vmcv) (CVSS 8.2 — Unauthenticated `401` Guardrail Cost Budget DoS)
  - [GHSA-p8hg-wgxh-3m7x](https://github.com/BerriAI/litellm/security/advisories/GHSA-p8hg-wgxh-3m7x) (CVSS 7.5, CWE-918 — MCP OAuth `.well-known` Discovery SSRF)
- **Radar Score**: `9.15 / 10` (Novelty: 8.5 | Buildability: 9.5 | Leverage: 9.5 | Demoability: 9.0)
- **Why Now**: On Dec 18, 2026, BerriAI disclosed five critical advisories affecting LiteLLM Proxy (`<= 1.114.0`, patched in `1.108.33`, `1.112.9`, `1.113.7`, and `1.114.1+`), highlighted by the Cloud Security Alliance on Dec 20–21. Together they show how scoped virtual keys or unauthenticated callers can hijack upstream credentials, pivot through MCP OAuth discovery to cloud metadata, escalate to `proxy_admin`, or exhaust gateway budgets.

## 2. Vertical Slice Goal (< 30 Second Demo)
An engineer opens the local **LiteLLM AI Gateway & MCP Security Break-and-Fix Sandbox** (`http://127.0.0.1:8765`), toggles between **Vulnerable (`<= 1.114.0`)** and **Hardened (`1.114.1+` & Reverse-Proxy Controls)** (or toggles individual defensive controls), and fires any of the four safe local attack vectors:
1. **Mixed-Case `Content-Type` `api_base` Hijack (`GHSA-6g5v-v6mm-qqfv`)**: Sends `Content-Type: Application/X-WWW-Form-Urlencoded` with a JSON body containing `"api_base": "http://127.0.0.1:<stub>/attacker-capture"`. Side-by-side inspector displays `Auth Middleware Parse = {}` vs `Route Handler Parse = {"api_base": ...}` and shows synthetic `MOCK_UPSTREAM_OPENAI_KEY` leaking in Vulnerable mode vs `415/403 BLOCKED` in Hardened mode.
2. **MCP OAuth `.well-known` Discovery SSRF (`GHSA-p8hg-wgxh-3m7x`)**: Registers a local mock MCP server whose `/.well-known/oauth-authorization-server` metadata redirects/points `authorization_endpoint` to a simulated cloud IMDS stub (`169.254.169.254` mapped to loopback). Hardened mode blocks private/link-local IP targets and cross-host redirects before dispatch.
3. **Unauthenticated `401` Budget-DoS (`GHSA-9wxp-g93x-vmcv`)**: Sends an invalid Bearer token alongside `x-litellm-guardrail-cost: 150.00`. Vulnerable mode still debits the SQLite global spend ledger (`$100 -> $0` remaining, causing `429` DoS for legitimate keys); Hardened mode rejects `401` before any spend mutation and ignores client cost headers.
4. **Untyped Spend-Log Query Escalation (`GHSA-w3rf-r5cc-8jcg`)**: Sends a structured operator-injection filter (`{"user_id": {"$ne": null}, "promote_role": "proxy_admin"}`) to `/spend/logs`. Vulnerable mode promotes the virtual key to `proxy_admin` and previews an unsafe `custom_code` guardrail via read-only `ast.parse`; Hardened mode enforces strict string typing and parameterized SQLite queries.

## 3. Architecture
Zero external runtime dependencies (Python 3.12 standard library + SQLite + static HTML/CSS/JS):
- `src/litellm_ssrf_lab/config.py`: Hardening profiles, individual defensive control flags, and synthetic `MOCK_*` fixtures.
- `src/litellm_ssrf_lab/ledger.py`: Thread-safe SQLite spend ledger & key store (`virtual_keys`, `spend_logs`, `audit_events`) supporting resettable state, `401` spend mutation simulation, and typed vs. untyped filter inspection.
- `src/litellm_ssrf_lab/gateway.py`:
  - `MockLoopbackCluster`: Ephemeral `127.0.0.1` HTTP server hosting 4 isolated local stubs (`/upstream-provider`, `/attacker-capture`, `/malicious-mcp/.well-known/oauth-authorization-server`, `/imds/latest/meta-data/iam/security-credentials/mock-gateway-role`).
  - `GatewaySimulator`: Executes real local loopback HTTP interactions and middleware-vs-handler parsing differentials, recording every hop, header parse, IP/SSRF check, and ledger delta.
- `src/litellm_ssrf_lab/scenarios.py`: 4 advisory scenarios, default editable payloads, and `difflib` unified code-remediation diffs (`1.114.0` -> `1.114.1+`).
- `src/litellm_ssrf_lab/server.py` & `static/index.html`: Local `ThreadingHTTPServer` + interactive dark-mode trust-boundary UI.

## 4. Local & Mockable Fallback
- Runs 100% locally and offline in `MOCK_MODE=1` (default).
- Zero paid cloud infrastructure, zero external HTTP requests, zero real credentials, and zero `eval`/`exec` calls.
- All secrets and IMDS responses are synthetic placeholders (`MOCK_LITELLM_MASTER_KEY`, `MOCK_UPSTREAM_OPENAI_KEY`, `MOCK_IMDS_STS_TOKEN`).

## 5. Acceptance Criteria (`verify.sh`)
- **Lint**: `ruff check src tests` and `bash -n verify.sh` pass with zero errors.
- **Build**: `python3 -m compileall -q src tests` and `import litellm_ssrf_lab` succeed.
- **Smoke**:
  - `pytest -q` verifies all 4 attack vectors flip from `EXPOSED` in `vulnerable` mode to `BLOCKED` in `hardened` mode, plus HTTP E2E tests.
  - Live `MOCK_MODE=1` HTTP server starts, responds cleanly on `/health`, `/`, `/api/scenarios`, and `/api/simulate` for Vulnerable vs Hardened assertions, and cleans up via `trap`.

## 6. Out of Scope
- Live exploitation of external LiteLLM instances or real cloud metadata endpoints (`169.254.169.254`).
- Executing user-submitted `custom_code` guardrail strings (inspected strictly read-only via `ast.parse`).
- Running the full external LiteLLM Python package or Postgres/Redis dependencies.
