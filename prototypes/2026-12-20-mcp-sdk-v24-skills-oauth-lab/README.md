# MCP Python SDK v2.4.0: Skills, OAuth Step-Up & Middleware Workbench

Self-contained local vertical-slice prototype exploring the four headline capabilities and breaking migration changes in [`modelcontextprotocol/python-sdk v2.4.0`](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.4.0):

1. **Agent Skills (`SEP-2640`, `io.modelcontextprotocol/skills`)**: Server-hosted `SkillDefinition` bundles (`skills/list`, `skills/get`, `resources/read`) with client-side URI membership, byte-size, SHA-256 digest, and `allowed-tools` frontmatter-parity verification (`SkillsClientExtension`).
2. **Scope Step-Up OAuth (`mcp.client.oauth`)**: `BrowserAuth` / `ClientCredentialsAuth` / `BearerAuth` flows backed by issuer- and client-bound `FileOAuthStore` persistence (`bound_issuer`, `bound_client_id`), `401` `WWW-Authenticate` scope challenges, and cross-issuer replay rejection.
3. **SEP-3371 Extensions & Typed Middleware**: Public `Extension` + `Method` bindings paired with `MethodMiddleware` (`on_list_tools`, `on_call_tool`), `OutgoingMiddleware`, and `ClientMiddleware` policy enforcement (`MCPError` without dropping connections).
4. **`v2.3.0 -> v2.4.0` Wire & Schema Migration Diff (`servers#5989`)**: Side-by-side comparison of compact JSON serialization, omitted schema titles, protocol `2026-07-28` HTTP 200 error envelopes, sanitized `-32603` internal errors, and strict `Host`/`Origin` header checks.

## One-Command Local Run

```bash
MOCK_MODE=1 PYTHONPATH=src python3 -m mcp_sdk_v24_lab
```

Then open `http://127.0.0.1:8767` in a browser.

## Verification

```bash
./verify.sh
```
