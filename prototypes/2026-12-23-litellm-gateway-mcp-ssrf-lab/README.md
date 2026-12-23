# LiteLLM AI Gateway & MCP OAuth SSRF Break-and-Fix Security Lab

A safe, strictly local, offline **AI Gateway & MCP Security Break-and-Fix Sandbox** modeling the December 18, 2026 BerriAI LiteLLM Proxy advisories (`GHSA-6g5v-v6mm-qqfv`, `GHSA-p8hg-wgxh-3m7x`, `GHSA-9wxp-g93x-vmcv`, and `GHSA-w3rf-r5cc-8jcg`).

> **Safety Notice**: All requests execute strictly against local `127.0.0.1` loopback stubs with synthetic `MOCK_*` placeholder tokens. No external network calls, live API keys, or `eval`/`exec` calls are used.

## One-Command Local Run

```bash
cd prototypes/2026-12-23-litellm-gateway-mcp-ssrf-lab
PYTHONPATH=src MOCK_MODE=1 python3 -m litellm_ssrf_lab
```

Then open `http://127.0.0.1:8765` in your browser to:
1. Toggle between **Vulnerable (`<= 1.114.0`)** and **Hardened (`1.114.1+ & Reverse-Proxy Controls`)**, or flip individual security controls.
2. Fire any of the 4 interactive attack vectors with editable headers, payloads, or MCP URLs.
3. Inspect the **Auth Middleware vs. Route Handler** body-parse differential, live loopback HTTP trace, SQLite spend ledger state, and unified remediation code diffs.

## Verification

```bash
./verify.sh
```

Runs `ruff check`, `bash -n`, `compileall`, `pytest -q`, and live `MOCK_MODE=1` HTTP smoke checks across `/health`, `/`, and `/api/simulate`.
