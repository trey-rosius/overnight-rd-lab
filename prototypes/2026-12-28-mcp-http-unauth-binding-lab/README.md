# CVE-2026-81735: MCP HTTP Binding & Version-Invariant Supply-Chain Break-and-Fix Lab

A self-contained, **100% offline** break-and-fix security workbench demonstrating **CVE-2026-81735** (`CWE-306`, CVSS `10.0` Critical) in ByteDance `UI-TARS-desktop` / `@agent-infra/mcp-server-commands` / `mcp-http-server`.

## What It Demonstrates
1. **Version-Invariant Supply-Chain Drift (`1.2.4` Trap)**: Why naive semver SBOM rules (`mcp-http-server >= 1.2.4`) report a false-green `PASS` on published `1.2.4` npm tarballs that still default to `host || '::'`, while SHA-256 + AST/content fingerprinting distinguishes the unpatched tarball from upstream commit `c2ad42e3`.
2. **Vulnerable vs. Hardened Break-and-Fix Replay**: Compare unauthenticated remote `::` and browser DNS-rebinding attacks (`[SIMULATED_ONLY_NO_EXEC]`, zero live sockets or shell execution) against Hardened Mode (`127.0.0.1` loopback, `Origin`/`Host` anti-rebinding check, constant-time Bearer token auth, and command allowlists / `stdio`).
3. **Interactive Drift Scanner**: Paste or modify synthetic `startServer.js` + `package.json` snippets and CLI `--host` / `--transport` overrides to verify detection live.

## Quick Start (One Command)

```bash
MOCK_MODE=1 PYTHONPATH=src python3 -m mcp_binding_lab
```

Then open `http://127.0.0.1:8765` in your browser.

## Verification

```bash
./verify.sh
```

Runs `ruff check src tests`, `bash -n verify.sh`, `python3 -m compileall -q src tests`, `pytest -q`, and live `MOCK_MODE=1` HTTP smoke checks with automatic `trap` server cleanup.
