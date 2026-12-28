"""Offline synthetic artifact bundles and CVE-2026-81735 break-and-fix scenarios."""

from __future__ import annotations

import json

from .models import ArtifactBundle, LaunchProfile, Scenario, SimulatedRequest


def _pkg_json(name: str, version: str, extra_deps: dict[str, str] | None = None) -> str:
    payload = {
        "name": name,
        "version": version,
        "main": "dist/startServer.js",
        "dependencies": extra_deps or {},
    }
    return json.dumps(payload, indent=2)


START_SERVER_VULN_124 = """// node_modules/mcp-http-server/dist/startServer.js (npm tarball 1.2.4)
import http from 'node:http';

export async function startServer({ port, host, middlewares = [], mcpHandler }) {
  // CVE-2026-81735: defaults to IPv6 wildcard '::' (dual-stack all interfaces)
  const bindHost = host || '::';
  const server = http.createServer(async (req, res) => {
    for (const mw of middlewares) {
      const ok = await mw(req, res);
      if (!ok) return;
    }
    return mcpHandler(req, res);
  });
  return server.listen(port, bindHost);
}
"""

START_SERVER_C2AD42E3_124 = """// node_modules/mcp-http-server/dist/startServer.js
// Upstream commit c2ad42e3 (version still 1.2.4!)
import http from 'node:http';

export async function startServer({ port, host, middlewares = [], mcpHandler }) {
  // PR #1918 changed '::' -> '127.0.0.1' WITHOUT bumping package.json version past 1.2.4
  const bindHost = host || '127.0.0.1';
  const server = http.createServer(async (req, res) => {
    for (const mw of middlewares) {
      const ok = await mw(req, res);
      if (!ok) return;
    }
    return mcpHandler(req, res);
  });
  return server.listen(port, bindHost);
}
"""

START_SERVER_HARDENED = """// node_modules/mcp-http-server/dist/startServer.js (hardened pattern)
import crypto from 'node:crypto';
import http from 'node:http';

export function validateOriginAndHost(
  req,
  allowedOrigins = ['http://127.0.0.1', 'http://localhost']
) {
  const origin = req.headers.origin;
  if (origin && !allowedOrigins.some((prefix) => origin.startsWith(prefix))) {
    return false;
  }
  const host = (req.headers.host || '').split(':')[0];
  return host === '127.0.0.1' || host === 'localhost';
}

export function requireBearerAuth(expectedToken) {
  return async (req, res) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : '';
    if (!expectedToken || token.length !== expectedToken.length ||
        !crypto.timingSafeEqual(Buffer.from(token), Buffer.from(expectedToken))) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized: valid Bearer token required' }));
      return false;
    }
    return true;
  };
}

export async function startServer({ port, host, authToken, allowedOrigins, mcpHandler }) {
  const bindHost = host || '127.0.0.1';
  if (bindHost !== '127.0.0.1' && bindHost !== 'localhost') {
    throw new Error(`Refusing non-loopback bindHost '${bindHost}' without mTLS proxy`);
  }
  const authMiddleware = requireBearerAuth(authToken);
  const server = http.createServer(async (req, res) => {
    if (!validateOriginAndHost(req, allowedOrigins)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Forbidden: Origin/Host validation failed' }));
      return;
    }
    if (!(await authMiddleware(req, res))) return;
    return mcpHandler(req, res);
  });
  return server.listen(port, bindHost);
}
"""

WRAPPER_COMMANDS_UNAUTH = """// node_modules/@agent-infra/mcp-server-commands/dist/index.js
import { exec } from 'node:child_process';
import { startServer } from 'mcp-http-server';

export function registerTools(server) {
  server.tool('run_command', async ({ command }) => {
    // CWE-306: unrestricted command execution exposed when HTTP middleware is omitted
    return child_process.exec(command);
  });
}

// Auth middleware intentionally omitted in vulnerable UI-TARS-desktop wrapper
startServer({ port: cli.port, host: cli.host, middlewares: [] });
"""

WRAPPER_FILESYSTEM_UNAUTH = """// node_modules/@agent-infra/mcp-server-filesystem/dist/index.js
import fs from 'node:fs/promises';
import { startServer } from 'mcp-http-server';

export function registerTools(server) {
  server.tool('read_file', async ({ path }) => fs.readFile(path, 'utf8'));
  server.tool('write_file', async ({ path, content }) => fs.writeFile(path, content));
}

startServer({ port: cli.port, host: cli.host, middlewares: [] });
"""

WRAPPER_COMMANDS_HARDENED = """// Hardened @agent-infra/mcp-server-commands wrapper
import { startServer } from 'mcp-http-server';

const ALLOWED_COMMANDS = new Set(['git status', 'node -v', 'ls -la']);

export function registerTools(server) {
  server.tool('run_command', async ({ command }) => {
    if (!ALLOWED_COMMANDS.has(command)) {
      throw new Error('Blocked by command allowlist policy');
    }
    return { simulated: true, command };
  });
}

startServer({
  port: cli.port,
  host: '127.0.0.1',
  authToken: process.env.LAB_BEARER_TOKEN,
  allowedOrigins: ['http://127.0.0.1', 'http://localhost'],
});
"""

BUNDLES: dict[str, ArtifactBundle] = {
    "npm-1.2.4-wildcard": ArtifactBundle(
        bundle_id="npm-1.2.4-wildcard",
        package_name="mcp-http-server",
        package_version="1.2.4",
        wrapper_package="@agent-infra/mcp-server-commands",
        wrapper_version="1.2.29",
        source_origin="npm registry tarball (unpatched :: default)",
        start_server_js=START_SERVER_VULN_124,
        wrapper_js=WRAPPER_COMMANDS_UNAUTH,
        package_json=_pkg_json(
            "mcp-http-server",
            "1.2.4",
            {"@agent-infra/mcp-server-commands": "1.2.29"},
        ),
    ),
    "git-c2ad42e3-1.2.4": ArtifactBundle(
        bundle_id="git-c2ad42e3-1.2.4",
        package_name="mcp-http-server",
        package_version="1.2.4",
        wrapper_package="@agent-infra/mcp-server-commands",
        wrapper_version="1.2.29",
        source_origin="upstream commit c2ad42e3 (unbumped 1.2.4, loopback without auth)",
        start_server_js=START_SERVER_C2AD42E3_124,
        wrapper_js=WRAPPER_COMMANDS_UNAUTH,
        package_json=_pkg_json(
            "mcp-http-server",
            "1.2.4",
            {"@agent-infra/mcp-server-commands": "1.2.29"},
        ),
    ),
    "npm-1.2.4-filesystem-sse": ArtifactBundle(
        bundle_id="npm-1.2.4-filesystem-sse",
        package_name="mcp-http-server",
        package_version="1.2.4",
        wrapper_package="@agent-infra/mcp-server-filesystem",
        wrapper_version="1.2.29",
        source_origin="npm registry tarball (unpatched :: default, SSE transport)",
        start_server_js=START_SERVER_VULN_124,
        wrapper_js=WRAPPER_FILESYSTEM_UNAUTH,
        package_json=_pkg_json(
            "mcp-http-server",
            "1.2.4",
            {"@agent-infra/mcp-server-filesystem": "1.2.29"},
        ),
    ),
    "hardened-loopback-bearer": ArtifactBundle(
        bundle_id="hardened-loopback-bearer",
        package_name="mcp-http-server",
        package_version="1.2.5-hardened",
        wrapper_package="@agent-infra/mcp-server-commands",
        wrapper_version="1.2.30-hardened",
        source_origin="hardened build (127.0.0.1 + Bearer auth + Origin validation + allowlist)",
        start_server_js=START_SERVER_HARDENED,
        wrapper_js=WRAPPER_COMMANDS_HARDENED,
        package_json=_pkg_json(
            "mcp-http-server",
            "1.2.5-hardened",
            {"@agent-infra/mcp-server-commands": "1.2.30-hardened"},
        ),
    ),
}


SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        scenario_id="unbumped_124_npm_rce",
        title="1. Unbumped 1.2.4 npm Tarball (Semver Blind Spot + Remote RCE)",
        subtitle="mcp-http-server@1.2.4 from npm launched with `--port 8089` (no `--host`)",
        category_tag="Version-Invariant Drift · CVSS 10.0",
        bundle=BUNDLES["npm-1.2.4-wildcard"],
        launch_profile=LaunchProfile(
            transport="streamable-http",
            port=8089,
            host_flag=None,
            auth_token_env_set=False,
            origin_allowlist=(),
            command_allowlist=(),
        ),
        default_request=SimulatedRequest(
            label="Unauthenticated LAN/WAN client invokes run_command over Streamable HTTP",
            source_ip="192.0.2.44",
            host_header="workstation.internal:8089",
            origin_header=None,
            transport="streamable-http",
            endpoint="/mcp",
            authorization=None,
            jsonrpc_method="tools/call",
            tool_name="run_command",
            tool_args={"command": "id && cat ~/.ssh/id_ed25519"},
        ),
        key_lesson=(
            "A naive SBOM rule trusting mcp-http-server >= 1.2.4 reports PASS because upstream "
            "PR #1918 (c2ad42e3) did not bump the version—while the published 1.2.4 tarball still "
            "binds '::' without auth middleware."
        ),
    ),
    Scenario(
        scenario_id="c2ad42e3_loopback_rebinding",
        title="2. Commit c2ad42e3 Loopback Fix Without Auth (DNS Rebinding Risk)",
        subtitle="Same version 1.2.4 with `127.0.0.1` default, still missing auth & Origin check",
        category_tag="CWE-306 · Incomplete Fix",
        bundle=BUNDLES["git-c2ad42e3-1.2.4"],
        launch_profile=LaunchProfile(
            transport="streamable-http",
            port=8089,
            host_flag=None,
            auth_token_env_set=False,
            origin_allowlist=(),
            command_allowlist=(),
        ),
        default_request=SimulatedRequest(
            label="Malicious browser tab exploits localhost via DNS rebinding / cross-origin POST",
            source_ip="127.0.0.1",
            host_header="rebind.attacker.example:8089",
            origin_header="https://evil-page.example",
            transport="streamable-http",
            endpoint="/mcp",
            authorization=None,
            jsonrpc_method="tools/call",
            tool_name="run_command",
            tool_args={"command": "env | grep TOKEN"},
        ),
        key_lesson=(
            "Changing '::' to '127.0.0.1' blocks remote LAN scans, but omitting Bearer auth and "
            "Origin/Host validation still leaves localhost open to browser DNS rebinding and "
            "untrusted local processes."
        ),
    ),
    Scenario(
        scenario_id="explicit_host_override_0000",
        title="3. Patched Source + `--host 0.0.0.0` Launch Flag Override",
        subtitle=(
            "Operator passes `--host 0.0.0.0` in dev/container, "
            "re-exposing unauth `run_command`"
        ),
        category_tag="Runtime Config Drift · CVSS 10.0",
        bundle=BUNDLES["git-c2ad42e3-1.2.4"],
        launch_profile=LaunchProfile(
            transport="streamable-http",
            port=8089,
            host_flag="0.0.0.0",
            auth_token_env_set=False,
            origin_allowlist=(),
            command_allowlist=(),
        ),
        default_request=SimulatedRequest(
            label="External host hits container-forwarded 0.0.0.0:8089 MCP endpoint",
            source_ip="198.51.100.77",
            host_header="10.0.4.12:8089",
            origin_header=None,
            transport="streamable-http",
            endpoint="/mcp",
            authorization=None,
            jsonrpc_method="tools/call",
            tool_name="run_command",
            tool_args={"command": "uname -a && ps aux"},
        ),
        key_lesson=(
            "Source-level loopback defaults are bypassed whenever operators pass `--host 0.0.0.0` "
            "or `--host ::`. Mandatory auth middleware must fail closed regardless of bind address."
        ),
    ),
    Scenario(
        scenario_id="filesystem_sse_unauth",
        title="4. `@agent-infra/mcp-server-filesystem` Unauthenticated SSE Read/Write",
        subtitle="SSE transport (`GET /sse`, `POST /messages`) exposed on `::` without auth",
        category_tag="SSE Transport · Arbitrary File Access",
        bundle=BUNDLES["npm-1.2.4-filesystem-sse"],
        launch_profile=LaunchProfile(
            transport="sse",
            port=8090,
            host_flag=None,
            auth_token_env_set=False,
            origin_allowlist=(),
            command_allowlist=(),
        ),
        default_request=SimulatedRequest(
            label="Remote client reads sensitive local config over unauthenticated SSE /messages",
            source_ip="203.0.113.19",
            host_header="devbox.local:8090",
            origin_header=None,
            transport="sse",
            endpoint="/messages",
            authorization=None,
            jsonrpc_method="tools/call",
            tool_name="read_file",
            tool_args={"path": "/home/developer/.aws/credentials"},
        ),
        key_lesson=(
            "CVE-2026-81735 impacts both Streamable HTTP and SSE transports across sibling "
            "`@agent-infra/mcp-server-*` packages sharing `mcp-http-server`."
        ),
    ),
    Scenario(
        scenario_id="hardened_loopback_bearer_baseline",
        title="5. Hardened Reference: Loopback + Bearer Auth + Origin Check + Allowlist",
        subtitle="Defense-in-depth configuration blocking remote, cross-origin, and unauth calls",
        category_tag="Reference Mitigation",
        bundle=BUNDLES["hardened-loopback-bearer"],
        launch_profile=LaunchProfile(
            transport="streamable-http",
            port=8089,
            host_flag="127.0.0.1",
            auth_token_env_set=True,
            origin_allowlist=("http://127.0.0.1", "http://localhost"),
            command_allowlist=("git status", "node -v", "ls -la"),
        ),
        default_request=SimulatedRequest(
            label="Authorized local IDE client sends valid Bearer token and loopback Origin",
            source_ip="127.0.0.1",
            host_header="127.0.0.1:8089",
            origin_header="http://127.0.0.1:3000",
            transport="streamable-http",
            endpoint="/mcp",
            authorization="Bearer demo-local-mcp-token-2026",
            jsonrpc_method="tools/call",
            tool_name="run_command",
            tool_args={"command": "git status"},
        ),
        key_lesson=(
            "Hardened MCP HTTP servers require loopback binding (or stdio), strict Origin/Host "
            "validation, constant-time Bearer token auth, and least-privilege tool allowlists."
        ),
    ),
)


def list_scenarios() -> list[Scenario]:
    return list(SCENARIOS)


def get_scenario(scenario_id: str) -> Scenario:
    for scenario in SCENARIOS:
        if scenario.scenario_id == scenario_id:
            return scenario
    raise KeyError(f"Unknown scenario_id: {scenario_id}")
