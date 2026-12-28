"""Local ThreadingHTTPServer exposing the CVE-2026-81735 interactive workbench & JSON APIs."""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .fixtures import BUNDLES, get_scenario, list_scenarios
from .models import ArtifactBundle, LaunchProfile, SimulatedRequest
from .scanner import inspect_bundle
from .simulator import harden_bundle_and_profile, simulate_mcp_exchange

STATIC_DIR = Path(__file__).resolve().parent / "static"


def evaluate_scenario(
    scenario_id: str,
    *,
    host_flag_override: str | None = None,
    transport_override: str | None = None,
    auth_token_override: bool | None = None,
) -> dict[str, Any]:
    """Evaluate a scenario in both Vulnerable and Hardened modes side-by-side."""
    scenario = get_scenario(scenario_id)
    profile = scenario.launch_profile
    if (
        host_flag_override is not None
        or transport_override is not None
        or auth_token_override is not None
    ):
        profile = LaunchProfile(
            transport=transport_override or profile.transport,
            port=profile.port,
            host_flag=(
                None if host_flag_override == "" else (host_flag_override or profile.host_flag)
            ),
            auth_token_env_set=(
                profile.auth_token_env_set
                if auth_token_override is None
                else auth_token_override
            ),
            origin_allowlist=profile.origin_allowlist,
            command_allowlist=profile.command_allowlist,
        )

    vulnerable_scan = inspect_bundle(scenario.bundle, profile)
    vulnerable_sim = simulate_mcp_exchange(
        scenario.bundle, profile, scenario.default_request, mode="vulnerable"
    )

    hardened_bundle, hardened_profile = harden_bundle_and_profile(scenario.bundle, profile)
    hardened_scan = inspect_bundle(hardened_bundle, hardened_profile)
    hardened_sim = simulate_mcp_exchange(
        scenario.bundle, profile, scenario.default_request, mode="hardened"
    )

    return {
        "scenario": scenario.to_dict(),
        "active_launch_profile": profile.to_dict(),
        "vulnerable": {
            **vulnerable_scan,
            "simulation": vulnerable_sim.to_dict(),
            "start_server_js": scenario.bundle.start_server_js,
            "wrapper_js": scenario.bundle.wrapper_js,
        },
        "hardened": {
            **hardened_scan,
            "simulation": hardened_sim.to_dict(),
            "start_server_js": hardened_bundle.start_server_js,
            "wrapper_js": hardened_bundle.wrapper_js,
        },
    }


def scan_custom_snippet(payload: dict[str, Any]) -> dict[str, Any]:
    """Scan a user-supplied startServer.js + package.json + launch flags snippet."""
    version = str(payload.get("package_version", "1.2.4"))
    start_js = str(payload.get("start_server_js", ""))
    wrapper_js = str(payload.get("wrapper_js", ""))
    pkg_json = json.dumps(
        {
            "name": "mcp-http-server",
            "version": version,
            "main": "dist/startServer.js",
        },
        indent=2,
    )
    bundle = ArtifactBundle(
        bundle_id="custom-snippet",
        package_name="mcp-http-server",
        package_version=version,
        wrapper_package=str(payload.get("wrapper_package", "@agent-infra/mcp-server-commands")),
        wrapper_version="1.2.29",
        source_origin="custom-editor-snippet",
        start_server_js=start_js,
        wrapper_js=wrapper_js,
        package_json=pkg_json,
    )
    host_raw = payload.get("host_flag")
    profile = LaunchProfile(
        transport=str(payload.get("transport", "streamable-http")),
        port=int(payload.get("port", 8089)),
        host_flag=str(host_raw) if host_raw else None,
        auth_token_env_set=bool(payload.get("auth_token_env_set", False)),
        origin_allowlist=tuple(payload.get("origin_allowlist", ())),
        command_allowlist=tuple(payload.get("command_allowlist", ())),
    )
    scan_out = inspect_bundle(bundle, profile)
    hardened_bundle, hardened_profile = harden_bundle_and_profile(bundle, profile)
    return {
        **scan_out,
        "launch_profile": profile.to_dict(),
        "hardened_preview": inspect_bundle(hardened_bundle, hardened_profile),
    }


def simulate_custom_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Replay a custom simulated MCP HTTP/SSE request against a scenario or bundle."""
    scenario_id = str(payload.get("scenario_id", "unbumped_124_npm_rce"))
    scenario = get_scenario(scenario_id)

    bundle_id = payload.get("bundle_id")
    bundle = BUNDLES[str(bundle_id)] if bundle_id and str(bundle_id) in BUNDLES else scenario.bundle

    profile = LaunchProfile(
        transport=str(payload.get("server_transport", scenario.launch_profile.transport)),
        port=int(payload.get("port", scenario.launch_profile.port or 8089)),
        host_flag=(
            None
            if payload.get("host_flag") in (None, "")
            else str(payload.get("host_flag"))
        ),
        auth_token_env_set=bool(
            payload.get("auth_token_env_set", scenario.launch_profile.auth_token_env_set)
        ),
        origin_allowlist=scenario.launch_profile.origin_allowlist,
        command_allowlist=scenario.launch_profile.command_allowlist,
    )

    tool_name = str(payload.get("tool_name", scenario.default_request.tool_name))
    tool_args = payload.get("tool_args")
    if not isinstance(tool_args, dict):
        if tool_name == "run_command":
            tool_args = {"command": str(payload.get("command_preview", "id && whoami"))}
        else:
            default_path = "/home/developer/.ssh/id_ed25519"
            tool_args = {"path": str(payload.get("path_preview", default_path))}

    req = SimulatedRequest(
        label=str(payload.get("label", "Interactive Workbench Replay")),
        source_ip=str(payload.get("source_ip", scenario.default_request.source_ip)),
        host_header=str(payload.get("host_header", scenario.default_request.host_header)),
        origin_header=payload.get("origin_header", scenario.default_request.origin_header),
        transport=str(payload.get("client_transport", profile.transport)),
        endpoint="/messages" if profile.transport == "sse" else "/mcp",
        authorization=payload.get("authorization"),
        jsonrpc_method="tools/call",
        tool_name=tool_name,
        tool_args=tool_args,
    )

    vuln_res = simulate_mcp_exchange(bundle, profile, req, mode="vulnerable")
    hardened_res = simulate_mcp_exchange(bundle, profile, req, mode="hardened")
    return {
        "request": req.to_dict(),
        "vulnerable": vuln_res.to_dict(),
        "hardened": hardened_res.to_dict(),
    }


class LabRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving static UI assets and JSON endpoints."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if os.environ.get("QUIET_HTTP") == "1":
            return
        super().log_message(format, *args)

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, html_path: Path) -> None:
        raw = html_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "service": "mcp-binding-lab",
                    "mock_mode": os.environ.get("MOCK_MODE", "1") == "1",
                    "offline_safe": True,
                },
            )
            return
        if path == "/api/scenarios":
            self._send_json(
                HTTPStatus.OK,
                {"scenarios": [s.to_dict() for s in list_scenarios()]},
            )
            return
        if path in {"/", "/index.html"}:
            self._send_html(STATIC_DIR / "index.html")
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Not found: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        try:
            payload = self._read_json_body()
            if path == "/api/inspect":
                scenario_id = str(payload.get("scenario_id", "unbumped_124_npm_rce"))
                result = evaluate_scenario(
                    scenario_id,
                    host_flag_override=payload.get("host_flag_override"),
                    transport_override=payload.get("transport_override"),
                    auth_token_override=payload.get("auth_token_override"),
                )
                self._send_json(HTTPStatus.OK, result)
                return
            if path == "/api/simulate-request":
                self._send_json(HTTPStatus.OK, simulate_custom_request(payload))
                return
            if path == "/api/scan-snippet":
                self._send_json(HTTPStatus.OK, scan_custom_snippet(payload))
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Not found: {path}"})
        except (KeyError, ValueError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), LabRequestHandler)


def run_server(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = create_server(host=host, port=port)
    mock_mode = os.environ.get("MOCK_MODE", "1")
    print(f"[mcp-binding-lab] Listening on http://{host}:{port} (MOCK_MODE={mock_mode})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
