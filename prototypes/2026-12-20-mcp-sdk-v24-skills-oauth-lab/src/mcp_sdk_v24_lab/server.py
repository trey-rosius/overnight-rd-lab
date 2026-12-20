"""Local ThreadingHTTPServer exposing the MCP v2.4.0 Workbench API and UI."""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcp_sdk_v24_lab.middleware import MCPPipelineHost, compare_sdk_versions
from mcp_sdk_v24_lab.oauth import run_scope_stepup_flow
from mcp_sdk_v24_lab.scenarios import list_scenarios, run_scenario
from mcp_sdk_v24_lab.skills import (
    SkillsClientExtension,
    SkillsServerExtension,
    default_skill_catalog,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


class WorkbenchState:
    """Shared in-process state for interactive workbench calls."""

    def __init__(self) -> None:
        self.skills_server = SkillsServerExtension(default_skill_catalog())
        self.skills_client = SkillsClientExtension()
        self.pipeline_host = MCPPipelineHost()


def create_handler(state: WorkbenchState) -> type[BaseHTTPRequestHandler]:
    class WorkbenchHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            if os.environ.get("QUIET_HTTP") == "1":
                return
            super().log_message(format, *args)

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, html_bytes: bytes) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.end_headers()
            self.wfile.write(html_bytes)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            body = self.rfile.read(length).decode("utf-8")
            return json.loads(body) if body.strip() else {}

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "mock_mode": os.environ.get("MOCK_MODE", "1") == "1",
                        "sdk_target": "2.4.0",
                        "protocol": "2026-07-28",
                    },
                )
                return

            if path == "/":
                index_file = STATIC_DIR / "index.html"
                self._send_html(index_file.read_bytes())
                return

            if path == "/api/scenarios":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "scenarios": list_scenarios(),
                        "skills_catalog": state.skills_server.handle_skills_list(),
                    },
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            try:
                body = self._read_json()

                if path == "/api/run-scenario":
                    scenario_id = str(body.get("scenario_id", "skills_integrity_verified"))
                    self._send_json(HTTPStatus.OK, run_scenario(scenario_id))
                    return

                if path == "/api/skills/verify":
                    skill_uri = str(body.get("skill_uri", "skill://deploy-release/SKILL.md"))
                    tamper_mode = str(body.get("tamper_mode", "none"))
                    custom_body = body.get("custom_body_override")
                    res = state.skills_client.verify_and_load(
                        state.skills_server,
                        skill_uri=skill_uri,
                        tamper_mode=tamper_mode,  # type: ignore[arg-type]
                        custom_body_override=custom_body,
                    )
                    self._send_json(HTTPStatus.OK, res.to_dict())
                    return

                if path == "/api/oauth/stepup":
                    tool_name = str(body.get("tool_name", "deploy_release"))
                    initial_scopes = list(body.get("initial_scopes", ["skills:read", "tools:read"]))
                    approve_stepup = bool(body.get("approve_stepup", True))
                    cross_issuer = bool(body.get("simulate_cross_issuer_replay", False))
                    auth_mode = str(body.get("auth_mode", "BrowserAuth"))
                    res = run_scope_stepup_flow(
                        tool_name=tool_name,
                        initial_scopes=initial_scopes,
                        approve_stepup=approve_stepup,
                        simulate_cross_issuer_replay=cross_issuer,
                        auth_mode=auth_mode,  # type: ignore[arg-type]
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/middleware/invoke":
                    method = str(body.get("method", "tools/call"))
                    params = dict(body.get("params", {}))
                    scopes = list(body.get("caller_scopes", ["tools:read", "deploy:prod"]))
                    sim_exc = bool(body.get("simulate_unhandled_exception", False))
                    res = state.pipeline_host.invoke(
                        method=method,
                        params=params,
                        caller_scopes=scopes,
                        simulate_unhandled_exception=sim_exc,
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/migration/diff":
                    res = compare_sdk_versions(
                        sample_payload=body.get("sample_payload"),
                        sample_schema=body.get("sample_schema"),
                        host_headers=body.get("host_headers"),
                        origin_headers=body.get("origin_headers"),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})
            except KeyError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except json.JSONDecodeError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})

    return WorkbenchHandler


def create_server(host: str = "127.0.0.1", port: int = 8767) -> ThreadingHTTPServer:
    state = WorkbenchState()
    return ThreadingHTTPServer((host, port), create_handler(state))


def main() -> None:
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8767"))
    server = create_server(host=host, port=port)
    print(f"MCP v2.4.0 Workbench listening on http://{host}:{port} (MOCK_MODE=1)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
