"""Zero-dependency HTTP server for CI/CD Trust-Boundary Break-and-Fix Workbench."""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .analyzer import REMEDIATION_CONTROLS, analyze_and_simulate
from .scenarios import SCENARIOS, get_scenario

STATIC_DIR = Path(__file__).resolve().parent / "static"


def is_mock_mode() -> bool:
    return os.environ.get("MOCK_MODE", "1").strip() != "0"


class TrustLabRequestHandler(BaseHTTPRequestHandler):
    """REST API + static UI handler for CI/CD Trust-Boundary Workbench."""

    server_version = "CIPRTrustLab/0.1"

    def log_message(self, format: str, *args: Any) -> None:
        if os.environ.get("QUIET_HTTP", "0") == "1":
            return
        super().log_message(format, *args)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html_bytes: bytes) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html_bytes)))
        self.end_headers()
        self.wfile.write(html_bytes)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON request body must be an object")
        return data

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "mode": "mock" if is_mock_mode() else "live",
                    "version": "0.1.0",
                    "scenarios": len(SCENARIOS),
                },
            )
            return

        if parsed.path == "/api/scenarios":
            self._send_json(
                HTTPStatus.OK,
                {
                    "scenarios": list(SCENARIOS.values()),
                    "controls": REMEDIATION_CONTROLS,
                },
            )
            return

        if parsed.path in {"/", "/index.html"}:
            index_file = STATIC_DIR / "index.html"
            if not index_file.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "UI asset missing"})
                return
            self._send_html(index_file.read_bytes())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {parsed.path}"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
            return

        if parsed.path == "/api/simulate":
            try:
                scenario_id = body.get("scenario_id")
                files = body.get("files")
                if not isinstance(files, dict):
                    if not scenario_id:
                        scenario_id = "workflow_run_gemini_cli"
                    sc = get_scenario(str(scenario_id))
                    files = sc["files"]

                controls = body.get("controls", [])
                if not isinstance(controls, list):
                    controls = []
                close_pr_immediately = bool(body.get("close_pr_immediately", True))

                result = analyze_and_simulate(
                    workflow_yaml=str(files.get("workflow_yaml", "")),
                    pyproject_toml=str(files.get("pyproject_toml", "")),
                    build_backend_py=str(files.get("build_backend_py", "")),
                    preview_config=str(files.get("preview_config", "")),
                    controls=[str(c) for c in controls],
                    close_pr_immediately=close_pr_immediately,
                )
                result["scenario_id"] = scenario_id
                result["mode"] = "mock" if is_mock_mode() else "live"
                self._send_json(HTTPStatus.OK, result)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Simulation error: {exc}"})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {parsed.path}"})


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), TrustLabRequestHandler)


def main() -> None:
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8765"))
    server = create_server(host=host, port=port)
    mode_flag = int(is_mock_mode())
    print(
        f"CI/CD Trust-Boundary Workbench listening on http://{host}:{port} "
        f"(MOCK_MODE={mode_flag})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
