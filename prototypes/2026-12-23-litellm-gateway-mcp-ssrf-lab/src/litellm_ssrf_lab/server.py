"""Zero-dependency HTTP server and REST API for the LiteLLM Security Lab."""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__
from .config import CONTROL_CATALOG, GatewayControls, is_mock_mode
from .gateway import GatewaySimulator
from .scenarios import SCENARIOS

STATIC_DIR = Path(__file__).resolve().parent / "static"


class LabThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying a shared GatewaySimulator instance."""

    def __init__(self, server_address: tuple[str, int], simulator: GatewaySimulator) -> None:
        self.simulator = simulator
        super().__init__(server_address, LabRequestHandler)


class LabRequestHandler(BaseHTTPRequestHandler):
    """REST API + interactive workbench UI handler."""

    server_version = "LiteLLMSSRFLab/0.1"
    server: LabThreadingHTTPServer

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
            raise ValueError("Request body must be a JSON object")
        return data

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "mode": "mock" if is_mock_mode() else "live",
                    "version": __version__,
                    "scenarios": len(SCENARIOS),
                    "stub_port": self.server.simulator.cluster.port,
                },
            )
            return

        if parsed.path == "/api/scenarios":
            self._send_json(
                HTTPStatus.OK,
                {
                    "scenarios": SCENARIOS,
                    "controls": CONTROL_CATALOG,
                    "stub_origin": self.server.simulator.cluster.base_url,
                    "ledger": self.server.simulator.ledger.snapshot(),
                },
            )
            return

        if parsed.path == "/api/state":
            self._send_json(
                HTTPStatus.OK,
                {
                    "stub_origin": self.server.simulator.cluster.base_url,
                    "ledger": self.server.simulator.ledger.snapshot(),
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

        if parsed.path == "/api/reset":
            snapshot = self.server.simulator.ledger.reset()
            self._send_json(HTTPStatus.OK, {"ok": True, "ledger": snapshot})
            return

        if parsed.path == "/api/simulate":
            scenario_id = str(body.get("scenario_id", "")).strip()
            mode = body.get("mode")
            controls_list = body.get("controls")
            if controls_list is not None and not isinstance(controls_list, list):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "controls must be a list"})
                return
            overrides = body.get("overrides") or {}
            if not isinstance(overrides, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "overrides must be an object"})
                return

            controls = GatewayControls.from_payload(
                mode=str(mode) if mode is not None else None,
                controls=[str(c) for c in controls_list] if controls_list is not None else None,
            )
            try:
                result = self.server.simulator.simulate(scenario_id, controls, overrides)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, result)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {parsed.path}"})


def create_server(host: str = "127.0.0.1", port: int = 8765) -> LabThreadingHTTPServer:
    simulator = GatewaySimulator()
    return LabThreadingHTTPServer((host, port), simulator)


def run_server() -> None:
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8765"))
    server = create_server(host=host, port=port)
    mock_flag = "1" if is_mock_mode() else "0"
    stub_url = server.simulator.cluster.base_url
    print(
        f"LiteLLM AI Gateway & MCP Security Lab listening on "
        f"http://{host}:{server.server_address[1]} "
        f"(MOCK_MODE={mock_flag}, loopback_stub={stub_url})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        server.simulator.close()
