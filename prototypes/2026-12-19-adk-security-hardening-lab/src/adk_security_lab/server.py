"""Local ThreadingHTTPServer for ADK v1.40.0 Security Hardening Break-and-Fix Lab."""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from adk_security_lab.guards import HARDENED_POLICY_SUMMARY, evaluate_vector
from adk_security_lab.scenarios import get_scenarios, run_full_suite

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"


class LabRequestHandler(BaseHTTPRequestHandler):
    """Serve static workbench UI and JSON security evaluation APIs."""

    server_version = "ADKSecurityLab/0.1"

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

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "mock_mode": os.environ.get("MOCK_MODE", "1") == "1",
                    "adk_baseline": "v1.39.1",
                    "adk_hardened": "v1.40.0",
                    "issue_ref": "google/adk-python#8745",
                },
            )
            return

        if path == "/":
            if not STATIC_INDEX.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "UI bundle missing"})
                return
            self._send_html(STATIC_INDEX.read_bytes())
            return

        if path == "/api/scenarios":
            self._send_json(
                HTTPStatus.OK,
                {
                    "scenarios": get_scenarios(),
                    "policies": HARDENED_POLICY_SUMMARY,
                },
            )
            return

        if path == "/api/suite":
            self._send_json(HTTPStatus.OK, run_full_suite())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/api/evaluate":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 262144))
            body = json.loads(raw.decode("utf-8") if raw else "{}")
        except (ValueError, UnicodeDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON body: {exc}"})
            return

        scenario_id = body.get("scenario_id")
        if scenario_id:
            match = next((s for s in get_scenarios() if s["id"] == scenario_id), None)
            if match is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": f"Unknown scenario_id: {scenario_id}"},
                )
                return
            vector = match["vector"]
            payload = dict(match["payload"])
            if isinstance(body.get("overrides"), dict):
                payload.update(body["overrides"])
            result = evaluate_vector(vector, payload).to_dict()
            result["scenario_id"] = scenario_id
            result["title"] = match["title"]
            self._send_json(HTTPStatus.OK, result)
            return

        vector = body.get("vector")
        payload = body.get("payload")
        if not isinstance(vector, str) or not isinstance(payload, dict):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Provide either 'scenario_id' or ('vector' + 'payload' dict)."},
            )
            return

        try:
            result = evaluate_vector(vector, payload).to_dict()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(HTTPStatus.OK, result)


def create_server(host: str = "127.0.0.1", port: int = 8766) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer instance."""
    return ThreadingHTTPServer((host, port), LabRequestHandler)


def main() -> None:
    os.environ.setdefault("MOCK_MODE", "1")
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8766"))
    server = create_server(host=host, port=port)
    print(f"ADK v1.40.0 Security Hardening Lab running at http://{host}:{port} (MOCK_MODE=1)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
