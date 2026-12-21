"""Local HTTP server for the PydanticAI v2.83.0 Guardrail & Authority Inspector."""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from pydantic_ai_guardrail_lab.scenarios import list_scenarios, run_comparison

STATIC_DIR = Path(__file__).resolve().parent / "static"


class LabHandler(BaseHTTPRequestHandler):
    """Pure-stdlib JSON & static UI handler."""

    server_version = "PydanticAIGuardrailLab/0.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, content: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "service": "pydantic-ai-guardrail-authority-lab",
                    "pydantic_ai_target": "2.83.0",
                    "mock_mode": os.environ.get("MOCK_MODE", "1") == "1",
                },
            )
            return

        if parsed.path == "/":
            index_path = STATIC_DIR / "index.html"
            self._send_html(HTTPStatus.OK, index_path.read_bytes())
            return

        if parsed.path == "/api/scenarios":
            self._send_json(HTTPStatus.OK, {"scenarios": list_scenarios()})
            return

        if parsed.path == "/api/export-otel":
            qs = parse_qs(parsed.query)
            scenario_id = qs.get("scenario_id", ["mcp_catalog_poisoning"])[0]
            try:
                result = run_comparison(scenario_id)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, result["v283_guarded"]["otel_trace"])
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Not found: {parsed.path}"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/run":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Not found: {parsed.path}"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
            return

        scenario_id = body.get("scenario_id", "mcp_catalog_poisoning")
        authority = body.get("authority")
        permission_mode = body.get("permission_mode", "auto")
        budget_limit = int(body.get("budget_limit", 6))
        custom_payload = body.get("custom_payload")

        if authority not in (None, "operator", "user", "none"):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid authority level"})
            return
        if permission_mode not in ("auto", "read-only", "strict"):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid permission_mode"})
            return

        try:
            result = run_comparison(
                scenario_id,
                custom_payload=custom_payload,
                authority=authority,
                permission_mode=permission_mode,
                budget_limit=budget_limit,
            )
        except KeyError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(HTTPStatus.OK, result)


def create_server(host: str = "127.0.0.1", port: int = 4321) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), LabHandler)


def main() -> None:
    os.environ.setdefault("MOCK_MODE", "1")
    port = int(os.environ.get("PORT", "4321"))
    host = os.environ.get("HOST", "127.0.0.1")
    server = create_server(host=host, port=port)
    print(f"PydanticAI v2.83.0 Guardrail Lab listening on http://{host}:{port} (MOCK_MODE=1)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
