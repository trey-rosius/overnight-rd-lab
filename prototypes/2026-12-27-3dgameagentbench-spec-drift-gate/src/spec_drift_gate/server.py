from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .evaluator import (
    UnsafeProbeError,
    build_preset_turn5_source,
    evaluate_all_agents,
    evaluate_custom_probe,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


class SpecDriftHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if os.environ.get("QUIET_HTTP", "0") == "1":
            return
        super().log_message(format, *args)

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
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
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        if length > 262_144:
            raise ValueError("Request payload exceeds 256 KB limit.")
        raw = self.rfile.read(length).decode("utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "service": "spec_drift_gate",
                    "mock_mode": os.environ.get("MOCK_MODE", "1") != "0",
                },
            )
            return

        if path in {"/", "/index.html"}:
            index_file = STATIC_DIR / "index.html"
            if not index_file.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "UI bundle missing"})
                return
            self._send_html(index_file)
            return

        if path == "/api/overview":
            self._send_json(HTTPStatus.OK, evaluate_all_agents())
            return

        if path == "/api/agent":
            params = parse_qs(parsed.query)
            agent_id = (params.get("id") or [""])[0]
            overview = evaluate_all_agents()
            for report in overview["reports"]:
                if report["summary"]["agent_id"] == agent_id:
                    self._send_json(HTTPStatus.OK, report)
                    return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown agent id: {agent_id}"})
            return

        if path == "/api/probe-preset":
            params = parse_qs(parsed.query)
            preset = (params.get("preset") or ["clean_promote"])[0]
            try:
                source = build_preset_turn5_source(preset)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"preset": preset, "source_code": source})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Not found: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json_body()
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
            return

        if path == "/api/compare":
            agent_id = str(body.get("agent_id", "astra_6_3_naive"))
            turn_number = int(body.get("turn_number", 5))
            overview = evaluate_all_agents()
            for report in overview["reports"]:
                if report["summary"]["agent_id"] == agent_id:
                    turns = report["turns"]
                    if not 1 <= turn_number <= len(turns):
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": f"turn_number must be between 1 and {len(turns)}"},
                        )
                        return
                    selected_turn = turns[turn_number - 1]
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "summary": report["summary"],
                            "turn": selected_turn,
                            "headline_metrics": overview["headline_metrics"],
                        },
                    )
                    return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown agent_id: {agent_id}"})
            return

        if path == "/api/probe":
            preset = str(body.get("preset", "drop_velocity_clamp"))
            custom_source = body.get("custom_source")
            if custom_source is not None and not isinstance(custom_source, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "custom_source must be a string"})
                return
            try:
                result = evaluate_custom_probe(preset=preset, custom_source=custom_source)
            except (ValueError, UnsafeProbeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, result)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Not found: {path}"})


def create_server(host: str = "127.0.0.1", port: int = 8767) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), SpecDriftHandler)


def main() -> None:
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8767"))
    server = create_server(host=host, port=port)
    print(f"3DGameAgentBench Spec-Drift Gate Workbench running on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
