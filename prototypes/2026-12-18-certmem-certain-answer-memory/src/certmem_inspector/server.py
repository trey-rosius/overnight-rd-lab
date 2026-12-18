"""Zero-dependency HTTP server for the CertMem Conflict & Certain-Answer Inspector."""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .engine import CycleError
from .extractor import MockQueryTranslator, is_mock_mode, parse_session_transcript
from .scenarios import SCENARIOS, get_scenario, inspect_memory

STATIC_DIR = Path(__file__).resolve().parent / "static"


class CertMemRequestHandler(BaseHTTPRequestHandler):
    """REST API + static UI handler for CertMem Inspector."""

    server_version = "CertMemInspector/0.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy per-request logs when QUIET_HTTP=1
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
            self._send_json(HTTPStatus.OK, {"scenarios": SCENARIOS})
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

        if parsed.path == "/api/parse-session":
            transcript = str(body.get("transcript", ""))
            parsed_out = parse_session_transcript(transcript)
            self._send_json(HTTPStatus.OK, parsed_out)
            return

        if parsed.path == "/api/inspect":
            try:
                scenario_id = body.get("scenario_id")
                if scenario_id and "facts" not in body:
                    sc = get_scenario(str(scenario_id))
                    facts = sc["facts"]
                    rules = sc["rules"]
                    subject = sc["query_subject"]
                    attributes = sc["query_attributes"]
                else:
                    facts = list(body.get("facts", []))
                    rules = list(body.get("rules", []))
                    question = str(body.get("question", "")).strip()
                    if body.get("query_subject") and body.get("query_attributes") is not None:
                        subject = str(body["query_subject"])
                        attributes = [str(a) for a in body["query_attributes"]]
                    elif question:
                        subject, attributes = MockQueryTranslator().translate(question)
                    else:
                        subject = "user"
                        attributes = ["city"]

                num_shuffles = int(body.get("num_shuffles", 10))
                result = inspect_memory(
                    facts=facts,
                    rules=rules,
                    subject=subject,
                    attributes=attributes,
                    num_shuffles=num_shuffles,
                )
                result["mode"] = "mock" if is_mock_mode() else "live"
                self._send_json(HTTPStatus.OK, result)
            except (CycleError, KeyError, ValueError, TypeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {parsed.path}"})


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), CertMemRequestHandler)


def main() -> None:
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8765"))
    server = create_server(host=host, port=port)
    mode_flag = "1" if is_mock_mode() else "0"
    print(f"CertMem Inspector listening on http://{host}:{port} (MOCK_MODE={mode_flag})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
