"""Zero-dependency HTTP server for the SkillSpector Workbench."""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .fixtures import FIXTURES, get_fixture
from .pipeline import is_mock_mode, scan_bundle
from .remediator import remediate_bundle
from .sarif import report_to_sarif

STATIC_DIR = Path(__file__).resolve().parent / "static"


class SkillSpectorHandler(BaseHTTPRequestHandler):
    """REST API + static workbench UI handler."""

    server_version = "SkillSpectorWorkbench/0.1"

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

    def _resolve_bundle(self, body: dict[str, Any]) -> tuple[str, dict[str, str]]:
        if "files" in body and isinstance(body["files"], dict):
            bundle_id = str(body.get("fixture_id") or "custom")
            files = {str(k): str(v) for k, v in body["files"].items()}
            return bundle_id, files
        if "fixture_id" in body and body["fixture_id"]:
            fx = get_fixture(str(body["fixture_id"]))
            return str(fx["id"]), dict(fx["files"])
        raise ValueError("Request must include either 'fixture_id' or 'files'")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "mode": "mock" if is_mock_mode() else "live",
                    "version": "0.1.0",
                    "fixtures": len(FIXTURES),
                },
            )
            return

        if parsed.path == "/api/fixtures":
            self._send_json(HTTPStatus.OK, {"fixtures": FIXTURES})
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

        try:
            if parsed.path == "/api/scan":
                bundle_id, files = self._resolve_bundle(body)
                include_advisory = bool(body.get("include_advisory", True))
                report = scan_bundle(files, include_advisory=include_advisory, bundle_id=bundle_id)
                self._send_json(HTTPStatus.OK, report)
                return

            if parsed.path == "/api/remediate":
                bundle_id, files = self._resolve_bundle(body)
                result = remediate_bundle(files, bundle_id=bundle_id)
                self._send_json(HTTPStatus.OK, result)
                return

            if parsed.path == "/api/sarif":
                bundle_id, files = self._resolve_bundle(body)
                include_advisory = bool(body.get("include_advisory", True))
                report = scan_bundle(files, include_advisory=include_advisory, bundle_id=bundle_id)
                self._send_json(HTTPStatus.OK, report_to_sarif(report))
                return
        except (KeyError, ValueError, TypeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {parsed.path}"})


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), SkillSpectorHandler)


def main() -> None:
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8765"))
    server = create_server(host=host, port=port)
    mode_flag = "1" if is_mock_mode() else "0"
    print(f"SkillSpector Workbench listening on http://{host}:{port} (MOCK_MODE={mode_flag})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
