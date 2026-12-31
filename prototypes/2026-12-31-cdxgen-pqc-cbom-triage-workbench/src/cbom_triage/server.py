"""Stdlib HTTP server exposing the CycloneDX 1.7 CBOM Triage Workbench."""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .fixtures import BASELINE_REPO_FILES, PATCHED_REPO_FILES
from .scanner import build_remediation_preview, scan_files

STATIC_DIR = Path(__file__).resolve().parent / "static"


class CbomHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the PQC CBOM Triage Workbench."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if os.getenv("QUIET_HTTP", "0") == "1":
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

    def _send_html(self, status: int, content: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)

        if parsed.path == "/health":
            mock_mode = os.getenv("MOCK_MODE", "1")
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "mode": "mock" if mock_mode == "1" else "local",
                    "spec_version": "1.7",
                    "cdxgen_parity": "v13.12.0",
                },
            )
            return

        if parsed.path == "/":
            index_path = STATIC_DIR / "index.html"
            if not index_path.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "index.html not found"})
                return
            self._send_html(HTTPStatus.OK, index_path.read_bytes())
            return

        if parsed.path == "/api/scan":
            policy = query.get("policy", ["strict"])[0]
            patched = query.get("patched", ["0"])[0] in {"1", "true", "yes"}
            try:
                files = PATCHED_REPO_FILES if patched else BASELINE_REPO_FILES
                state = "remediated" if patched else "baseline"
                report = scan_files(files, policy_mode=policy, workspace_state=state)
                self._send_json(HTTPStatus.OK, report.to_dict())
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if parsed.path == "/api/remediate":
            scope = query.get("scope", ["all"])[0]
            policy = query.get("policy", ["strict"])[0]
            try:
                result = build_remediation_preview(scope=scope, policy_mode=policy)
                self._send_json(HTTPStatus.OK, result)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if parsed.path == "/api/fixture-file":
            rel_path = query.get("path", [""])[0]
            patched = query.get("patched", ["0"])[0] in {"1", "true", "yes"}
            catalog = PATCHED_REPO_FILES if patched else BASELINE_REPO_FILES
            if rel_path not in catalog:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": f"Unknown fixture path: {rel_path}"},
                )
                return
            content = catalog[rel_path]
            self._send_json(
                HTTPStatus.OK,
                {
                    "path": rel_path,
                    "patched": patched,
                    "content": content,
                    "lines": content.splitlines(),
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Route not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        try:
            payload = self._read_json_body()
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
            return

        if parsed.path == "/api/scan":
            policy = str(payload.get("policy", "strict"))
            patched = bool(payload.get("patched", False))
            try:
                files = PATCHED_REPO_FILES if patched else BASELINE_REPO_FILES
                state = "remediated" if patched else "baseline"
                report = scan_files(files, policy_mode=policy, workspace_state=state)
                self._send_json(HTTPStatus.OK, report.to_dict())
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if parsed.path == "/api/remediate":
            scope = str(payload.get("scope", "all"))
            policy = str(payload.get("policy", "strict"))
            try:
                result = build_remediation_preview(scope=scope, policy_mode=policy)
                self._send_json(HTTPStatus.OK, result)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Route not found"})


def create_server(host: str = "127.0.0.1", port: int = 8731) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer instance."""
    return ThreadingHTTPServer((host, port), CbomHandler)


def run_server() -> None:
    """Start the local HTTP server using environment defaults."""
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8731"))
    server = create_server(host=host, port=port)
    mock_flag = os.getenv("MOCK_MODE", "1")
    print(f"CBOM PQC Triage Workbench listening on http://{host}:{port} (MOCK_MODE={mock_flag})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
