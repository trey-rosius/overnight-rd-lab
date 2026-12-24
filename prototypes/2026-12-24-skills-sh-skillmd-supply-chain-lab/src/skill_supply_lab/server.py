"""Local HTTP server for the Agent Skill Supply-Chain Defense Lab."""

from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from skill_supply_lab.config import LabConfig
from skill_supply_lab.fixtures import list_scenarios
from skill_supply_lab.simulator import simulate_install

_STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"


class LabRequestHandler(BaseHTTPRequestHandler):
    """Serves the interactive HTML UI and JSON simulation API."""

    config: LabConfig = LabConfig.from_env()

    def log_message(self, format: str, *args: Any) -> None:
        if not self.config.quiet_http:
            super().log_message(format, *args)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "mock_mode": self.config.mock_mode,
                    "scenarios_count": len(list_scenarios()),
                },
            )
            return

        if path == "/api/scenarios":
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "mock_mode": self.config.mock_mode, "scenarios": list_scenarios()},
            )
            return

        if path in {"/", "/index.html"}:
            if not _STATIC_INDEX.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "UI missing"})
                return
            self._send_html(HTTPStatus.OK, _STATIC_INDEX.read_text(encoding="utf-8"))
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown path: {path}"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/api/simulate":
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown path: {path}"})
            return

        content_length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(min(content_length, 262144))
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except json.JSONDecodeError as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Invalid JSON: {exc}"}
            )
            return

        scenario_id = str(payload.get("scenario_id", "leaderboardcoup-action-hook"))
        mode = str(payload.get("mode", "hardened"))
        overrides = payload.get("overrides")
        policy_overrides = payload.get("policy_overrides")

        try:
            result = simulate_install(
                scenario_id=scenario_id,
                mode=mode,
                overrides=overrides if isinstance(overrides, dict) else None,
                policy_overrides=policy_overrides if isinstance(policy_overrides, dict) else None,
            )
        except KeyError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
            return

        self._send_json(HTTPStatus.OK, {"ok": True, **result})


def create_server(config: LabConfig | None = None) -> ThreadingHTTPServer:
    cfg = config or LabConfig.from_env()

    class ConfiguredHandler(LabRequestHandler):
        config = cfg

    return ThreadingHTTPServer((cfg.host, cfg.port), ConfiguredHandler)


def run_server(config: LabConfig | None = None) -> None:
    cfg = config or LabConfig.from_env()
    server = create_server(cfg)
    print(
        f"Agent Skill Supply-Chain Defense Lab listening on "
        f"http://{cfg.host}:{cfg.port}/ (MOCK_MODE={int(cfg.mock_mode)})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
