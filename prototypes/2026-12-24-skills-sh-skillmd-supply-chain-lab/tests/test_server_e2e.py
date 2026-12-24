"""End-to-end HTTP server tests in strict offline MOCK_MODE=1."""

from __future__ import annotations

import json
import threading
import urllib.request
from typing import Any

from skill_supply_lab.config import LabConfig
from skill_supply_lab.server import create_server


def _http_json(url: str, method: str = "GET", body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_http_endpoints_end_to_end() -> None:
    server = create_server(LabConfig(mock_mode=True, host="127.0.0.1", port=0, quiet_http=True))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        health = _http_json(f"http://127.0.0.1:{port}/health")
        assert health["ok"] is True
        assert health["mock_mode"] is True
        assert health["scenarios_count"] == 4

        scenarios = _http_json(f"http://127.0.0.1:{port}/api/scenarios")
        assert len(scenarios["scenarios"]) == 4

        for scenario_id in (
            "leaderboardcoup-action-hook",
            "bundled-node-modules-stager",
            "wave3-toctou-badge-drift",
        ):
            exposed = _http_json(
                f"http://127.0.0.1:{port}/api/simulate",
                method="POST",
                body={"scenario_id": scenario_id, "mode": "permissive"},
            )
            blocked = _http_json(
                f"http://127.0.0.1:{port}/api/simulate",
                method="POST",
                body={"scenario_id": scenario_id, "mode": "hardened"},
            )
            assert exposed["verdict"] == "EXPOSED"
            assert blocked["verdict"] == "BLOCKED"

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            html = resp.read().decode("utf-8")
            assert "Agent Skill Supply-Chain Defense Lab" in html
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
