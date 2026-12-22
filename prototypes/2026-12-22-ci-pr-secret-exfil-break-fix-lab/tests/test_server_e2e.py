"""End-to-end HTTP tests for CI/CD Trust-Boundary Workbench server."""

from __future__ import annotations

import json
import os
import threading
import urllib.request

from ci_pr_trust_lab.server import create_server


def _http_json(url: str, payload: dict | None = None) -> tuple[int, dict]:
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def test_server_endpoints_e2e(monkeypatch) -> None:
    monkeypatch.setenv("MOCK_MODE", "1")
    monkeypatch.setenv("QUIET_HTTP", "1")
    server = create_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        status, health = _http_json(f"http://127.0.0.1:{port}/health")
        assert status == 200
        assert health["ok"] is True
        assert health["mode"] == "mock"
        assert health["scenarios"] == 3

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            html = resp.read().decode("utf-8")
            assert resp.status == 200
            assert "CI/CD Trust-Boundary Break-and-Fix Workbench" in html

        status, sc_data = _http_json(f"http://127.0.0.1:{port}/api/scenarios")
        assert status == 200
        assert len(sc_data["scenarios"]) == 3

        status, exposed = _http_json(
            f"http://127.0.0.1:{port}/api/simulate",
            {"scenario_id": "workflow_run_gemini_cli", "controls": []},
        )
        assert status == 200
        assert exposed["outcome"] == "EXPOSED"
        assert "MOCK_GEMINI_API_KEY" in exposed["exposed_secrets"]

        status, blocked = _http_json(
            f"http://127.0.0.1:{port}/api/simulate",
            {
                "scenario_id": "workflow_run_gemini_cli",
                "controls": ["artifact_only_split", "env_approval_gate", "token_least_privilege"],
            },
        )
        assert status == 200
        assert blocked["outcome"] == "BLOCKED"
        assert blocked["exposed_secrets"] == []
        assert os.environ.get("MOCK_MODE") == "1"
    finally:
        server.shutdown()
        server.server_close()
