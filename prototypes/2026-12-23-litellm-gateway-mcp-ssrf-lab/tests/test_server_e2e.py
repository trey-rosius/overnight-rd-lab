"""HTTP end-to-end tests for the local LiteLLM AI Gateway & MCP Security Lab server."""

from __future__ import annotations

import json
import threading
import urllib.request
from typing import Any

import pytest

from litellm_ssrf_lab.server import LabThreadingHTTPServer, create_server


@pytest.fixture()
def live_server() -> tuple[str, LabThreadingHTTPServer]:
    srv = create_server(host="127.0.0.1", port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        yield base, srv
    finally:
        srv.shutdown()
        srv.server_close()
        srv.simulator.close()


def _get_json(url: str) -> tuple[int, dict[str, Any]]:
    with urllib.request.urlopen(url, timeout=3.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def _post_json(url: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=3.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def test_health_and_ui_routes(live_server: tuple[str, LabThreadingHTTPServer]) -> None:
    base, _ = live_server
    status, health = _get_json(f"{base}/health")
    assert status == 200
    assert health["ok"] is True
    assert health["mode"] == "mock"
    assert health["scenarios"] == 4

    with urllib.request.urlopen(f"{base}/", timeout=3.0) as resp:
        html = resp.read().decode("utf-8")
        assert resp.status == 200
        assert "LiteLLM AI Gateway &amp; MCP Security Break-and-Fix Sandbox" in html


def test_simulate_and_reset_e2e(live_server: tuple[str, LabThreadingHTTPServer]) -> None:
    base, _ = live_server
    status, scenarios_res = _get_json(f"{base}/api/scenarios")
    assert status == 200
    assert len(scenarios_res["scenarios"]) == 4

    for scenario_id in (
        "content_type_parser_differential",
        "mcp_oauth_discovery_ssrf",
        "unauth_401_budget_dos",
        "spend_log_query_escalation",
    ):
        st_v, vuln = _post_json(
            f"{base}/api/simulate",
            {"scenario_id": scenario_id, "mode": "vulnerable"},
        )
        assert st_v == 200
        assert vuln["outcome"] == "EXPOSED"

        st_h, hard = _post_json(
            f"{base}/api/simulate",
            {"scenario_id": scenario_id, "mode": "hardened"},
        )
        assert st_h == 200
        assert hard["outcome"] == "BLOCKED"

    st_r, reset_res = _post_json(f"{base}/api/reset", {})
    assert st_r == 200
    assert reset_res["ok"] is True
    assert reset_res["ledger"]["budget"]["exhausted"] is False
