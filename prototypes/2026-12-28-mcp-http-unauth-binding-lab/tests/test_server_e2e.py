"""End-to-end HTTP tests for the local ThreadingHTTPServer workbench."""

from __future__ import annotations

import json
import os
import threading
import urllib.request
from collections.abc import Iterator

import pytest

from mcp_binding_lab.server import create_server


@pytest.fixture()
def live_base_url() -> Iterator[str]:
    os.environ["QUIET_HTTP"] = "1"
    server = create_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=5) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def _post_json(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def test_health_and_ui_served(live_base_url: str) -> None:
    health = _get_json(f"{live_base_url}/health")
    assert health["ok"] is True
    assert health["offline_safe"] is True

    with urllib.request.urlopen(f"{live_base_url}/", timeout=5) as resp:
        html = resp.read().decode("utf-8")
        assert resp.status == 200
        assert "CVE-2026-81735" in html


def test_scenarios_inspect_simulate_and_snippet_endpoints(live_base_url: str) -> None:
    scenarios_payload = _get_json(f"{live_base_url}/api/scenarios")
    assert len(scenarios_payload["scenarios"]) == 5

    inspected = _post_json(
        f"{live_base_url}/api/inspect",
        {"scenario_id": "unbumped_124_npm_rce"},
    )
    assert inspected["vulnerable"]["semver_check"]["blind_spot"] is True
    assert inspected["vulnerable"]["fingerprint_check"]["cvss_score"] == 10.0
    assert inspected["vulnerable"]["simulation"]["status_label"] == "EXPLOITED_SIMULATED"
    assert inspected["hardened"]["simulation"]["status_label"] == "BLOCKED"

    replayed = _post_json(
        f"{live_base_url}/api/simulate-request",
        {
            "scenario_id": "c2ad42e3_loopback_rebinding",
            "source_ip": "127.0.0.1",
            "host_header": "127.0.0.1:8089",
            "origin_header": "https://evil.example",
            "tool_name": "run_command",
            "command_preview": "whoami",
        },
    )
    assert replayed["vulnerable"]["status_label"] == "EXPLOITED_SIMULATED"
    assert replayed["hardened"]["http_status"] == 403

    scanned = _post_json(
        f"{live_base_url}/api/scan-snippet",
        {
            "package_version": "1.2.4",
            "start_server_js": "const bindHost = host || '::';",
            "wrapper_js": "child_process.exec(cmd); startServer({ middlewares: [] });",
        },
    )
    assert scanned["semver_check"]["blind_spot"] is True
    assert scanned["fingerprint_check"]["version_drift_detected"] is True
