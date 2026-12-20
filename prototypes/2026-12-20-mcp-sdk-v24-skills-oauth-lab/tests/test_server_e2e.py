"""HTTP end-to-end tests against the local ThreadingHTTPServer."""

from __future__ import annotations

import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from mcp_sdk_v24_lab.server import create_server


@pytest.fixture()
def live_server() -> str:
    server: ThreadingHTTPServer = create_server(host="127.0.0.1", port=0)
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
        return json.loads(resp.read().decode("utf-8"))


def _post_json(url: str, payload: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_server_health_and_ui(live_server: str) -> None:
    health = _get_json(f"{live_server}/health")
    assert health["ok"] is True
    assert health["sdk_target"] == "2.4.0"

    with urllib.request.urlopen(f"{live_server}/", timeout=5) as resp:
        html = resp.read().decode("utf-8")
    assert "MCP Python SDK v2.4.0 Workbench" in html


def test_server_api_endpoints(live_server: str) -> None:
    scenarios = _get_json(f"{live_server}/api/scenarios")
    assert len(scenarios["scenarios"]) == 5

    verified = _post_json(
        f"{live_server}/api/skills/verify",
        {"skill_uri": "skill://deploy-release/SKILL.md", "tamper_mode": "none"},
    )
    assert verified["verdict"] == "VERIFIED"

    rejected = _post_json(
        f"{live_server}/api/skills/verify",
        {"skill_uri": "skill://deploy-release/SKILL.md", "tamper_mode": "frontmatter_drift"},
    )
    assert rejected["verdict"] == "REJECTED"

    oauth = _post_json(
        f"{live_server}/api/oauth/stepup",
        {"tool_name": "deploy_release", "initial_scopes": ["tools:read"], "approve_stepup": True},
    )
    assert oauth["outcome"] == "STEP_UP_GRANTED"

    mw = _post_json(
        f"{live_server}/api/middleware/invoke",
        {
            "method": "tools/call",
            "params": {"name": "get_release_status", "arguments": {"release_id": "rel-1"}},
            "caller_scopes": ["tools:read"],
        },
    )
    assert mw["ok"] is True
    assert mw["envelope"]["result"]["_meta"]["cost_credits"] == 1

    diff = _post_json(f"{live_server}/api/migration/diff", {})
    assert diff["serialization"]["bytes_saved"] > 0
