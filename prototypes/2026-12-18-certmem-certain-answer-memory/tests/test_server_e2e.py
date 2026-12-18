"""End-to-end HTTP server smoke tests for CertMem Inspector."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator

import pytest

from certmem_inspector.server import create_server


@pytest.fixture()
def live_server() -> Iterator[str]:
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


def test_http_endpoints_end_to_end(live_server: str) -> None:
    health = _get_json(f"{live_server}/health")
    assert health["ok"] is True
    assert health["mode"] == "mock"

    with urllib.request.urlopen(f"{live_server}/", timeout=5) as resp:
        html = resp.read().decode("utf-8")
        assert "CertMem" in html
        assert "Conflict DAG" in html

    scenarios = _get_json(f"{live_server}/api/scenarios")
    assert len(scenarios["scenarios"]) == 5

    res = _post_json(f"{live_server}/api/inspect", {"scenario_id": "dependency_cascade"})
    assert res["certmem"]["status"] == "determined"
    assert res["certmem"]["value"] == "multivitamin"
    assert res["baselines"]["valid_time_overwrite"]["value"] == "Quelmithin"
    assert res["order_independence"]["certmem_invariant"] is True

    parsed = _post_json(
        f"{live_server}/api/parse-session",
        {"transcript": "[2026-12-01 | trust=3 | user] user.city = Douala"},
    )
    assert parsed["facts"][0]["value"] == "Douala"
