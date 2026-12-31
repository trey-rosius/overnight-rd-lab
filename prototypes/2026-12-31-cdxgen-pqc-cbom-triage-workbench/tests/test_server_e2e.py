"""End-to-end HTTP tests for the PQC CBOM Triage Workbench server."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from typing import Any

import pytest

from cbom_triage.server import create_server


@pytest.fixture()
def live_server() -> str:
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


def _get_json(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _post_json(url: str, payload: dict[str, Any]) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_health_and_ui_routes(live_server: str) -> None:
    health = _get_json(f"{live_server}/health")
    assert health["ok"] is True
    assert health["spec_version"] == "1.7"

    with urllib.request.urlopen(f"{live_server}/", timeout=5) as resp:
        html = resp.read().decode("utf-8")
        assert resp.status == 200
        assert "CycloneDX 1.7 CBOM" in html


def test_scan_and_remediate_endpoints(live_server: str) -> None:
    baseline = _get_json(f"{live_server}/api/scan?policy=strict&patched=0")
    assert baseline["readiness_score"] == 12.5
    assert baseline["summary"]["internal_packages_blocked"] == 4

    permissive = _post_json(f"{live_server}/api/scan", {"policy": "permissive", "patched": False})
    assert permissive["summary"]["internal_packages_leaked"] == 4

    remediated = _post_json(f"{live_server}/api/remediate", {"scope": "all", "policy": "strict"})
    assert remediated["after"]["readiness_score"] == 100.0
    assert len(remediated["diffs"]) == 6


def test_fixture_file_endpoint_and_errors(live_server: str) -> None:
    src = _get_json(f"{live_server}/api/fixture-file?path=gateway/nginx.conf&patched=0")
    assert "prime256v1" in src["content"]

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(f"{live_server}/api/fixture-file?path=../../etc/passwd", timeout=5)
    assert exc_info.value.code == 404
