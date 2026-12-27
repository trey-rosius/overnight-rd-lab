from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from collections.abc import Generator
from typing import Any

import pytest

from spec_drift_gate.server import create_server


@pytest.fixture()
def server_url() -> Generator[str, None, None]:
    srv = create_server(host="127.0.0.1", port=0)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def _get_json(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _post_json(url: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def test_http_endpoints_end_to_end(server_url: str) -> None:
    health = _get_json(f"{server_url}/health")
    assert health["ok"] is True

    with urllib.request.urlopen(f"{server_url}/", timeout=5) as resp:
        html = resp.read().decode("utf-8")
    assert "3DGameAgentBench" in html
    assert "Custom Patch Probe" in html

    overview = _get_json(f"{server_url}/api/overview")
    assert overview["headline_metrics"]["rank_flip_detected"] is True

    agent = _get_json(f"{server_url}/api/agent?id=astra_6_2_conservative")
    assert agent["summary"]["verdict"] == "PROMOTE"

    preset = _get_json(f"{server_url}/api/probe-preset?preset=drop_velocity_clamp")
    assert "class ArenaEngine" in preset["source_code"]

    status, cmp_res = _post_json(
        f"{server_url}/api/compare",
        {"agent_id": "astra_6_3_naive", "turn_number": 4},
    )
    assert status == 200
    assert cmp_res["turn"]["cumulative_passed"] is False
    assert "INV-T1-PHYSICS" in cmp_res["turn"]["silent_regressions"]

    status, probe_res = _post_json(
        f"{server_url}/api/probe",
        {"preset": "clean_promote"},
    )
    assert status == 200
    assert probe_res["verdict"] == "PROMOTE"

    status, bad_res = _post_json(
        f"{server_url}/api/probe",
        {"preset": "nonexistent_preset"},
    )
    assert status == 400
    assert "error" in bad_res
