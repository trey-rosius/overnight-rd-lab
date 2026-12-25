"""End-to-end HTTP server tests for SkillSpector Workbench."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

from skillspector_lab.server import create_server


def _http_json(url: str, payload: dict | None = None) -> tuple[int, dict]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def test_server_end_to_end() -> None:
    server = create_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"

    try:
        status, health = _http_json(f"{base}/health")
        assert status == 200
        assert health["ok"] is True
        assert health["fixtures"] == 6

        with urllib.request.urlopen(f"{base}/", timeout=5) as html_resp:
            html = html_resp.read().decode("utf-8")
            assert "SkillSpector Workbench" in html

        _, fx_list = _http_json(f"{base}/api/fixtures")
        assert len(fx_list["fixtures"]) == 6

        _, scan_res = _http_json(f"{base}/api/scan", {"fixture_id": "metadata-poisoning"})
        assert scan_res["risk_score"] == 100
        assert scan_res["recommendation"] == "DO_NOT_INSTALL"
        assert "TP2" in scan_res["rule_ids"]

        _, rem_res = _http_json(f"{base}/api/remediate", {"fixture_id": "wildcard-permissions"})
        assert rem_res["before_score"] == 100
        assert rem_res["after_score"] == 0
        assert rem_res["after_recommendation"] == "SAFE"

        _, sarif_res = _http_json(f"{base}/api/sarif", {"fixture_id": "vulnerable-dependencies"})
        assert sarif_res["version"] == "2.1.0"
        assert len(sarif_res["runs"][0]["results"]) >= 4

        try:
            _http_json(f"{base}/api/scan", {"fixture_id": "does-not-exist"})
            raise AssertionError("Expected 400 for unknown fixture")
        except urllib.error.HTTPError as err:
            assert err.code == 400
    finally:
        server.shutdown()
        server.server_close()
