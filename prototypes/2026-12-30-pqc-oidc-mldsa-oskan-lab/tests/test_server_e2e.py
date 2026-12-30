"""End-to-end loopback HTTP server tests for Post-Quantum OIDC Workbench."""

from __future__ import annotations

import json
import threading
import urllib.request

from pqc_oidc_lab.server import create_server


def _get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=5) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def _post_json(url: str, payload: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def test_http_endpoints_e2e() -> None:
    server = create_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"

    try:
        health = _get_json(f"{base}/health")
        assert health["ok"] is True

        presets = _get_json(f"{base}/api/presets")
        assert len(presets["presets"]) == 7

        disco = _get_json(f"{base}/.well-known/openid-configuration")
        assert "keys_uri" in disco
        assert "id_token_signing_alg_values_sorted" in disco

        flow_f = _post_json(
            f"{base}/api/simulate/flow",
            {
                "token_alg": "ML-DSA-65",
                "tls_cert_alg": "ML-DSA-65",
                "tls_kex": "X25519MLKEM768",
                "wan_profile": "mobile",
            },
        )
        assert flow_f["verdict"] == "BREAKS_DEPLOYMENT"
        assert flow_f["token_flow"]["limits"]["cookie_status"] == "OVERFLOW"
        assert flow_f["tls_wan"]["iw10_overflow"] is True

        oskan_ok = _post_json(
            f"{base}/api/simulate/oskan",
            {
                "parser_mode": "oskan",
                "rp_profile": "pqc_mldsa44",
                "inject_grease_key": True,
                "separate_keys_uri": True,
            },
        )
        assert oskan_ok["parse_status"] == "OK"
        assert oskan_ok["negotiated_alg"] == "ML-DSA-44"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
