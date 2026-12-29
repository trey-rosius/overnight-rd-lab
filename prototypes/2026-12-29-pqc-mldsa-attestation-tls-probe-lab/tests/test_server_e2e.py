from __future__ import annotations

import json
import os
import threading
import unittest
from unittest import mock
from urllib.request import Request, urlopen

from pqc_lab.server import create_server


def _http_json(url: str, payload: dict | None = None) -> tuple[int, dict]:
    if payload is None:
        req = Request(url, method="GET")
    else:
        data = json.dumps(payload).encode("utf-8")
        req = Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
    with urlopen(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


class TestServerE2E(unittest.TestCase):
    def test_http_server_e2e(self) -> None:
        with mock.patch.dict(os.environ, {"QUIET_HTTP": "1"}):
            server = create_server(host="127.0.0.1", port=0)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"

            try:
                st, health = _http_json(f"{base}/health")
                self.assertEqual(st, 200)
                self.assertTrue(health["ok"])
                self.assertEqual(health["fips204"], "ML-DSA-65")

                st, wk = _http_json(f"{base}/.well-known/sqll-pqc-keys.json")
                self.assertEqual(st, 200)
                self.assertEqual(wk["pinnedKeys"][0]["publicKeyBytes"], 1952)

                st, ks = _http_json(
                    f"{base}/api/key-storage/demo",
                    {
                        "plaintext_token": "tok-e2e-123",
                        "owner_user_id": "u1",
                        "attacker_target_user_id": "u2",
                    },
                )
                self.assertEqual(st, 200)
                self.assertTrue(ks["v1_vulnerable"]["offline_exploit"]["recovered"])
                self.assertFalse(ks["v2_repaired"]["cross_user_row_copy_attempt"]["ok"])

                st, att_ok = _http_json(f"{base}/api/attestation/verify", {"mode": "valid"})
                self.assertEqual(st, 200)
                self.assertTrue(att_ok["verdict"]["verified"])

                st, att_leg = _http_json(
                    f"{base}/api/attestation/verify", {"mode": "legacy_cert"}
                )
                self.assertEqual(st, 200)
                self.assertEqual(att_leg["verdict"]["banner"], "UNVERIFIED LINK")

                st, probe = _http_json(
                    f"{base}/api/probes/run",
                    {"profile_id": "tls12_only_legacy", "offer_mode": "hybrids_only"},
                )
                self.assertEqual(st, 200)
                self.assertEqual(
                    probe["tls_probe"]["warranted_verdict"],
                    "offer_rejected_protocol_version",
                )
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
