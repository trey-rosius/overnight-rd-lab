"""Local HTTP server for the PQC Platform Migration Lab workbench."""

from __future__ import annotations

import base64
import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pqc_lab.attestation import (
    ROTATED_VAULT_SEED,
    build_html_escaped_email_preview,
    default_quantum_record,
    get_well_known_keys,
    sign_quantum_proof,
    verify_attestation,
)
from pqc_lab.key_storage import PUBLIC_JWT_PREFIX, run_key_storage_break_and_fix
from pqc_lab.probes import (
    PROBE_PROFILES,
    get_platform_asset_inventory,
    run_loopback_probe,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


class PQCWorkbenchHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the PQC Platform Migration Lab."""

    server_version = "PQCMigrationLab/0.1"

    def log_message(self, format: str, *args: Any) -> None:
        if os.getenv("QUIET_HTTP", "0") == "1":
            return
        super().log_message(format, *args)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html_bytes: bytes) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html_bytes)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(html_bytes)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 1_048_576))
        if not raw:
            return {}
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            index_path = STATIC_DIR / "index.html"
            self._send_html(index_path.read_bytes())
            return

        if path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "mock_mode": os.getenv("MOCK_MODE", "1") == "1",
                    "fips203": "X25519MLKEM768",
                    "fips204": "ML-DSA-65",
                },
            )
            return

        if path in ("/.well-known/sqll-pqc-keys.json", "/pqc-signing-key"):
            self._send_json(HTTPStatus.OK, get_well_known_keys())
            return

        if path == "/api/overview":
            signed = sign_quantum_proof(default_quantum_record())
            self._send_json(
                HTTPStatus.OK,
                {
                    "paper": {
                        "arxiv": "2612.41225",
                        "title": (
                            "Post-quantum migration of a deployed quantum-computing web platform: "
                            "key-storage repair, ML-DSA attestation and remote readiness "
                            "measurement"
                        ),
                    },
                    "public_jwt_prefix": PUBLIC_JWT_PREFIX,
                    "well_known_keys": get_well_known_keys(),
                    "default_attestation": signed,
                    "default_key_storage": run_key_storage_break_and_fix(),
                    "probe_profiles": [
                        {"id": pid, **meta} for pid, meta in PROBE_PROFILES.items()
                    ],
                    "default_probe": run_loopback_probe("cdn_edge_frontend", "hybrids_only"),
                    "asset_inventory": get_platform_asset_inventory(),
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON body: {exc}"})
            return

        if path == "/api/key-storage/demo":
            token = str(body.get("plaintext_token") or "demo-ibm-quantum-token-8f3c91a2")
            owner = str(body.get("owner_user_id") or "usr_alice_019")
            target = str(body.get("attacker_target_user_id") or "usr_bob_042")
            self._send_json(
                HTTPStatus.OK,
                run_key_storage_break_and_fix(
                    plaintext_token=token,
                    owner_user_id=owner,
                    attacker_target_user_id=target,
                ),
            )
            return

        if path == "/api/attestation/verify":
            mode = str(body.get("mode") or "valid")
            signed_bundle = sign_quantum_proof(default_quantum_record())
            attestation = dict(signed_bundle["pqcAttestation"])
            viewed_proof_id = str(
                body.get("viewed_proof_id") or signed_bundle["viewedProofId"]
            )

            if mode == "legacy_cert":
                verdict = verify_attestation(
                    None,
                    viewed_proof_id,
                    legacy_cert_param=signed_bundle["legacyForgedCertExample"],
                )
                self._send_json(HTTPStatus.OK, {"mode": mode, "verdict": verdict})
                return

            if mode == "tamper_title":
                raw_json = json.loads(base64.b64decode(attestation["payloadB64"]).decode("utf-8"))
                raw_json["severity"] = "none"
                raw_json["title"] = "TAMPERED: Zero Risk Certified"
                tampered_bytes = json.dumps(raw_json, separators=(",", ":")).encode("utf-8")
                attestation["payloadB64"] = base64.b64encode(tampered_bytes).decode("ascii")
            elif mode == "cross_proof_replay":
                viewed_proof_id = "prf_other_finding_999"
            elif mode == "unpinned_key":
                unpinned_bundle = sign_quantum_proof(
                    default_quantum_record(),
                    seed_32=ROTATED_VAULT_SEED,
                )
                attestation = unpinned_bundle["pqcAttestation"]
            elif mode == "email_preview":
                caller = str(body.get("caller_user_id") or signed_bundle["ownerUserId"])
                recipient = str(body.get("recipient") or "auditor@example.com")
                note = str(body.get("note") or "<script>alert('xss')</script> Verified scan")
                email_res = build_html_escaped_email_preview(
                    attestation=attestation,
                    viewed_proof_id=viewed_proof_id,
                    caller_user_id=caller,
                    owner_user_id=signed_bundle["ownerUserId"],
                    recipient=recipient,
                    note=note,
                )
                self._send_json(HTTPStatus.OK, {"mode": mode, "email_result": email_res})
                return

            verdict = verify_attestation(attestation, viewed_proof_id)
            self._send_json(
                HTTPStatus.OK,
                {
                    "mode": mode,
                    "viewed_proof_id": viewed_proof_id,
                    "attestation_meta": {
                        "alg": attestation["alg"],
                        "kid": attestation["kid"],
                        "context": attestation["context"],
                        "payloadBytes": attestation["payloadBytes"],
                        "signatureBytes": attestation["signatureBytes"],
                        "signLatencyMs": attestation["signLatencyMs"],
                    },
                    "verdict": verdict,
                },
            )
            return

        if path == "/api/probes/run":
            profile_id = str(body.get("profile_id") or "cdn_edge_frontend")
            offer_mode = str(body.get("offer_mode") or "hybrids_only")
            try:
                result = run_loopback_probe(profile_id=profile_id, offer_mode=offer_mode)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, result)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    """Create the local ThreadingHTTPServer."""
    return ThreadingHTTPServer((host, port), PQCWorkbenchHandler)


def main() -> None:
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8765"))
    server = create_server(host=host, port=port)
    print(f"PQC Platform Migration Lab listening on http://{host}:{port} (MOCK_MODE=1)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
