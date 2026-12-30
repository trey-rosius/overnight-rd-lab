"""Local HTTP server and JSON API for the Post-Quantum OIDC & JWK-Agility Workbench."""

from __future__ import annotations

import json
import os
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .crypto_jws import (
    HAS_CRYPTO,
    HAS_MLDSA,
    SUPPORTED_TOKEN_ALGS,
    KeyRing,
    evaluate_token_flow,
)
from .oskan import (
    CACHE_POLICIES,
    SUPPORTED_RP_PROFILES,
    build_discovery_and_jwks,
    evaluate_oskan,
)
from .tls_wan import (
    PAPER_PRESETS,
    TLS_CERT_SPEC,
    TLS_KEX_SPEC,
    WAN_PROFILES,
    evaluate_tls_and_wan,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


def run_flow_simulation(keyring: KeyRing, params: dict[str, Any]) -> dict[str, Any]:
    """Run combined OIDC token sizing, real JWS sign/verify, and TLS/WAN latency model."""
    token_alg = str(params.get("token_alg", "ML-DSA-44"))
    tls_cert_alg = str(params.get("tls_cert_alg", "ECDSA-P256"))
    tls_kex = str(params.get("tls_kex", "X25519MLKEM768"))
    include_scts = bool(params.get("include_scts", False))
    connection_mode = str(params.get("connection_mode", "cold"))
    wan_profile = str(params.get("wan_profile", "mobile"))

    token_res = evaluate_token_flow(keyring, token_alg)
    tls_res = evaluate_tls_and_wan(
        tls_cert_alg=tls_cert_alg,
        tls_kex=tls_kex,
        include_scts=include_scts,
        connection_mode=connection_mode,
        wan_profile=wan_profile,
    )

    tokens_by_name = {t["name"]: t for t in token_res["tokens"]}
    id_tok = tokens_by_name["id_token"]
    acc_tok = tokens_by_name["access_token"]
    cli_tok = tokens_by_name["private_key_jwt"]

    # 5-step Authorization Code trace from Section 3.2 of arXiv:2612.40065v1
    trace_steps = [
        {
            "step": 1,
            "hop": "Browser -> OP",
            "endpoint": "GET /authorize",
            "layer": f"TLS 1.3 ({tls_kex} + {tls_cert_alg})",
            "wire_bytes": tls_res["client_hello_bytes"] + tls_res["server_first_flight_bytes"],
            "note": (
                "TCP IW10 overflow (+1 RTT)"
                if tls_res["iw10_overflow"]
                else f"Fits 14.6 KB IW10 ({tls_res['iw10_margin_bytes']} B margin)"
            ),
            "status": "WARN" if tls_res["iw10_overflow"] else "OK",
        },
        {
            "step": 2,
            "hop": "Browser -> RP",
            "endpoint": "GET /callback?code=ac_9f2a...",
            "layer": f"TLS 1.3 ({tls_kex} + {tls_cert_alg})",
            "wire_bytes": tls_res["server_first_flight_bytes"],
            "note": (
                "QUIC pre-validation (>4.5 KB) & IW10 exceeded"
                if tls_res["iw10_overflow"]
                else (
                    "Fits IW10; exceeds QUIC 4.5 KB"
                    if tls_res["quic_overflow"]
                    else "Fast 1-RTT"
                )
            ),
            "status": "WARN" if tls_res["iw10_overflow"] else "OK",
        },
        {
            "step": 3,
            "hop": "RP -> OP",
            "endpoint": "POST /token (private_key_jwt)",
            "layer": f"JWS {token_alg} ({'pooled' if connection_mode == 'pooled' else 'cold'})",
            "wire_bytes": cli_tok["total_bytes"] + token_res["limits"]["token_response_bytes"],
            "note": (
                f"Req {cli_tok['total_bytes']} B + "
                f"Resp {token_res['limits']['token_response_bytes']} B; "
                f"OP signed ID+Access in "
                f"{round(id_tok['sign_us_local'] + acc_tok['sign_us_local'], 1)} us"
            ),
            "status": "OK",
        },
        {
            "step": 4,
            "hop": "RP Session / Cookie",
            "endpoint": "Verify ID Token & Set-Cookie",
            "layer": f"RFC 6265 (4,096 B cap) + {token_alg}",
            "wire_bytes": id_tok["total_bytes"],
            "note": (
                f"Cookie overflow: {id_tok['total_bytes']} B > 4,096 B"
                if token_res["limits"]["cookie_status"] == "OVERFLOW"
                else (
                    f"Verified={id_tok['verified']} ({id_tok['verify_us_local']} us), "
                    f"margin={token_res['limits']['cookie_margin_bytes']} B"
                )
            ),
            "status": (
                "FAIL"
                if token_res["limits"]["cookie_status"] == "OVERFLOW"
                else ("WARN" if token_res["limits"]["cookie_status"] == "TIGHT_MARGIN" else "OK")
            ),
        },
        {
            "step": 5,
            "hop": "RP -> RS",
            "endpoint": "GET /api (Authorization: Bearer)",
            "layer": f"JWT Access Token ({token_alg})",
            "wire_bytes": token_res["limits"]["auth_header_bytes"],
            "note": (
                f"Header {token_res['limits']['auth_header_bytes']} B "
                f"({token_res['limits']['header_status']})"
            ),
            "status": (
                "WARN" if token_res["limits"]["header_status"] != "SAFE" else "OK"
            ),
        },
    ]

    cookie_status = token_res["limits"]["cookie_status"]
    flight_b = tls_res["server_first_flight_bytes"]
    delta_ms = tls_res["wan_selected"]["delta_ms"]
    margin_b = token_res["limits"]["cookie_margin_bytes"]

    if cookie_status == "OVERFLOW":
        verdict = "BREAKS_DEPLOYMENT"
        verdict_reason = (
            f"{token_alg} ID Token ({id_tok['total_bytes']} B) exceeds the 4,096 B RFC 6265 "
            "browser cookie limit outright"
            + (
                f" and {tls_cert_alg} chain ({flight_b} B) crosses 14.6 KB TCP IW10 "
                f"(+{delta_ms} ms)."
                if tls_res["iw10_overflow"]
                else "."
            )
        )
    elif tls_res["iw10_overflow"] or cookie_status == "TIGHT_MARGIN":
        verdict = "WARN_TIGHT_BUDGET"
        reasons = []
        if tls_res["iw10_overflow"]:
            reasons.append(
                f"{tls_cert_alg} flight ({flight_b} B) crosses 14.6 KB TCP IW10 "
                f"(+{delta_ms} ms WAN)"
            )
        if cookie_status == "TIGHT_MARGIN":
            reasons.append(
                f"{token_alg} ID Token ({id_tok['total_bytes']} B) leaves only "
                f"{margin_b} B under 4,096 B cookie cap"
            )
        verdict_reason = "; ".join(reasons) + "."
    else:
        verdict = "PASS"
        verdict_reason = (
            f"Fits within 4,096 B cookie cap and 14.6 KB TCP IW10 "
            f"(+{tls_res['wan_selected']['delta_ms']} ms WAN delta vs classical ES256)."
        )

    return {
        "mock_mode": os.getenv("MOCK_MODE", "1") == "1",
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "token_flow": token_res,
        "tls_wan": tls_res,
        "trace_steps": trace_steps,
    }


class WorkbenchHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving static UI, live OIDC docs, and simulation APIs."""

    def __init__(self, *args: Any, keyring: KeyRing, **kwargs: Any) -> None:
        self.keyring = keyring
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        if os.getenv("QUIET_HTTP", "0") != "1":
            super().log_message(format, *args)

    def _send_json(
        self, payload: Any, status: int = HTTPStatus.OK, extra_headers: dict[str, str] | None = None
    ) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON request body must be an object")
        return data

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]

        if path == "/":
            index_path = STATIC_DIR / "index.html"
            content = index_path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return

        if path == "/health":
            self._send_json(
                {
                    "ok": True,
                    "service": "pqc-oidc-mldsa-oskan-lab",
                    "mock_mode": os.getenv("MOCK_MODE", "1") == "1",
                    "has_crypto": HAS_CRYPTO,
                    "has_mldsa": HAS_MLDSA,
                }
            )
            return

        if path == "/api/presets":
            self._send_json(
                {
                    "presets": PAPER_PRESETS,
                    "token_algs": list(SUPPORTED_TOKEN_ALGS),
                    "tls_cert_algs": list(TLS_CERT_SPEC.keys()),
                    "tls_kex_groups": list(TLS_KEX_SPEC.keys()),
                    "wan_profiles": WAN_PROFILES,
                    "rp_profiles": SUPPORTED_RP_PROFILES,
                    "cache_policies": CACHE_POLICIES,
                }
            )
            return

        if path == "/.well-known/openid-configuration":
            docs = build_discovery_and_jwks(self.keyring)
            self._send_json(docs["discovery"])
            return

        if path == "/jwks.json":
            docs = build_discovery_and_jwks(self.keyring, separate_keys_uri=True)
            self._send_json(
                docs["jwks"],
                extra_headers={"Cache-Control": "public, max-age=60, must-revalidate"},
            )
            return

        if path == "/oskan/keys.json":
            docs = build_discovery_and_jwks(
                self.keyring, inject_akp_key=True, separate_keys_uri=True
            )
            self._send_json(
                docs["oskan_keys"],
                extra_headers={"Cache-Control": "public, max-age=60, must-revalidate"},
            )
            return

        self._send_json({"error": f"Not found: {path}"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        try:
            body = self._read_json_body()
            if path == "/api/simulate/flow":
                self._send_json(run_flow_simulation(self.keyring, body))
                return
            if path == "/api/simulate/oskan":
                result = evaluate_oskan(
                    keyring=self.keyring,
                    parser_mode=str(body.get("parser_mode", "oskan")),
                    rp_profile=str(body.get("rp_profile", "legacy_classical")),
                    inject_akp_key=bool(body.get("inject_akp_key", True)),
                    inject_grease_key=bool(body.get("inject_grease_key", False)),
                    separate_keys_uri=bool(body.get("separate_keys_uri", True)),
                    requested_alg=str(body.get("requested_alg", "")),
                    cache_policy=str(body.get("cache_policy", "oskan_cache_bounded_60s")),
                    elapsed_since_withdrawal_sec=int(
                        body.get("elapsed_since_withdrawal_sec", 120)
                    ),
                )
                self._send_json(result)
                return
            self._send_json({"error": f"Not found: {path}"}, status=HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
        except Exception as exc:  # pragma: no cover
            self._send_json(
                {"error": f"Internal error: {exc}"},
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )


def create_server(host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    bind_host = host or os.getenv("HOST", "127.0.0.1")
    bind_port = int(port if port is not None else os.getenv("PORT", "8730"))
    keyring = KeyRing()
    handler_cls = partial(WorkbenchHandler, keyring=keyring)
    return ThreadingHTTPServer((bind_host, bind_port), handler_cls)


def serve() -> None:
    server = create_server()
    host, port = server.server_address[:2]
    print(
        f"Post-Quantum OIDC & JWK-Agility Workbench listening on http://{host}:{port}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
