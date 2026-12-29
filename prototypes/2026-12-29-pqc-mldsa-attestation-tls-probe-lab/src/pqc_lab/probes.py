"""Wire-format TLS 1.3 X25519MLKEM768 & SSH KEXINIT readiness probes over 127.0.0.1.

Models arXiv:2612.41225 Section 5 & Methods:
- Builds an RFC 8446 TLS 1.3 ClientHello carrying a real 1,216-byte X25519MLKEM768
  key share (1,184 B ML-KEM-768 encapsulation key + 32 B X25519 public key).
- Spins up ephemeral 127.0.0.1 TCP fixture listeners for Table 4 & Table 5 cases:
  1. cdn_edge_frontend: TLS 1.3 selecting X25519MLKEM768 (0x11EC)
  2. ibm_token_service: Follows client order (hybrid-first -> 0x11EC, x25519-first -> 0x001D)
  3. retry_only_p256_mlkem: HelloRetryRequest requesting SecP256r1MLKEM768 (0x11EB)
  4. classical_only_tls13: Alert 40 (handshake_failure) on hybrid-only offer
  5. tls12_only_legacy: Alert 70 (protocol_version) — exposes naive classical_only conflation
  6. open_source_edge_outbound: ClientRuntime offering only X25519 against PQC server
  7. non_tls_tcp_banner: Plain TCP banner -> inconclusive
- Runs real wire-format SSH_MSG_KEXINIT loopback probes and returns Table 1 Asset Inventory.
"""

from __future__ import annotations

import os
import socket
import struct
import threading
import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

GROUP_X25519_MLKEM768 = 0x11EC
GROUP_SECP256R1_MLKEM768 = 0x11EB
GROUP_SECP384R1_MLKEM1024 = 0x11ED
GROUP_X25519 = 0x001D

GROUP_NAMES: dict[int, str] = {
    GROUP_X25519_MLKEM768: "X25519MLKEM768",
    GROUP_SECP256R1_MLKEM768: "SecP256r1MLKEM768",
    GROUP_SECP384R1_MLKEM1024: "SecP384r1MLKEM1024",
    GROUP_X25519: "X25519",
}

# RFC 8446 Section 4.1.3 SHA-256("HelloRetryRequest")
HELLO_RETRY_REQUEST_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

ALERT_NAMES: dict[int, str] = {
    40: "handshake_failure",
    70: "protocol_version",
    71: "insufficient_security",
}

PROBE_PROFILES: dict[str, dict[str, Any]] = {
    "cdn_edge_frontend": {
        "label": "CDN / Web Front End (Cloudflare-style)",
        "role": "client_to_service",
        "server_tls_version": "TLS 1.3",
        "supported_groups": ["X25519MLKEM768", "X25519"],
        "prefers_server_order": True,
        "certificate_note": "ECDSA P-384 + RSA-2048 fallback (classical auth; RSA<=2030 note)",
        "ssh_kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"],
    },
    "ibm_token_service": {
        "label": "Token Service (Follows Client Order — Table 5 Exception)",
        "role": "client_to_service",
        "server_tls_version": "TLS 1.3",
        "supported_groups": ["X25519MLKEM768", "X25519"],
        "prefers_server_order": False,
        "certificate_note": "ECDSA P-256 / RSA-2048",
        "ssh_kex": ["mlkem768x25519-sha256"],
    },
    "retry_only_p256_mlkem": {
        "label": "Server Requiring SecP256r1MLKEM768 (HelloRetryRequest)",
        "role": "validation_listener",
        "server_tls_version": "TLS 1.3",
        "supported_groups": ["SecP256r1MLKEM768"],
        "prefers_server_order": True,
        "certificate_note": "ECDSA P-256",
        "ssh_kex": ["mlkem768nistp256-sha256"],
    },
    "classical_only_tls13": {
        "label": "Classical-Only TLS 1.3 Listener (Alert 40 handshake_failure)",
        "role": "validation_listener",
        "server_tls_version": "TLS 1.3",
        "supported_groups": ["X25519"],
        "prefers_server_order": True,
        "certificate_note": "RSA-2048 (finding: deprecated post-2030)",
        "ssh_kex": ["curve25519-sha256", "diffie-hellman-group14-sha256"],
    },
    "tls12_only_legacy": {
        "label": "TLS 1.2-Only Listener (Alert 70 protocol_version — Table 4 Bug)",
        "role": "validation_listener",
        "server_tls_version": "TLS 1.2",
        "supported_groups": ["X25519MLKEM768", "X25519"],
        "prefers_server_order": True,
        "certificate_note": "RSA-2048 (TLS 1.2 only; X25519MLKEM768 unreachable)",
        "ssh_kex": ["curve25519-sha256"],
    },
    "non_tls_tcp_banner": {
        "label": "Non-TLS Plain TCP Listener (Inconclusive)",
        "role": "validation_listener",
        "server_tls_version": "None",
        "supported_groups": [],
        "prefers_server_order": True,
        "certificate_note": "N/A",
        "ssh_kex": [],
    },
}


def generate_x25519mlkem768_key_share() -> bytes:
    """Construct a real 1,216-byte X25519MLKEM768 key share (1,184 B ML-KEM-768 + 32 B X25519)."""
    kem_ek = mlkem.MLKEM768PrivateKey.generate().public_key().public_bytes_raw()
    x_pub = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
    share = kem_ek + x_pub
    if len(share) != 1216:
        raise AssertionError(f"Expected 1216-byte X25519MLKEM768 share, got {len(share)}")
    return share


def _u16(val: int) -> bytes:
    return struct.pack("!H", val)


def _u24(val: int) -> bytes:
    return val.to_bytes(3, "big")


def _ext(ext_type: int, payload: bytes) -> bytes:
    return _u16(ext_type) + _u16(len(payload)) + payload


def build_tls13_client_hello(
    hostname: str = "demo.sqll.local",
    offer_mode: str = "hybrids_only",
) -> tuple[bytes, dict[str, Any]]:
    """Build a wire-format TLS 1.3 ClientHello packet matching the paper's probes.

    offer_mode:
      - 'hybrids_only': offers X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024
      - 'hybrid_then_x25519': offers X25519MLKEM768 then X25519 (modern browser / Node 26)
      - 'x25519_then_hybrid': offers X25519 then X25519MLKEM768
      - 'x25519_only': models open-source Edge Runtime fetch() outbound gap
    """
    if offer_mode == "hybrids_only":
        groups = [GROUP_X25519_MLKEM768, GROUP_SECP256R1_MLKEM768, GROUP_SECP384R1_MLKEM1024]
        key_shares = [(GROUP_X25519_MLKEM768, generate_x25519mlkem768_key_share())]
    elif offer_mode == "hybrid_then_x25519":
        groups = [GROUP_X25519_MLKEM768, GROUP_X25519]
        key_shares = [
            (GROUP_X25519_MLKEM768, generate_x25519mlkem768_key_share()),
            (GROUP_X25519, x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()),
        ]
    elif offer_mode == "x25519_then_hybrid":
        groups = [GROUP_X25519, GROUP_X25519_MLKEM768]
        key_shares = [
            (GROUP_X25519, x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()),
            (GROUP_X25519_MLKEM768, generate_x25519mlkem768_key_share()),
        ]
    elif offer_mode == "x25519_only":
        groups = [GROUP_X25519]
        key_shares = [
            (GROUP_X25519, x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()),
        ]
    else:
        raise ValueError(f"Unsupported offer_mode: {offer_mode}")

    host_bytes = hostname.encode("ascii")
    sni_entry = b"\x00" + _u16(len(host_bytes)) + host_bytes
    sni_ext = _ext(0x0000, _u16(len(sni_entry)) + sni_entry)
    supp_ver_ext = _ext(0x002B, b"\x02\x03\x04")  # TLS 1.3 only

    groups_payload = b"".join(_u16(g) for g in groups)
    supp_groups_ext = _ext(0x000A, _u16(len(groups_payload)) + groups_payload)
    sig_algs_ext = _ext(0x000D, _u16(4) + _u16(0x0403) + _u16(0x0804))

    shares_payload = b"".join(_u16(g) + _u16(len(k)) + k for g, k in key_shares)
    key_share_ext = _ext(0x0033, _u16(len(shares_payload)) + shares_payload)

    extensions = sni_ext + supp_ver_ext + supp_groups_ext + sig_algs_ext + key_share_ext
    ciphers = _u16(0x1301) + _u16(0x1302) + _u16(0x1303)

    body = (
        _u16(0x0303)
        + os.urandom(32)
        + b"\x20"
        + os.urandom(32)
        + _u16(len(ciphers))
        + ciphers
        + b"\x01\x00"
        + _u16(len(extensions))
        + extensions
    )
    handshake = b"\x01" + _u24(len(body)) + body
    record = b"\x16" + _u16(0x0301) + _u16(len(handshake)) + handshake
    meta = {
        "offer_mode": offer_mode,
        "offered_groups": [GROUP_NAMES[g] for g in groups],
        "key_share_lengths": {GROUP_NAMES[g]: len(k) for g, k in key_shares},
        "packet_bytes": len(record),
    }
    return record, meta


def parse_tls13_client_hello(record: bytes) -> dict[str, Any]:
    """Parse offered groups and key shares from a TLS ClientHello record."""
    if len(record) < 5 or record[0] != 0x16:
        raise ValueError("Not a TLS Handshake record")
    hs = record[5:]
    if hs[0] != 0x01:
        raise ValueError("Not a ClientHello")
    pos = 4  # type + 3-byte len
    pos += 2 + 32  # legacy_version + random
    sid_len = hs[pos]
    pos += 1 + sid_len
    cs_len = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2 + cs_len
    comp_len = hs[pos]
    pos += 1 + comp_len
    ext_total = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2
    ext_end = pos + ext_total

    offered_groups: list[int] = []
    key_share_groups: list[int] = []
    tls13_offered = False
    while pos + 4 <= ext_end:
        etype, elen = struct.unpack("!HH", hs[pos : pos + 4])
        epayload = hs[pos + 4 : pos + 4 + elen]
        pos += 4 + elen
        if etype == 0x000A:
            glist_len = struct.unpack("!H", epayload[:2])[0]
            for i in range(2, 2 + glist_len, 2):
                offered_groups.append(struct.unpack("!H", epayload[i : i + 2])[0])
        elif etype == 0x0033:
            klist_len = struct.unpack("!H", epayload[:2])[0]
            kp = 2
            while kp < 2 + klist_len:
                gid, klen = struct.unpack("!HH", epayload[kp : kp + 4])
                key_share_groups.append(gid)
                kp += 4 + klen
        elif etype == 0x002B:
            vlen = epayload[0]
            for i in range(1, 1 + vlen, 2):
                if struct.unpack("!H", epayload[i : i + 2])[0] == 0x0304:
                    tls13_offered = True

    return {
        "tls13_offered": tls13_offered,
        "offered_groups": offered_groups,
        "key_share_groups": key_share_groups,
    }


def _build_tls_server_hello(group_id: int, is_retry: bool = False) -> bytes:
    srv_random = HELLO_RETRY_REQUEST_RANDOM if is_retry else os.urandom(32)
    ks_payload = _u16(group_id) if is_retry else _u16(group_id) + _u16(32) + os.urandom(32)
    extensions = _ext(0x002B, _u16(0x0304)) + _ext(0x0033, ks_payload)
    body = (
        _u16(0x0303)
        + srv_random
        + b"\x20"
        + os.urandom(32)
        + _u16(0x1301)
        + b"\x00"
        + _u16(len(extensions))
        + extensions
    )
    hs = b"\x02" + _u24(len(body)) + body
    return b"\x16" + _u16(0x0303) + _u16(len(hs)) + hs


def _build_tls_alert(alert_code: int) -> bytes:
    return b"\x15" + _u16(0x0303) + _u16(2) + bytes([2, alert_code])


def parse_tls_server_reply(reply: bytes) -> dict[str, Any]:
    """Parse ServerHello, HelloRetryRequest, or TLS Alert and assign warranted verdict."""
    if not reply:
        return {
            "warranted_verdict": "inconclusive",
            "naive_verdict": "inconclusive",
            "wire_event": "empty_close",
            "selected_group": None,
            "alert": None,
        }
    rec_type = reply[0]
    if rec_type == 0x15 and len(reply) >= 7:
        alert_code = reply[6]
        alert_name = ALERT_NAMES.get(alert_code, f"alert_{alert_code}")
        warranted = (
            "offer_rejected_handshake_failure"
            if alert_code == 40
            else "offer_rejected_protocol_version"
            if alert_code == 70
            else f"offer_rejected_{alert_name}"
        )
        return {
            "warranted_verdict": warranted,
            "naive_verdict": "classical_only",
            "wire_event": f"TLS Alert({alert_code}: {alert_name})",
            "selected_group": None,
            "alert": {"code": alert_code, "name": alert_name},
            "conflation_bug_detected": alert_code == 70,
        }
    if rec_type != 0x16 or len(reply) < 9 or reply[5] != 0x02:
        return {
            "warranted_verdict": "inconclusive",
            "naive_verdict": "inconclusive",
            "wire_event": f"non_tls_bytes({reply[:24]!r})",
            "selected_group": None,
            "alert": None,
        }

    hs = reply[5:]
    srv_random = hs[6:38]
    is_retry = srv_random == HELLO_RETRY_REQUEST_RANDOM
    sid_len = hs[38]
    pos = 39 + sid_len + 2 + 1  # cipher + compression
    ext_total = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2
    ext_end = pos + ext_total
    selected_gid = None
    while pos + 4 <= ext_end:
        etype, elen = struct.unpack("!HH", hs[pos : pos + 4])
        epayload = hs[pos + 4 : pos + 4 + elen]
        pos += 4 + elen
        if etype == 0x0033 and len(epayload) >= 2:
            selected_gid = struct.unpack("!H", epayload[:2])[0]

    selected_name = GROUP_NAMES.get(selected_gid, f"0x{selected_gid:04x}") if selected_gid else None
    is_hybrid = selected_gid in (
        GROUP_X25519_MLKEM768,
        GROUP_SECP256R1_MLKEM768,
        GROUP_SECP384R1_MLKEM1024,
    )
    if is_retry:
        verdict = "hybrid_requested_in_retry" if is_hybrid else "classical_requested_in_retry"
    else:
        verdict = "hybrid_selected" if is_hybrid else "classical_selected"

    return {
        "warranted_verdict": verdict,
        "naive_verdict": verdict,
        "wire_event": "HelloRetryRequest" if is_retry else "ServerHello",
        "selected_group": selected_name,
        "selected_group_hex": f"0x{selected_gid:04x}" if selected_gid is not None else None,
        "alert": None,
        "conflation_bug_detected": False,
    }


def _respond_for_profile(profile_id: str, client_hello_bytes: bytes) -> bytes:
    profile = PROBE_PROFILES[profile_id]
    if profile["server_tls_version"] == "None":
        return b"220 plain-tcp-fixture.local ESMTP\r\n"
    if profile["server_tls_version"] == "TLS 1.2":
        return _build_tls_alert(70)  # protocol_version

    parsed = parse_tls13_client_hello(client_hello_bytes)
    server_gids = [
        next(k for k, v in GROUP_NAMES.items() if v == gname)
        for gname in profile["supported_groups"]
    ]
    if profile["prefers_server_order"]:
        chosen = next((g for g in server_gids if g in parsed["offered_groups"]), None)
    else:
        chosen = next((g for g in parsed["offered_groups"] if g in server_gids), None)

    if chosen is None:
        return _build_tls_alert(40)  # handshake_failure
    if chosen in parsed["key_share_groups"]:
        return _build_tls_server_hello(chosen, is_retry=False)
    return _build_tls_server_hello(chosen, is_retry=True)


def _encode_ssh_name_list(items: list[str]) -> bytes:
    joined = ",".join(items).encode("ascii")
    return struct.pack("!I", len(joined)) + joined


def _build_ssh_kexinit_packet(kex_algs: list[str]) -> bytes:
    payload = (
        b"\x14"
        + os.urandom(16)
        + _encode_ssh_name_list(kex_algs)
        + _encode_ssh_name_list(["ssh-ed25519"])
        + _encode_ssh_name_list(["chacha20-poly1305@openssh.com"])
        + _encode_ssh_name_list(["chacha20-poly1305@openssh.com"])
        + _encode_ssh_name_list(["hmac-sha2-256"])
        + _encode_ssh_name_list(["hmac-sha2-256"])
        + _encode_ssh_name_list(["none"])
        + _encode_ssh_name_list(["none"])
        + _encode_ssh_name_list([])
        + _encode_ssh_name_list([])
        + b"\x00"
        + struct.pack("!I", 0)
    )
    pad_len = 8 - ((len(payload) + 5) % 8)
    if pad_len < 4:
        pad_len += 8
    packet_len = 1 + len(payload) + pad_len
    return struct.pack("!IB", packet_len, pad_len) + payload + (b"\x00" * pad_len)


def _parse_ssh_kexinit(data: bytes) -> dict[str, Any]:
    if b"\n" not in data:
        return {"ssh_reachable": False, "pq_advertised": False, "kex_algorithms": []}
    banner, rest = data.split(b"\n", 1)
    if len(rest) < 22 or rest[5] != 0x14:
        return {
            "ssh_reachable": True,
            "banner": banner.decode("ascii", errors="replace").strip(),
            "pq_advertised": False,
            "kex_algorithms": [],
        }
    kex_len = struct.unpack("!I", rest[22:26])[0]
    kex_str = rest[26 : 26 + kex_len].decode("ascii", errors="replace")
    kex_list = [k for k in kex_str.split(",") if k]
    pq_matches = [
        k
        for k in kex_list
        if any(
            prefix in k
            for prefix in ("mlkem768", "mlkem1024", "sntrup761")
        )
    ]
    return {
        "ssh_reachable": True,
        "banner": banner.decode("ascii", errors="replace").strip(),
        "kex_algorithms": kex_list,
        "pq_kex_matches": pq_matches,
        "pq_advertised": len(pq_matches) > 0,
    }


def run_loopback_probe(
    profile_id: str = "cdn_edge_frontend",
    offer_mode: str = "hybrids_only",
) -> dict[str, Any]:
    """Spin up an ephemeral 127.0.0.1 listener, send real TLS/SSH wire packets, and parse."""
    if profile_id not in PROBE_PROFILES:
        raise ValueError(f"Unknown probe profile: {profile_id}")

    profile = PROBE_PROFILES[profile_id]
    client_hello, client_meta = build_tls13_client_hello("probe.sqll.local", offer_mode)

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(2)
    port = srv_sock.getsockname()[1]

    def _serve_once() -> None:
        conn, _ = srv_sock.accept()
        with conn:
            req = conn.recv(8192)
            if req.startswith(b"SSH-2.0-"):
                if profile["ssh_kex"]:
                    conn.sendall(
                        b"SSH-2.0-OpenSSH_10.6_Fixture\r\n"
                        + _build_ssh_kexinit_packet(profile["ssh_kex"])
                    )
            else:
                conn.sendall(_respond_for_profile(profile_id, req))

    t0 = time.perf_counter_ns()
    worker = threading.Thread(target=_serve_once, daemon=True)
    worker.start()

    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as cli:
            cli.sendall(client_hello)
            reply = cli.recv(8192)
    finally:
        worker.join(timeout=1.0)
        srv_sock.close()

    tls_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    parsed_reply = parse_tls_server_reply(reply)

    # Also run SSH KEXINIT probe on ephemeral loopback if ssh_kex is configured
    ssh_result: dict[str, Any] = {
        "ssh_reachable": False,
        "pq_advertised": False,
        "kex_algorithms": [],
        "note": "Port 22 not exposed / filtered on this target.",
    }
    if profile["ssh_kex"]:
        ssh_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ssh_srv.bind(("127.0.0.1", 0))
        ssh_srv.listen(1)
        ssh_port = ssh_srv.getsockname()[1]

        def _serve_ssh() -> None:
            conn, _ = ssh_srv.accept()
            with conn:
                _ = conn.recv(1024)
                conn.sendall(
                    b"SSH-2.0-OpenSSH_10.6_Fixture\r\n"
                    + _build_ssh_kexinit_packet(profile["ssh_kex"])
                )

        ssh_worker = threading.Thread(target=_serve_ssh, daemon=True)
        ssh_worker.start()
        try:
            with socket.create_connection(("127.0.0.1", ssh_port), timeout=2.0) as cli:
                cli.sendall(b"SSH-2.0-SQLLProbe_1.0\r\n")
                ssh_raw = cli.recv(8192)
                ssh_result = _parse_ssh_kexinit(ssh_raw)
        finally:
            ssh_worker.join(timeout=1.0)
            ssh_srv.close()

    return {
        "profile_id": profile_id,
        "profile_label": profile["label"],
        "loopback_endpoint": f"127.0.0.1:{port}",
        "client_offer": client_meta,
        "tls_probe": {
            **parsed_reply,
            "latency_ms": round(tls_ms, 3),
            "reply_bytes": len(reply),
            "reply_hex_preview": reply[:48].hex(),
        },
        "certificate_note": profile["certificate_note"],
        "ssh_kexinit_probe": ssh_result,
    }


def get_platform_asset_inventory() -> list[dict[str, str]]:
    """Return the paper's Table 1 cryptographic asset inventory."""
    return [
        {
            "asset": "Data in transit (client -> front ends)",
            "before": "TLS 1.3; unmeasured vendor key exchange",
            "after": "All 6 front ends select X25519MLKEM768 (18/18 probes, 11/12 handshakes)",
            "controlled_by": "Vendors & client",
            "evidence": "Controlled test + SSL Labs A+",
        },
        {
            "asset": "Data in transit (edge functions -> IBM/Resend)",
            "before": "Not measured",
            "after": (
                "Servers support hybrid, but open-source Edge Runtime fetch() offers X25519-only"
            ),
            "controlled_by": "Edge runtime vendor",
            "evidence": "Controlled test gap (HNDL exposure)",
        },
        {
            "asset": "Stored third-party API keys",
            "before": "v1: AES-256-GCM over PBKDF2(service_role_jwt[:32])",
            "after": "v2: 256-bit Vault master key + HKDF-SHA-256 + user_id AAD",
            "controlled_by": "Platform",
            "evidence": "Deployed; v1 backups still require token rotation",
        },
        {
            "asset": "Quantum-proof result certificates",
            "before": "Forgeable /verify?cert=<base64> links; owner-writable DB rows",
            "after": "FIPS 204 ML-DSA-65 (context sqll/quantum-proof/v1) + pinned .well-known key",
            "controlled_by": "Platform",
            "evidence": "Exercised on synthetic records; ?cert= returns UNVERIFIED LINK",
        },
        {
            "asset": "TLS X.509 certificates",
            "before": "ECDSA P-256 & RSA-2048",
            "after": "ECDSA P-384 / P-256 + RSA-2048 (classical auth; RSA deprecated post-2030)",
            "controlled_by": "CAs & browsers",
            "evidence": "Controlled test; no browser accepts PQ X.509 yet",
        },
    ]
