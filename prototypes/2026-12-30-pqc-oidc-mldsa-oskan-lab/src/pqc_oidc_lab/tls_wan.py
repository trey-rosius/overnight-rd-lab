"""RFC 10024 TLS 1.3 flight-size, TCP IW10 / QUIC limits, and WAN latency model."""

from __future__ import annotations

from typing import Any

TCP_IW10_BYTES = 14600
QUIC_INITIAL_FLIGHT_BYTES = 4500

# ClientHello sizes measured in arXiv:2612.40065v1 Section 4.2
TLS_KEX_SPEC: dict[str, dict[str, Any]] = {
    "X25519": {
        "rfc": "RFC 8446",
        "client_hello_bytes": 309,
        "key_share_bytes": 32,
        "extra_handshake_bytes": 0,
        "extra_cpu_us": 0.0,
        "quantum_resistant": False,
    },
    "X25519MLKEM768": {
        "rfc": "RFC 10024",
        "client_hello_bytes": 1487,
        "key_share_bytes": 1216,  # 1184 B ML-KEM-768 + 32 B X25519
        "extra_handshake_bytes": 2298,
        "extra_cpu_us": 167.0,
        "quantum_resistant": True,
    },
    "SecP256r1MLKEM768": {
        "rfc": "RFC 10024",
        "client_hello_bytes": 1520,
        "key_share_bytes": 1249,
        "extra_handshake_bytes": 2360,
        "extra_cpu_us": 199.0,
        "quantum_resistant": True,
    },
    "ML-KEM-768": {
        "rfc": "FIPS 203 (Pure)",
        "client_hello_bytes": 1455,
        "key_share_bytes": 1184,
        "extra_handshake_bytes": 2234,
        "extra_cpu_us": 0.0,
        "quantum_resistant": True,
    },
}

# Server first flight (ServerHello + EncryptedExtensions + 2-cert chain + CertVerify + Finished)
# Table 6 & Section 4.2 / 5.2 of arXiv:2612.40065v1
TLS_CERT_SPEC: dict[str, dict[str, Any]] = {
    "ECDSA-P256": {
        "single_cert_bytes": 430,
        "chain_certs": 2,
        "server_flight_base_bytes": 1400,
        "server_flight_with_hybrid_kex_bytes": 2500,
        "sct_pair_bytes": 240,
        "handshake_cpu_us": 539.0,
    },
    "ML-DSA-44": {
        "single_cert_bytes": 4000,
        "chain_certs": 2,
        "server_flight_base_bytes": 10900,
        "server_flight_with_hybrid_kex_bytes": 12000,
        "sct_pair_bytes": 4900,  # Two ML-DSA-44 SCTs push 12.0 KB -> 16.9 KB (> 14.6 KB IW10)
        "handshake_cpu_us": 1250.0,
    },
    "ML-DSA-65": {
        "single_cert_bytes": 5600,
        "chain_certs": 2,
        "server_flight_base_bytes": 14900,
        "server_flight_with_hybrid_kex_bytes": 16000,
        "sct_pair_bytes": 6700,
        "handshake_cpu_us": 1820.0,
    },
    "ML-DSA-87": {
        "single_cert_bytes": 7800,
        "chain_certs": 2,
        "server_flight_base_bytes": 20100,
        "server_flight_with_hybrid_kex_bytes": 21200,
        "sct_pair_bytes": 9300,
        "handshake_cpu_us": 2260.0,
    },
}

WAN_PROFILES: dict[str, dict[str, Any]] = {
    "domestic": {"label": "Domestic Fixed (20 ms RTT, 100 Mbps)", "rtt_ms": 20.0, "mbps": 100.0},
    "mobile": {"label": "Mobile LTE/5G (60 ms RTT, 10 Mbps)", "rtt_ms": 60.0, "mbps": 10.0},
    "intercontinental": {
        "label": "Intercontinental (150 ms RTT, 50 Mbps)",
        "rtt_ms": 150.0,
        "mbps": 50.0,
    },
}

# Table 4 configurations from arXiv:2612.40065v1
PAPER_PRESETS: list[dict[str, Any]] = [
    {
        "id": "A",
        "label": "A: RS256 Classical",
        "token_alg": "RS256",
        "tls_cert_alg": "ECDSA-P256",
        "tls_kex": "X25519",
        "include_scts": False,
        "connection_mode": "cold",
        "summary": "Legacy RS256 baseline (9/11 public OPs today).",
    },
    {
        "id": "A_prime",
        "label": "A': ES256 Baseline",
        "token_alg": "ES256",
        "tls_cert_alg": "ECDSA-P256",
        "tls_kex": "X25519",
        "include_scts": False,
        "connection_mode": "cold",
        "summary": "Classical ECDSA baseline (81.4 ms domestic / 243.8 ms mobile handshakes).",
    },
    {
        "id": "B",
        "label": "B: TLS-First (OIDF Rec)",
        "token_alg": "ES256",
        "tls_cert_alg": "ECDSA-P256",
        "tls_kex": "X25519MLKEM768",
        "include_scts": False,
        "connection_mode": "cold",
        "summary": "Hybrid ML-KEM key agreement only (+2.3 KB, 0 extra RTTs).",
    },
    {
        "id": "C",
        "label": "C: ML-DSA-44 Tokens",
        "token_alg": "ML-DSA-44",
        "tls_cert_alg": "ECDSA-P256",
        "tls_kex": "X25519MLKEM768",
        "include_scts": False,
        "connection_mode": "cold",
        "summary": "PQ tokens + hybrid TLS while retaining compact ECDSA WebPKI certs.",
    },
    {
        "id": "D",
        "label": "D: Composite Hybrid",
        "token_alg": "ML-DSA-44-ES256",
        "tls_cert_alg": "ECDSA-P256",
        "tls_kex": "X25519MLKEM768",
        "include_scts": False,
        "connection_mode": "cold",
        "summary": "PQ/T composite token signatures (+93 B over ML-DSA-44).",
    },
    {
        "id": "E",
        "label": "E: Full PQ (ML-DSA-44)",
        "token_alg": "ML-DSA-44",
        "tls_cert_alg": "ML-DSA-44",
        "tls_kex": "X25519MLKEM768",
        "include_scts": False,
        "connection_mode": "cold",
        "summary": "Full PQ at ML-DSA-44; fits 14.6 KB IW10 only without SCTs.",
    },
    {
        "id": "F",
        "label": "F: Full PQ (ML-DSA-65)",
        "token_alg": "ML-DSA-65",
        "tls_cert_alg": "ML-DSA-65",
        "tls_kex": "X25519MLKEM768",
        "include_scts": False,
        "connection_mode": "cold",
        "summary": (
            "Breaks both limits: 4,974 B ID Token > 4 KB cookie "
            "& 16.0 KB chain > 14.6 KB IW10."
        ),
    },
]


def evaluate_tls_and_wan(
    tls_cert_alg: str,
    tls_kex: str,
    include_scts: bool = False,
    connection_mode: str = "cold",
    wan_profile: str = "mobile",
) -> dict[str, Any]:
    """Compute TLS handshake sizes, TCP IW10 / QUIC overflow flags, and WAN latency delta."""
    if tls_cert_alg not in TLS_CERT_SPEC:
        raise ValueError(f"Unsupported TLS cert algorithm: {tls_cert_alg}")
    if tls_kex not in TLS_KEX_SPEC:
        raise ValueError(f"Unsupported TLS key exchange group: {tls_kex}")
    if connection_mode not in ("cold", "pooled"):
        raise ValueError(f"Unsupported connection_mode: {connection_mode}")
    if wan_profile not in WAN_PROFILES:
        raise ValueError(f"Unsupported wan_profile: {wan_profile}")

    cert = TLS_CERT_SPEC[tls_cert_alg]
    kex = TLS_KEX_SPEC[tls_kex]

    is_classical_kex = tls_kex == "X25519"
    base_server_flight = (
        cert["server_flight_base_bytes"]
        if is_classical_kex
        else cert["server_flight_with_hybrid_kex_bytes"]
    )
    sct_bytes = cert["sct_pair_bytes"] if include_scts else 0
    server_first_flight_bytes = base_server_flight + sct_bytes
    client_hello_bytes = kex["client_hello_bytes"]
    total_handshake_bytes = (
        client_hello_bytes + server_first_flight_bytes + kex["extra_handshake_bytes"] // 2
    )

    iw10_overflow = server_first_flight_bytes > TCP_IW10_BYTES
    iw10_margin_bytes = TCP_IW10_BYTES - server_first_flight_bytes
    quic_overflow = server_first_flight_bytes > QUIC_INITIAL_FLIGHT_BYTES

    extra_rtts_per_conn = 1 if iw10_overflow else 0
    browser_conns = 2  # Browser -> OP and Browser -> RP
    total_handshakes = 4 if connection_mode == "cold" else 2
    handshake_cpu_us = round((cert["handshake_cpu_us"] + kex["extra_cpu_us"]) * total_handshakes, 1)

    def _compute_wan(rtt_ms: float, mbps: float) -> dict[str, Any]:
        # Sec 4.4: 1 TCP RTT + 1 TLS RTT + optional IW10 RTT per conn + serialization + CPU
        bytes_total = (client_hello_bytes + server_first_flight_bytes) * browser_conns
        serialization_ms = (bytes_total * 8.0) / (mbps * 1000.0)
        rtts = browser_conns * (2 + extra_rtts_per_conn)
        cpu_ms = handshake_cpu_us / 1000.0
        total_ms = round(rtts * rtt_ms + serialization_ms + cpu_ms, 1)

        # Baseline (ECDSA-P256 / X25519) comparison
        base_bytes = (309 + 1400) * browser_conns
        base_ser_ms = (base_bytes * 8.0) / (mbps * 1000.0)
        base_cpu_ms = (539.0 * total_handshakes) / 1000.0
        base_total_ms = round((browser_conns * 2) * rtt_ms + base_ser_ms + base_cpu_ms, 1)
        return {
            "total_ms": total_ms,
            "baseline_ms": base_total_ms,
            "delta_ms": round(total_ms - base_total_ms, 1),
            "rtts": rtts,
            "extra_rtts": browser_conns * extra_rtts_per_conn,
            "serialization_ms": round(serialization_ms, 2),
        }

    wan_breakdown = {
        key: {"label": cfg["label"], **_compute_wan(cfg["rtt_ms"], cfg["mbps"])}
        for key, cfg in WAN_PROFILES.items()
    }

    return {
        "tls_cert_alg": tls_cert_alg,
        "tls_kex": tls_kex,
        "kex_rfc": kex["rfc"],
        "quantum_resistant_kex": kex["quantum_resistant"],
        "include_scts": include_scts,
        "connection_mode": connection_mode,
        "total_handshakes": total_handshakes,
        "client_hello_bytes": client_hello_bytes,
        "key_share_bytes": kex["key_share_bytes"],
        "sct_bytes": sct_bytes,
        "server_first_flight_bytes": server_first_flight_bytes,
        "total_handshake_bytes": total_handshake_bytes,
        "tcp_iw10_bytes": TCP_IW10_BYTES,
        "iw10_margin_bytes": iw10_margin_bytes,
        "iw10_overflow": iw10_overflow,
        "quic_limit_bytes": QUIC_INITIAL_FLIGHT_BYTES,
        "quic_overflow": quic_overflow,
        "extra_rtts_per_connection": extra_rtts_per_conn,
        "handshake_cpu_us": handshake_cpu_us,
        "selected_wan_profile": wan_profile,
        "wan_selected": wan_breakdown[wan_profile],
        "wan_all": wan_breakdown,
    }
