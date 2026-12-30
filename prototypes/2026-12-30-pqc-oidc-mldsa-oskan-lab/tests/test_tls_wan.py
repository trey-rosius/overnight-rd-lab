"""Unit tests for RFC 10024 TLS 1.3 flight sizing, TCP IW10, and WAN latency model."""

from __future__ import annotations

from pqc_oidc_lab.tls_wan import evaluate_tls_and_wan


def test_hybrid_kex_fits_iw10_with_minimal_delta() -> None:
    res = evaluate_tls_and_wan(
        tls_cert_alg="ECDSA-P256",
        tls_kex="X25519MLKEM768",
        include_scts=False,
        connection_mode="cold",
        wan_profile="mobile",
    )
    assert res["iw10_overflow"] is False
    assert res["extra_rtts_per_connection"] == 0
    assert res["key_share_bytes"] == 1216
    assert res["wan_selected"]["delta_ms"] < 10.0


def test_mldsa44_fits_iw10_only_without_scts() -> None:
    no_sct = evaluate_tls_and_wan("ML-DSA-44", "X25519MLKEM768", include_scts=False)
    with_sct = evaluate_tls_and_wan("ML-DSA-44", "X25519MLKEM768", include_scts=True)

    assert no_sct["iw10_overflow"] is False
    assert no_sct["server_first_flight_bytes"] <= 14600

    assert with_sct["iw10_overflow"] is True
    assert with_sct["server_first_flight_bytes"] > 14600


def test_mldsa65_overflows_iw10_and_adds_mobile_rtt() -> None:
    res = evaluate_tls_and_wan(
        tls_cert_alg="ML-DSA-65",
        tls_kex="X25519MLKEM768",
        include_scts=False,
        connection_mode="cold",
        wan_profile="mobile",
    )
    assert res["iw10_overflow"] is True
    assert res["server_first_flight_bytes"] == 16000
    assert res["extra_rtts_per_connection"] == 1
    assert 130.0 <= res["wan_selected"]["delta_ms"] <= 170.0
