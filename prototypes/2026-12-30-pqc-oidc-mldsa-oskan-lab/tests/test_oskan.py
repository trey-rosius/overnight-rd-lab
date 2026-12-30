"""Unit tests for Fragile vs. OSKAN JWK Set parser and Cache-Control key withdrawal."""

from __future__ import annotations

from pqc_oidc_lab.crypto_jws import KeyRing
from pqc_oidc_lab.oskan import evaluate_oskan


def test_fragile_parser_crashes_on_unified_akp_jwks() -> None:
    ring = KeyRing()
    res = evaluate_oskan(
        ring,
        parser_mode="fragile",
        rp_profile="legacy_classical",
        inject_akp_key=True,
        separate_keys_uri=False,
    )
    assert res["parse_status"] == "FAILED"
    assert res["fatal_error"] is not None
    assert res["negotiated_alg"] is None


def test_oskan_parser_ignores_grease_and_isolates_keys_uri() -> None:
    ring = KeyRing()
    legacy = evaluate_oskan(
        ring,
        parser_mode="oskan",
        rp_profile="legacy_classical",
        inject_akp_key=True,
        inject_grease_key=True,
        separate_keys_uri=True,
    )
    assert legacy["parse_status"] == "OK"
    assert legacy["negotiated_alg"] == "ES256"

    pq_rp = evaluate_oskan(
        ring,
        parser_mode="oskan",
        rp_profile="pqc_mldsa44",
        inject_akp_key=True,
        inject_grease_key=True,
        separate_keys_uri=True,
    )
    assert pq_rp["parse_status"] == "OK"
    assert pq_rp["negotiated_alg"] == "ML-DSA-44"
    assert len(pq_rp["skipped_keys"]) >= 1


def test_cache_control_withdrawal_bounded() -> None:
    ring = KeyRing()
    stale = evaluate_oskan(
        ring,
        cache_policy="default_10m_ttl",
        elapsed_since_withdrawal_sec=120,
    )
    bounded = evaluate_oskan(
        ring,
        cache_policy="oskan_cache_bounded_60s",
        elapsed_since_withdrawal_sec=120,
    )
    assert stale["withdrawal_audit"]["status"] == "STALE_ACCEPTED_RISK"
    assert bounded["withdrawal_audit"]["status"] == "WITHDRAWN_REJECTED_SAFE"
