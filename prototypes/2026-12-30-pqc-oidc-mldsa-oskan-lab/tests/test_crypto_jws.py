"""Unit tests for RFC 9964 ML-DSA, ES256, RS256, and composite JWS signatures."""

from __future__ import annotations

from pqc_oidc_lab.crypto_jws import (
    SUPPORTED_TOKEN_ALGS,
    KeyRing,
    evaluate_token_flow,
    sign_jws,
    verify_jws,
)


def test_sign_verify_and_tamper_rejection_all_algs() -> None:
    ring = KeyRing()
    payload = {"iss": "https://op.pqc-oidc.local", "sub": "user-123", "nonce": "abc"}

    for alg in SUPPORTED_TOKEN_ALGS:
        token, sign_us, _backend = sign_jws(ring, alg, payload)
        assert sign_us >= 0.0
        ok, verify_us, status = verify_jws(ring, token, alg)
        assert ok is True, f"{alg} failed verification: {status}"
        assert verify_us >= 0.0

        # Tamper with payload segment (flip 1 char safely)
        h, p, s = token.split(".")
        tampered_p = ("A" if p[0] != "A" else "B") + p[1:]
        tampered = f"{h}.{tampered_p}.{s}"
        bad_ok, _, _ = verify_jws(ring, tampered, alg)
        assert bad_ok is False, f"{alg} accepted tampered payload"


def test_rfc6265_cookie_cliff_across_algorithms() -> None:
    ring = KeyRing()
    es256 = evaluate_token_flow(ring, "ES256")
    mldsa44 = evaluate_token_flow(ring, "ML-DSA-44")
    comp = evaluate_token_flow(ring, "ML-DSA-44-ES256")
    mldsa65 = evaluate_token_flow(ring, "ML-DSA-65")

    assert es256["limits"]["cookie_status"] == "SAFE"
    assert es256["limits"]["id_token_bytes"] < 1000

    assert mldsa44["limits"]["cookie_status"] == "TIGHT_MARGIN"
    assert 3500 <= mldsa44["limits"]["id_token_bytes"] <= 4096

    # Composite adds ~93 bytes over ML-DSA-44
    delta_comp = comp["limits"]["id_token_bytes"] - mldsa44["limits"]["id_token_bytes"]
    assert 70 <= delta_comp <= 120

    assert mldsa65["limits"]["cookie_status"] == "OVERFLOW"
    assert mldsa65["limits"]["id_token_bytes"] > 4096
