"""OSKAN JWK-Agility, JWK Set Robustness, and Cache-Control Key-Withdrawal Lab."""

from __future__ import annotations

from typing import Any

from .crypto_jws import KeyRing

SUPPORTED_RP_PROFILES: dict[str, dict[str, Any]] = {
    "legacy_classical": {
        "label": "Legacy RP (RS256 + ES256 only)",
        "supported_algs": ["ES256", "RS256"],
        "supported_ktys": ["EC", "RSA"],
    },
    "pqc_mldsa44": {
        "label": "PQ-Ready RP (ML-DSA-44 + ES256 + RS256)",
        "supported_algs": ["ML-DSA-44", "ES256", "RS256"],
        "supported_ktys": ["AKP", "EC", "RSA"],
    },
    "pqc_full": {
        "label": "Full PQ + Composite RP (All PQC + Classical)",
        "supported_algs": ["ML-DSA-65", "ML-DSA-44-ES256", "ML-DSA-44", "ES256", "RS256"],
        "supported_ktys": ["AKP", "EC", "RSA"],
    },
}

CACHE_POLICIES: dict[str, dict[str, Any]] = {
    "ignore_cache_control_24h": {
        "label": "Broken Verifier (Ignores Cache-Control, 24h stale cache)",
        "effective_ttl_sec": 86400,
        "honors_cache_control": False,
        "fetches_per_hour_per_rp": 0.04,
    },
    "default_10m_ttl": {
        "label": "Default JWT Library (Ignores header, 10-min hard TTL)",
        "effective_ttl_sec": 600,
        "honors_cache_control": False,
        "fetches_per_hour_per_rp": 6.0,
    },
    "oskan_cache_bounded_60s": {
        "label": "OSKAN Cache-Bounded (Honors Cache-Control: max-age=60)",
        "effective_ttl_sec": 60,
        "honors_cache_control": True,
        "fetches_per_hour_per_rp": 60.0,
    },
}


def build_discovery_and_jwks(
    keyring: KeyRing,
    inject_akp_key: bool = True,
    inject_grease_key: bool = False,
    separate_keys_uri: bool = True,
    cache_max_age_sec: int = 60,
) -> dict[str, Any]:
    """Generate OIDC discovery metadata plus classical jwks.json and OSKAN keys.json."""
    es256_jwk = keyring.get("ES256").jwk
    rs256_jwk = keyring.get("RS256").jwk
    mldsa44_jwk = keyring.get("ML-DSA-44").jwk
    mldsa65_jwk = keyring.get("ML-DSA-65").jwk

    grease_jwk = {
        "kty": "GREASE",
        "alg": "GREASE_0x0A0A",
        "use": "sig",
        "kid": "grease-0a0a-probe",
        "pub": "Z3JlYXNlLXBxcC1hZ2lsaXR5LXByb2Jl",
    }

    classical_keys = [es256_jwk, rs256_jwk]
    pqc_keys = [mldsa44_jwk, mldsa65_jwk]

    if separate_keys_uri:
        jwks_keys = list(classical_keys)
        oskan_keys = list(pqc_keys) + list(classical_keys)
        if inject_grease_key:
            oskan_keys.append(grease_jwk)
    else:
        jwks_keys = list(classical_keys)
        if inject_akp_key:
            jwks_keys.extend(pqc_keys)
        if inject_grease_key:
            jwks_keys.append(grease_jwk)
        oskan_keys = list(jwks_keys)

    discovery = {
        "issuer": "https://op.pqc-oidc.local",
        "authorization_endpoint": "https://op.pqc-oidc.local/authorize",
        "token_endpoint": "https://op.pqc-oidc.local/token",
        "jwks_uri": "http://127.0.0.1:8730/jwks.json",
        "keys_uri": "http://127.0.0.1:8730/oskan/keys.json" if separate_keys_uri else None,
        "id_token_signing_alg_values_supported": [
            "ES256",
            "RS256",
            *(["ML-DSA-44", "ML-DSA-65"] if inject_akp_key else []),
        ],
        "id_token_signing_alg_values_sorted": [
            "ML-DSA-44",
            "ML-DSA-44-ES256",
            "ES256",
            "RS256",
            "ML-DSA-65",
        ],
        "oskan_cache_control": f"public, max-age={cache_max_age_sec}, must-revalidate",
    }

    return {
        "discovery": discovery,
        "jwks": {"keys": jwks_keys},
        "oskan_keys": {"keys": oskan_keys},
    }


def evaluate_oskan(
    keyring: KeyRing,
    parser_mode: str = "oskan",
    rp_profile: str = "legacy_classical",
    inject_akp_key: bool = True,
    inject_grease_key: bool = False,
    separate_keys_uri: bool = True,
    requested_alg: str = "",
    cache_policy: str = "oskan_cache_bounded_60s",
    elapsed_since_withdrawal_sec: int = 120,
) -> dict[str, Any]:
    """Simulate Fragile vs. OSKAN JWK Set parsing, alg negotiation, and Cache-Control withdrawal."""
    if parser_mode not in ("fragile", "oskan"):
        raise ValueError(f"Unsupported parser_mode: {parser_mode}")
    if rp_profile not in SUPPORTED_RP_PROFILES:
        raise ValueError(f"Unsupported rp_profile: {rp_profile}")
    if cache_policy not in CACHE_POLICIES:
        raise ValueError(f"Unsupported cache_policy: {cache_policy}")

    docs = build_discovery_and_jwks(
        keyring=keyring,
        inject_akp_key=inject_akp_key,
        inject_grease_key=inject_grease_key,
        separate_keys_uri=separate_keys_uri,
    )
    rp = SUPPORTED_RP_PROFILES[rp_profile]

    # Legacy RPs always read jwks_uri; PQ-ready OSKAN RPs read keys_uri when advertised.
    if parser_mode == "oskan" and separate_keys_uri and "AKP" in rp["supported_ktys"]:
        target_uri = "keys_uri (/oskan/keys.json)"
        target_keys = docs["oskan_keys"]["keys"]
    else:
        target_uri = "jwks_uri (/jwks.json)"
        target_keys = docs["jwks"]["keys"]

    accepted_keys: list[dict[str, str]] = []
    skipped_keys: list[dict[str, str]] = []
    fatal_error: str | None = None

    for key in target_keys:
        kty = str(key.get("kty", ""))
        alg = str(key.get("alg", ""))
        kid = str(key.get("kid", ""))

        if kty not in rp["supported_ktys"] or (alg and alg not in rp["supported_algs"]):
            reason = f"Unsupported kty='{kty}', alg='{alg}'"
            if parser_mode == "fragile":
                fatal_error = (
                    f"JWKSetParseError on {target_uri} at kid='{kid}': {reason}. "
                    "Entire JWK Set rejected (classical ES256/RS256 logins broken!)."
                )
                accepted_keys = []
                break
            skipped_keys.append({"kid": kid, "kty": kty, "alg": alg, "action": "ignored_per_oskan"})
        else:
            accepted_keys.append({"kid": kid, "kty": kty, "alg": alg, "action": "loaded"})

    parse_status = "FAILED" if fatal_error else "OK"

    # Algorithm negotiation (OSKAN id_token_signing_alg_values_sorted + per-request parameter)
    sorted_op_prefs: list[str] = docs["discovery"]["id_token_signing_alg_values_sorted"]
    available_algs = {k["alg"] for k in accepted_keys}
    negotiated_alg: str | None = None
    negotiation_note = ""

    if fatal_error:
        negotiation_note = "Aborted: JWK Set parser crashed before algorithm negotiation."
    elif requested_alg:
        if requested_alg in available_algs and requested_alg in rp["supported_algs"]:
            negotiated_alg = requested_alg
            negotiation_note = f"Per-request jwt_signing_algorithm='{requested_alg}' honored."
        else:
            negotiated_alg = next((a for a in sorted_op_prefs if a in available_algs), None)
            negotiation_note = (
                f"Requested '{requested_alg}' unavailable for this RP; "
                f"fell back to sorted preference '{negotiated_alg}'."
            )
    else:
        negotiated_alg = next((a for a in sorted_op_prefs if a in available_algs), None)
        negotiation_note = (
            f"Negotiated highest-priority mutual algorithm '{negotiated_alg}' "
            "from id_token_signing_alg_values_sorted."
        )

    # Cache-Control key withdrawal audit
    cp = CACHE_POLICIES[cache_policy]
    ttl = cp["effective_ttl_sec"]
    elapsed = max(0, int(elapsed_since_withdrawal_sec))
    still_accepts_withdrawn = elapsed < ttl
    withdrawal_status = (
        "STALE_ACCEPTED_RISK" if still_accepts_withdrawn else "WITHDRAWN_REJECTED_SAFE"
    )

    import json

    jwks_bytes = len(json.dumps({"keys": target_keys}, separators=(",", ":")))
    hourly_kb_per_1k_rps = round((jwks_bytes * cp["fetches_per_hour_per_rp"] * 1000.0) / 1024.0, 1)

    return {
        "parser_mode": parser_mode,
        "rp_profile": rp_profile,
        "rp_label": rp["label"],
        "target_uri": target_uri,
        "inject_akp_key": inject_akp_key,
        "inject_grease_key": inject_grease_key,
        "separate_keys_uri": separate_keys_uri,
        "parse_status": parse_status,
        "fatal_error": fatal_error,
        "accepted_keys": accepted_keys,
        "skipped_keys": skipped_keys,
        "negotiated_alg": negotiated_alg,
        "negotiation_note": negotiation_note,
        "withdrawal_audit": {
            "cache_policy": cache_policy,
            "policy_label": cp["label"],
            "honors_cache_control": cp["honors_cache_control"],
            "effective_ttl_sec": ttl,
            "elapsed_since_withdrawal_sec": elapsed,
            "still_accepts_withdrawn_key": still_accepts_withdrawn,
            "status": withdrawal_status,
            "jwk_set_bytes": jwks_bytes,
            "hourly_bandwidth_kb_1k_rps": hourly_kb_per_1k_rps,
        },
        "discovery": docs["discovery"],
    }
