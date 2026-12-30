"""RFC 9964 ML-DSA, classical ES256/RS256, and composite JWS engine + OIDC Auth Code trace."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import asdict, dataclass
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature,
        encode_dss_signature,
    )

    HAS_CRYPTO = True
    HAS_MLDSA = hasattr(mldsa, "MLDSA44PrivateKey") and hasattr(mldsa, "MLDSA65PrivateKey")
except Exception:  # pragma: no cover - fallback when cryptography is absent
    HAS_CRYPTO = False
    HAS_MLDSA = False


COOKIE_CAP_BYTES = 4096
COOKIE_WARN_BYTES = 3500
HEADER_WARN_BYTES = 4096
HEADER_HARD_BYTES = 8192

COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"
COMPOSITE_LABEL = b"COMPSIG-MLDSA44-ECDSA-P256-SHA256"

# Reference measurements from arXiv:2612.40065v1 Section 4.1 & Table 5 (Xeon 2.3 GHz, OpenSSL 3.6.5)
PAPER_ALG_REF: dict[str, dict[str, Any]] = {
    "ES256": {
        "family": "Classical ECDSA (P-256)",
        "rfc": "RFC 7518",
        "pub_bytes": 64,
        "sig_bytes": 64,
        "paper_id_token_bytes": 643,
        "paper_access_token_bytes": 362,
        "paper_client_jwt_bytes": 499,
        "paper_jwk_bytes": 160,
        "paper_sign_us": 45.0,
        "paper_verify_us": 88.0,
    },
    "RS256": {
        "family": "Classical RSA-2048",
        "rfc": "RFC 7518",
        "pub_bytes": 256,
        "sig_bytes": 256,
        "paper_id_token_bytes": 903,
        "paper_access_token_bytes": 622,
        "paper_client_jwt_bytes": 759,
        "paper_jwk_bytes": 420,
        "paper_sign_us": 680.0,
        "paper_verify_us": 19.0,
    },
    "ML-DSA-44": {
        "family": "Post-Quantum FIPS 204",
        "rfc": "RFC 9964 (AKP)",
        "pub_bytes": 1312,
        "sig_bytes": 2420,
        "paper_id_token_bytes": 3789,
        "paper_access_token_bytes": 3509,
        "paper_client_jwt_bytes": 3646,
        "paper_jwk_bytes": 1824,
        "paper_sign_us": 660.0,
        "paper_verify_us": 111.0,
    },
    "ML-DSA-44-ES256": {
        "family": "PQ/T Composite Hybrid",
        "rfc": "draft-ietf-jose-pq-composite-sigs",
        "pub_bytes": 1376,
        "sig_bytes": 2484,
        "paper_id_token_bytes": 3882,
        "paper_access_token_bytes": 3602,
        "paper_client_jwt_bytes": 3739,
        "paper_jwk_bytes": 2010,
        "paper_sign_us": 715.0,
        "paper_verify_us": 157.0,
    },
    "ML-DSA-65": {
        "family": "Post-Quantum FIPS 204",
        "rfc": "RFC 9964 (AKP)",
        "pub_bytes": 1952,
        "sig_bytes": 3309,
        "paper_id_token_bytes": 4974,
        "paper_access_token_bytes": 4694,
        "paper_client_jwt_bytes": 4831,
        "paper_jwk_bytes": 2677,
        "paper_sign_us": 1180.0,
        "paper_verify_us": 168.0,
    },
}

SUPPORTED_TOKEN_ALGS = tuple(PAPER_ALG_REF.keys())


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _composite_message(signing_input: bytes) -> bytes:
    digest = hashlib.sha256(signing_input).digest()
    ctx = b""
    return COMPOSITE_PREFIX + COMPOSITE_LABEL + len(ctx).to_bytes(1, "big") + ctx + digest


@dataclass
class KeyBundle:
    alg: str
    kid: str
    backend: str
    private_obj: Any
    public_obj: Any
    jwk: dict[str, Any]


class KeyRing:
    """Deterministic local keyring using real OpenSSL FIPS 204 / ECDSA / RSA keys."""

    def __init__(self, seed_label: str = "overnight-rd-lab-2026-12-30") -> None:
        self._seed_label = seed_label
        self._bundles: dict[str, KeyBundle] = {}

    def _seed_bytes(self, tag: str, length: int = 32) -> bytes:
        return hashlib.sha256(f"{self._seed_label}:{tag}".encode()).digest()[:length]

    def get(self, alg: str) -> KeyBundle:
        if alg not in PAPER_ALG_REF:
            raise ValueError(f"Unsupported token algorithm: {alg}")
        if alg not in self._bundles:
            self._bundles[alg] = self._build_bundle(alg)
        return self._bundles[alg]

    def _build_bundle(self, alg: str) -> KeyBundle:
        kid = f"op-{alg.lower()}-2026-12"
        mock_only = os.getenv("FORCE_CRYPTO_MOCK", "0") == "1"

        if not HAS_CRYPTO or mock_only:
            return self._mock_bundle(alg, kid)

        if alg == "ES256":
            priv_val = int.from_bytes(self._seed_bytes("es256"), "big")
            # P-256 order N > 2^255; clamp cleanly into [1, N-1]
            curve_order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
            priv = ec.derive_private_key((priv_val % (curve_order - 1)) + 1, ec.SECP256R1())
            pub = priv.public_key()
            nums = pub.public_numbers()
            jwk = {
                "kty": "EC",
                "crv": "P-256",
                "alg": "ES256",
                "use": "sig",
                "kid": kid,
                "x": b64url_encode(nums.x.to_bytes(32, "big")),
                "y": b64url_encode(nums.y.to_bytes(32, "big")),
            }
            return KeyBundle(alg, kid, "cryptography-ecdsa-p256", priv, pub, jwk)

        if alg == "RS256":
            priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pub = priv.public_key()
            nums = pub.public_numbers()
            n_bytes = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
            e_bytes = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
            jwk = {
                "kty": "RSA",
                "alg": "RS256",
                "use": "sig",
                "kid": kid,
                "n": b64url_encode(n_bytes),
                "e": b64url_encode(e_bytes),
            }
            return KeyBundle(alg, kid, "cryptography-rsa-2048", priv, pub, jwk)

        if alg == "ML-DSA-44" and HAS_MLDSA:
            priv = mldsa.MLDSA44PrivateKey.from_seed_bytes(self._seed_bytes("mldsa44"))
            pub = priv.public_key()
            jwk = {
                "kty": "AKP",
                "alg": "ML-DSA-44",
                "use": "sig",
                "kid": kid,
                "pub": b64url_encode(pub.public_bytes_raw()),
            }
            return KeyBundle(alg, kid, "cryptography-fips204-mldsa44", priv, pub, jwk)

        if alg == "ML-DSA-65" and HAS_MLDSA:
            priv = mldsa.MLDSA65PrivateKey.from_seed_bytes(self._seed_bytes("mldsa65"))
            pub = priv.public_key()
            jwk = {
                "kty": "AKP",
                "alg": "ML-DSA-65",
                "use": "sig",
                "kid": kid,
                "pub": b64url_encode(pub.public_bytes_raw()),
            }
            return KeyBundle(alg, kid, "cryptography-fips204-mldsa65", priv, pub, jwk)

        if alg == "ML-DSA-44-ES256" and HAS_MLDSA:
            mldsa_bundle = self.get("ML-DSA-44")
            ec_bundle = self.get("ES256")
            composite_pub_raw = (
                mldsa_bundle.public_obj.public_bytes_raw()
                + ec_bundle.public_obj.public_bytes(
                    serialization.Encoding.X962,
                    serialization.PublicFormat.UncompressedPoint,
                )
            )
            jwk = {
                "kty": "AKP",
                "alg": "ML-DSA-44-ES256",
                "use": "sig",
                "kid": kid,
                "pub": b64url_encode(composite_pub_raw),
            }
            return KeyBundle(
                alg,
                kid,
                "cryptography-composite-mldsa44-p256",
                (mldsa_bundle.private_obj, ec_bundle.private_obj),
                (mldsa_bundle.public_obj, ec_bundle.public_obj),
                jwk,
            )

        return self._mock_bundle(alg, kid)

    def _mock_bundle(self, alg: str, kid: str) -> KeyBundle:
        ref = PAPER_ALG_REF[alg]
        secret = self._seed_bytes(f"mock:{alg}")
        pub_raw = hashlib.shake_256(secret + b":pub").digest(ref["pub_bytes"])
        if alg == "ES256":
            jwk = {
                "kty": "EC",
                "crv": "P-256",
                "alg": "ES256",
                "use": "sig",
                "kid": kid,
                "x": b64url_encode(pub_raw[:32]),
                "y": b64url_encode(pub_raw[32:64]),
            }
        elif alg == "RS256":
            jwk = {
                "kty": "RSA",
                "alg": "RS256",
                "use": "sig",
                "kid": kid,
                "n": b64url_encode(pub_raw),
                "e": "AQAB",
            }
        else:
            jwk = {
                "kty": "AKP",
                "alg": alg,
                "use": "sig",
                "kid": kid,
                "pub": b64url_encode(pub_raw),
            }
        return KeyBundle(alg, kid, "mock-deterministic", secret, pub_raw, jwk)


def sign_jws(keyring: KeyRing, alg: str, payload: dict[str, Any]) -> tuple[str, float, str]:
    """Sign a compact JWS and return (compact_token, sign_us, crypto_backend)."""
    bundle = keyring.get(alg)
    header = {"alg": alg, "typ": "JWT", "kid": bundle.kid}
    signing_input = (
        b64url_encode(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    ).encode("ascii")

    t0 = time.perf_counter_ns()
    if bundle.backend == "cryptography-ecdsa-p256":
        der_sig = bundle.private_obj.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    elif bundle.backend == "cryptography-rsa-2048":
        raw_sig = bundle.private_obj.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif bundle.backend in ("cryptography-fips204-mldsa44", "cryptography-fips204-mldsa65"):
        raw_sig = bundle.private_obj.sign(signing_input)
    elif bundle.backend == "cryptography-composite-mldsa44-p256":
        mldsa_sk, ec_sk = bundle.private_obj
        m_prime = _composite_message(signing_input)
        sig_pq = mldsa_sk.sign(m_prime, context=COMPOSITE_LABEL)
        der_ec = ec_sk.sign(m_prime, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_ec)
        raw_sig = sig_pq + r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        sig_len = PAPER_ALG_REF[alg]["sig_bytes"]
        mac = hmac.new(bundle.private_obj, signing_input, hashlib.sha256).digest()
        raw_sig = mac + hashlib.shake_256(mac + signing_input).digest(max(0, sig_len - len(mac)))
        raw_sig = raw_sig[:sig_len]
    sign_us = (time.perf_counter_ns() - t0) / 1000.0

    compact = f"{signing_input.decode('ascii')}.{b64url_encode(raw_sig)}"
    return compact, round(sign_us, 1), bundle.backend


def verify_jws(keyring: KeyRing, compact: str, expected_alg: str) -> tuple[bool, float, str]:
    """Verify a compact JWS signature and return (valid, verify_us, reason)."""
    parts = compact.split(".")
    if len(parts) != 3:
        return False, 0.0, "malformed_jws_segments"
    try:
        header = json.loads(b64url_decode(parts[0]).decode())
        sig = b64url_decode(parts[2])
    except Exception:
        return False, 0.0, "invalid_base64_or_json"

    alg = header.get("alg")
    if alg != expected_alg:
        return False, 0.0, f"alg_mismatch:{alg}!={expected_alg}"

    bundle = keyring.get(alg)
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")

    t0 = time.perf_counter_ns()
    try:
        if bundle.backend == "cryptography-ecdsa-p256":
            if len(sig) != 64:
                return False, 0.0, "invalid_ecdsa_sig_len"
            r = int.from_bytes(sig[:32], "big")
            s = int.from_bytes(sig[32:], "big")
            bundle.public_obj.verify(
                encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256())
            )
        elif bundle.backend == "cryptography-rsa-2048":
            bundle.public_obj.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
        elif bundle.backend in ("cryptography-fips204-mldsa44", "cryptography-fips204-mldsa65"):
            bundle.public_obj.verify(sig, signing_input)
        elif bundle.backend == "cryptography-composite-mldsa44-p256":
            mldsa_pk, ec_pk = bundle.public_obj
            if len(sig) != 2420 + 64:
                return False, 0.0, "invalid_composite_sig_len"
            sig_pq, sig_ec = sig[:2420], sig[2420:]
            m_prime = _composite_message(signing_input)
            mldsa_pk.verify(sig_pq, m_prime, context=COMPOSITE_LABEL)
            r = int.from_bytes(sig_ec[:32], "big")
            s = int.from_bytes(sig_ec[32:], "big")
            ec_pk.verify(encode_dss_signature(r, s), m_prime, ec.ECDSA(hashes.SHA256()))
        else:
            sig_len = PAPER_ALG_REF[alg]["sig_bytes"]
            mac = hmac.new(bundle.private_obj, signing_input, hashlib.sha256).digest()
            expected_sig = (
                mac + hashlib.shake_256(mac + signing_input).digest(max(0, sig_len - len(mac)))
            )[:sig_len]
            if not hmac.compare_digest(sig, expected_sig):
                return False, 0.0, "mock_hmac_mismatch"
    except InvalidSignature:
        verify_us = (time.perf_counter_ns() - t0) / 1000.0
        return False, round(verify_us, 1), "invalid_signature"
    except Exception as exc:
        verify_us = (time.perf_counter_ns() - t0) / 1000.0
        return False, round(verify_us, 1), f"verify_error:{type(exc).__name__}"

    verify_us = (time.perf_counter_ns() - t0) / 1000.0
    return True, round(verify_us, 1), "verified"


@dataclass
class TokenMetrics:
    name: str
    alg: str
    total_bytes: int
    header_bytes: int
    payload_bytes: int
    signature_bytes: int
    sign_us_local: float
    verify_us_local: float
    paper_ref_bytes: int
    verified: bool
    verify_status: str
    backend: str
    preview: str


def build_benchmark_claims(alg: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Build deterministic 14-claim OIDC ID Token, Access Token, and private_key_jwt claims."""
    now = 1767056593
    id_claims = {
        "iss": "https://op.pqc-oidc.local",
        "sub": "usr_01JGQX9M4W8R7K3V2N6P5T1Y0Z",
        "aud": "rp-oidc-workbench-client",
        "nonce": "n-0S6_WzA2Mj",
        "acr": "urn:mace:incommon:iap:silver",
        "amr": ["pwd", "hwk"],
        "at_hash": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        "sid": "sid_9a82f71c44b9e102",
        "iat": now,
        "exp": now + 300,
        "name": "Ada Lovelace",
        "email": "ada.lovelace@example.org",
        "given_name": "Ada",
        "family_name": "Lovelace",
    }
    access_claims = {
        "iss": "https://op.pqc-oidc.local",
        "sub": "usr_01JGQX9M4W8R7K3V2N6P5T1Y0Z",
        "aud": "https://rs.pqc-oidc.local/api",
        "scope": "openid profile email",
        "jti": f"at-{alg.lower()}-001",
        "iat": now,
        "exp": now + 300,
    }
    client_jwt_claims = {
        "iss": "rp-oidc-workbench-client",
        "sub": "rp-oidc-workbench-client",
        "aud": "https://op.pqc-oidc.local/token",
        "jti": f"cj-{alg.lower()}-001",
        "iat": now,
        "exp": now + 60,
    }
    return id_claims, access_claims, client_jwt_claims


def evaluate_token_flow(keyring: KeyRing, alg: str) -> dict[str, Any]:
    """Sign & verify ID Token, Access Token, and private_key_jwt; audit RFC 6265 & proxy caps."""
    id_claims, access_claims, client_claims = build_benchmark_claims(alg)
    ref = PAPER_ALG_REF[alg]

    specs = [
        ("id_token", id_claims, ref["paper_id_token_bytes"]),
        ("access_token", access_claims, ref["paper_access_token_bytes"]),
        ("private_key_jwt", client_claims, ref["paper_client_jwt_bytes"]),
    ]

    tokens: list[TokenMetrics] = []
    for name, claims, paper_bytes in specs:
        compact, sign_us, backend = sign_jws(keyring, alg, claims)
        ok, verify_us, status = verify_jws(keyring, compact, alg)
        seg_h, seg_p, seg_s = compact.split(".")
        tokens.append(
            TokenMetrics(
                name=name,
                alg=alg,
                total_bytes=len(compact),
                header_bytes=len(seg_h),
                payload_bytes=len(seg_p),
                signature_bytes=len(seg_s),
                sign_us_local=sign_us,
                verify_us_local=verify_us,
                paper_ref_bytes=paper_bytes,
                verified=ok,
                verify_status=status,
                backend=backend,
                preview=f"{compact[:48]}...{compact[-24:]}",
            )
        )

    id_tok, access_tok, client_tok = tokens
    cookie_overhead_bytes = 96  # Typical cookie name + HttpOnly; Secure; SameSite=Lax; Path=/
    cookie_total_bytes = id_tok.total_bytes + cookie_overhead_bytes
    cookie_margin_bytes = COOKIE_CAP_BYTES - id_tok.total_bytes

    if id_tok.total_bytes > COOKIE_CAP_BYTES:
        cookie_status = "OVERFLOW"
    elif cookie_total_bytes > COOKIE_CAP_BYTES or id_tok.total_bytes >= COOKIE_WARN_BYTES:
        cookie_status = "TIGHT_MARGIN"
    else:
        cookie_status = "SAFE"

    auth_header_bytes = len("Authorization: Bearer ") + access_tok.total_bytes
    if auth_header_bytes > HEADER_HARD_BYTES:
        header_status = "OVERFLOW_8K"
    elif auth_header_bytes > HEADER_WARN_BYTES:
        header_status = "EXCEEDS_4K_HEADER"
    else:
        header_status = "SAFE"

    envelope = '{"token_type":"Bearer","expires_in":300,"id_token":"","access_token":""}'
    token_response_bytes = id_tok.total_bytes + access_tok.total_bytes + len(envelope)
    total_sign_us = round(sum(t.sign_us_local for t in tokens), 1)
    total_verify_us = round(sum(t.verify_us_local for t in tokens), 1)
    op_sign_pair_us = max(1.0, ref["paper_sign_us"] * 2.0)
    op_single_core_logins_per_sec = int(1_000_000.0 / op_sign_pair_us)

    return {
        "alg": alg,
        "family": ref["family"],
        "rfc": ref["rfc"],
        "backend": id_tok.backend,
        "jwk": keyring.get(alg).jwk,
        "jwk_bytes": len(json.dumps(keyring.get(alg).jwk, separators=(",", ":"))),
        "tokens": [asdict(t) for t in tokens],
        "limits": {
            "rfc6265_cookie_cap_bytes": COOKIE_CAP_BYTES,
            "id_token_bytes": id_tok.total_bytes,
            "id_token_paper_bytes": ref["paper_id_token_bytes"],
            "cookie_margin_bytes": cookie_margin_bytes,
            "cookie_with_attrs_bytes": cookie_total_bytes,
            "cookie_status": cookie_status,
            "auth_header_bytes": auth_header_bytes,
            "header_status": header_status,
            "token_response_bytes": token_response_bytes,
            "client_assertion_bytes": client_tok.total_bytes,
        },
        "cpu_summary": {
            "local_3x_sign_us": total_sign_us,
            "local_3x_verify_us": total_verify_us,
            "paper_sign_us_single": ref["paper_sign_us"],
            "paper_verify_us_single": ref["paper_verify_us"],
            "op_single_core_logins_per_sec_ref": op_single_core_logins_per_sec,
        },
    }
