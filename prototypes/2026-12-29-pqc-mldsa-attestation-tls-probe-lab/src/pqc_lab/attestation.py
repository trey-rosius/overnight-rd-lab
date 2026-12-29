"""FIPS 204 ML-DSA-65 quantum-proof attestation and legacy ?cert= rejection.

Models arXiv:2612.41225 Section 3.2 & Section 4:
- Rejects forgeable base64 JSON /verify?cert=... links ("UNVERIFIED LINK").
- Derives the ML-DSA-65 signing key deterministically from a 32-byte Vault seed.
- Signs fixed-field-order UTF-8 payload bytes with context "sqll/quantum-proof/v1".
- Verifies against a pinned 1,952-byte ML-DSA-65 public key (never read from DB),
  checking algorithm, pinned key membership, kid, signature, doc type, and proofId binding.
- Validates owner-only HTML-escaped certificate email rendering.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

CONTEXT_STRING = b"sqll/quantum-proof/v1"
DOC_TYPE = "sqll/quantum-proof/v1"
DEFAULT_VAULT_SEED = hashlib.sha256(b"sqll-demo-synthetic-mldsa65-seed-v1").digest()
ROTATED_VAULT_SEED = hashlib.sha256(b"sqll-demo-unpinned-rotated-seed-v2").digest()


@dataclass(frozen=True)
class PinnedKeyEntry:
    kid: str
    algorithm: str
    public_key_b64: str
    sha256_fingerprint: str
    public_key_bytes_len: int
    context: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kid": self.kid,
            "algorithm": self.algorithm,
            "publicKeyB64": self.public_key_b64,
            "sha256Fingerprint": self.sha256_fingerprint,
            "publicKeyBytes": self.public_key_bytes_len,
            "context": self.context,
        }


def derive_signing_identity(seed_32: bytes = DEFAULT_VAULT_SEED) -> tuple[
    mldsa.MLDSA65PrivateKey,
    PinnedKeyEntry,
]:
    """Derive ML-DSA-65 private key inside the isolate from a 32-byte Vault seed."""
    sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed_32)
    pk = sk.public_key()
    pk_raw = pk.public_bytes_raw()
    fp = hashlib.sha256(pk_raw).hexdigest()
    kid = fp[:16]
    entry = PinnedKeyEntry(
        kid=kid,
        algorithm="ML-DSA-65",
        public_key_b64=base64.b64encode(pk_raw).decode("ascii"),
        sha256_fingerprint=fp,
        public_key_bytes_len=len(pk_raw),
        context=CONTEXT_STRING.decode("ascii"),
    )
    return sk, entry


def get_well_known_keys(seed_32: bytes = DEFAULT_VAULT_SEED) -> dict[str, Any]:
    """Return the /.well-known/sqll-pqc-keys.json payload."""
    _, entry = derive_signing_identity(seed_32)
    return {
        "schema": "sqll-pqc-keys/v1",
        "context": CONTEXT_STRING.decode("ascii"),
        "messageFormat": "fixed-field-order-utf8-json",
        "pinnedKeys": [entry.to_dict()],
    }


def default_quantum_record() -> dict[str, Any]:
    """Return a synthetic quantum-hardware proof record read by the server."""
    circuit_qasm = (
        "OPENQASM 2.0;\ninclude \"qelib1.inc\";\nqreg q[4];\n"
        "h q[0];\ncx q[0],q[1];\ncx q[1],q[2];\ncx q[2],q[3];\n"
    )
    result_counts = {"0000": 518, "1111": 506}
    circuit_digest = hashlib.sha256(circuit_qasm.encode("utf-8")).hexdigest()
    result_digest = hashlib.sha256(
        json.dumps(result_counts, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        "proofId": "prf_9a4c71d2e8",
        "scanId": "scn_20261229_001",
        "findingId": "fnd_rsa2048_cert",
        "ownerUserId": "usr_alice_019",
        "title": "TLS RSA-2048 Leaf Certificate Deprecated Post-2030",
        "severity": "medium",
        "cvssScore": 5.3,
        "jobId": "ibm_q_job_synthetic_7741",
        "backend": "ibm_torino_synthetic",
        "qubitCount": 133,
        "shotCount": 1024,
        "outcome": "completed",
        "verificationHash": circuit_digest,
        "resultDigest": result_digest,
        "hashInputs": ["circuit_qasm", "ibm_job_result"],
        "completedAt": "2026-12-29T01:02:14Z",
        "signedAt": "2026-12-29T01:02:15Z",
    }


def proof_facts_from_record(record: dict[str, Any]) -> bytes:
    """Serialize server-read facts in a fixed deterministic field order."""
    ordered = {
        "type": DOC_TYPE,
        "proofId": str(record["proofId"]),
        "scanId": str(record["scanId"]),
        "findingId": str(record["findingId"]),
        "title": str(record["title"]),
        "severity": str(record["severity"]),
        "cvssScore": float(record["cvssScore"]),
        "jobId": str(record["jobId"]),
        "backend": str(record["backend"]),
        "qubitCount": int(record["qubitCount"]),
        "shotCount": int(record["shotCount"]),
        "outcome": str(record["outcome"]),
        "verificationHash": str(record["verificationHash"]),
        "resultDigest": str(record["resultDigest"]),
        "hashInputs": list(record["hashInputs"]),
        "completedAt": str(record["completedAt"]),
        "signedAt": str(record["signedAt"]),
    }
    return json.dumps(ordered, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_quantum_proof(
    record: dict[str, Any] | None = None,
    seed_32: bytes = DEFAULT_VAULT_SEED,
) -> dict[str, Any]:
    """Sign server-read facts with FIPS 204 ML-DSA-65 and context sqll/quantum-proof/v1."""
    rec = record if record is not None else default_quantum_record()
    payload_bytes = proof_facts_from_record(rec)
    sk, key_entry = derive_signing_identity(seed_32)

    t0 = time.perf_counter_ns()
    sig_bytes = sk.sign(payload_bytes, context=CONTEXT_STRING)
    sign_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

    return {
        "viewedProofId": rec["proofId"],
        "ownerUserId": rec.get("ownerUserId", "usr_alice_019"),
        "pqcAttestation": {
            "alg": "ML-DSA-65",
            "kid": key_entry.kid,
            "context": CONTEXT_STRING.decode("ascii"),
            "payloadB64": base64.b64encode(payload_bytes).decode("ascii"),
            "signatureB64": base64.b64encode(sig_bytes).decode("ascii"),
            "payloadBytes": len(payload_bytes),
            "signatureBytes": len(sig_bytes),
            "signLatencyMs": round(sign_ms, 3),
        },
        "legacyForgedCertExample": base64.urlsafe_b64encode(
            json.dumps(
                {
                    "proofId": rec["proofId"],
                    "title": "FORGED: Zero-Risk Quantum Safe Pass",
                    "severity": "none",
                    "backend": "fake_simulator",
                }
            ).encode("utf-8")
        ).decode("ascii"),
    }


def verify_attestation(
    attestation: dict[str, Any] | None,
    viewed_proof_id: str,
    pinned_keys: list[dict[str, Any]] | None = None,
    legacy_cert_param: str | None = None,
) -> dict[str, Any]:
    """Verify an ML-DSA-65 attestation or explicitly reject legacy ?cert= links."""
    if legacy_cert_param:
        decoded_preview: Any = None
        try:
            padded = legacy_cert_param + "=" * (-len(legacy_cert_param) % 4)
            decoded_preview = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        except Exception:
            decoded_preview = {"raw": legacy_cert_param[:80]}
        return {
            "verified": False,
            "banner": "UNVERIFIED LINK",
            "reason": (
                "Legacy /verify?cert=<base64> links carry unsigned client JSON and are "
                "rejected. Only server-signed ML-DSA-65 proofs pinned via .well-known verify."
            ),
            "checks": {"legacy_cert_rejected": False},
            "decodedLegacyPayload": decoded_preview,
        }

    if not attestation:
        return {
            "verified": False,
            "banner": "UNVERIFIED",
            "reason": "Missing pqcAttestation object.",
            "checks": {},
        }

    checks: dict[str, bool] = {
        "algorithm_is_mldsa65": False,
        "key_is_pinned": False,
        "signature_valid_fips204": False,
        "payload_valid_json": False,
        "doc_type_matches": False,
        "proof_id_matches_viewed": False,
    }

    alg = attestation.get("alg")
    checks["algorithm_is_mldsa65"] = alg == "ML-DSA-65"
    if not checks["algorithm_is_mldsa65"]:
        return {
            "verified": False,
            "banner": "REJECTED",
            "reason": f"Unsupported or classical algorithm '{alg}'; expected 'ML-DSA-65'.",
            "checks": checks,
        }

    well_known = get_well_known_keys() if pinned_keys is None else {"pinnedKeys": pinned_keys}
    by_kid = {entry["kid"]: entry for entry in well_known["pinnedKeys"]}
    kid = attestation.get("kid", "")
    key_entry = by_kid.get(kid)
    checks["key_is_pinned"] = key_entry is not None
    if key_entry is None:
        return {
            "verified": False,
            "banner": "REJECTED",
            "reason": f"Key identifier '{kid}' is not in the pinned .well-known key set.",
            "checks": checks,
        }

    try:
        payload_bytes = base64.b64decode(attestation["payloadB64"], validate=True)
        sig_bytes = base64.b64decode(attestation["signatureB64"], validate=True)
        pk_raw = base64.b64decode(key_entry["publicKeyB64"], validate=True)
        pk = mldsa.MLDSA65PublicKey.from_public_bytes(pk_raw)
    except Exception as exc:
        return {
            "verified": False,
            "banner": "REJECTED",
            "reason": f"Malformed base64 attestation or public key material: {exc}",
            "checks": checks,
        }

    t0 = time.perf_counter_ns()
    try:
        pk.verify(sig_bytes, payload_bytes, context=CONTEXT_STRING)
        verify_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        checks["signature_valid_fips204"] = True
    except InvalidSignature:
        verify_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        return {
            "verified": False,
            "banner": "SIGNATURE INVALID",
            "reason": (
                "FIPS 204 ML-DSA-65 verification failed under context 'sqll/quantum-proof/v1' "
                "(payload tampered or signature mismatch)."
            ),
            "verifyLatencyMs": round(verify_ms, 3),
            "checks": checks,
        }

    try:
        payload_obj = json.loads(payload_bytes.decode("utf-8"))
        checks["payload_valid_json"] = isinstance(payload_obj, dict)
    except Exception as exc:
        return {
            "verified": False,
            "banner": "REJECTED",
            "reason": f"Signed payload is not valid UTF-8 JSON: {exc}",
            "verifyLatencyMs": round(verify_ms, 3),
            "checks": checks,
        }

    checks["doc_type_matches"] = payload_obj.get("type") == DOC_TYPE
    if not checks["doc_type_matches"]:
        return {
            "verified": False,
            "banner": "REJECTED",
            "reason": f"Unexpected document type '{payload_obj.get('type')}'.",
            "verifyLatencyMs": round(verify_ms, 3),
            "checks": checks,
        }

    signed_proof_id = payload_obj.get("proofId")
    checks["proof_id_matches_viewed"] = signed_proof_id == viewed_proof_id
    if not checks["proof_id_matches_viewed"]:
        return {
            "verified": False,
            "banner": "REJECTED",
            "reason": (
                f"Cross-proof replay blocked: signature binds proofId '{signed_proof_id}', "
                f"not viewed proof '{viewed_proof_id}'."
            ),
            "verifyLatencyMs": round(verify_ms, 3),
            "checks": checks,
            "parsedFacts": payload_obj,
        }

    return {
        "verified": True,
        "banner": "SIGNATURE VALID (FIPS 204 ML-DSA-65)",
        "reason": (
            "Pinned ML-DSA-65 key verified exact signed server facts under context "
            "'sqll/quantum-proof/v1'. Note: attests what the server recorded, not circuit "
            "correctness."
        ),
        "verifyLatencyMs": round(verify_ms, 3),
        "checks": checks,
        "parsedFacts": payload_obj,
    }


def build_html_escaped_email_preview(
    attestation: dict[str, Any],
    viewed_proof_id: str,
    caller_user_id: str,
    owner_user_id: str,
    recipient: str,
    note: str,
) -> dict[str, Any]:
    """Model the repaired certificate email endpoint: owner check + verified + HTML-escaped."""
    if caller_user_id != owner_user_id:
        return {
            "sent": False,
            "status": 403,
            "reason": "Owner check failed: caller does not own this quantum proof.",
        }

    verdict = verify_attestation(attestation, viewed_proof_id)
    if not verdict["verified"]:
        return {
            "sent": False,
            "status": 400,
            "reason": f"Cannot email unverified proof: {verdict['reason']}",
        }

    facts = verdict["parsedFacts"]
    escaped_html = (
        f"<h3>Verified Quantum-Hardware Proof ({html.escape(str(facts['proofId']))})</h3>"
        f"<p><strong>Finding:</strong> {html.escape(str(facts['title']))}</p>"
        f"<p><strong>Backend:</strong> {html.escape(str(facts['backend']))} "
        f"({html.escape(str(facts['qubitCount']))} qubits, "
        f"{html.escape(str(facts['shotCount']))} shots)</p>"
        f"<p><strong>Sender Note:</strong> {html.escape(note)}</p>"
    )
    return {
        "sent": True,
        "status": 200,
        "recipient": html.escape(recipient),
        "escapedHtmlPreview": escaped_html,
    }
