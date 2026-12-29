from __future__ import annotations

import base64
import json
import unittest

from pqc_lab.attestation import (
    ROTATED_VAULT_SEED,
    build_html_escaped_email_preview,
    default_quantum_record,
    get_well_known_keys,
    sign_quantum_proof,
    verify_attestation,
)


class TestAttestation(unittest.TestCase):
    def test_mldsa65_sign_and_verify_roundtrip(self) -> None:
        well_known = get_well_known_keys()
        self.assertEqual(well_known["pinnedKeys"][0]["publicKeyBytes"], 1952)

        bundle = sign_quantum_proof(default_quantum_record())
        att = bundle["pqcAttestation"]
        self.assertEqual(att["alg"], "ML-DSA-65")
        self.assertEqual(att["signatureBytes"], 3309)

        verdict = verify_attestation(att, bundle["viewedProofId"])
        self.assertTrue(verdict["verified"])
        self.assertTrue(all(verdict["checks"].values()))

    def test_legacy_cert_link_is_rejected_as_unverified_link(self) -> None:
        bundle = sign_quantum_proof(default_quantum_record())
        verdict = verify_attestation(
            None,
            bundle["viewedProofId"],
            legacy_cert_param=bundle["legacyForgedCertExample"],
        )
        self.assertFalse(verdict["verified"])
        self.assertEqual(verdict["banner"], "UNVERIFIED LINK")

    def test_tampered_payload_cross_proof_replay_and_unpinned_key_rejected(self) -> None:
        bundle = sign_quantum_proof(default_quantum_record())
        att = dict(bundle["pqcAttestation"])

        # Tamper payload without re-signing
        tampered_obj = json.loads(base64.b64decode(att["payloadB64"]).decode("utf-8"))
        tampered_obj["severity"] = "none"
        tampered_att = dict(att)
        tampered_att["payloadB64"] = base64.b64encode(
            json.dumps(tampered_obj, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        v_tamper = verify_attestation(tampered_att, bundle["viewedProofId"])
        self.assertFalse(v_tamper["verified"])
        self.assertFalse(v_tamper["checks"]["signature_valid_fips204"])

        # Cross-proof replay
        v_replay = verify_attestation(att, "prf_wrong_999")
        self.assertFalse(v_replay["verified"])
        self.assertFalse(v_replay["checks"]["proof_id_matches_viewed"])

        # Unpinned key
        rotated = sign_quantum_proof(default_quantum_record(), seed_32=ROTATED_VAULT_SEED)
        v_unpinned = verify_attestation(rotated["pqcAttestation"], rotated["viewedProofId"])
        self.assertFalse(v_unpinned["verified"])
        self.assertFalse(v_unpinned["checks"]["key_is_pinned"])

    def test_email_preview_enforces_ownership_and_html_escapes(self) -> None:
        bundle = sign_quantum_proof(default_quantum_record())
        att = bundle["pqcAttestation"]

        denied = build_html_escaped_email_preview(
            att, bundle["viewedProofId"], "usr_attacker", "usr_alice_019", "a@b.com", "hi"
        )
        self.assertFalse(denied["sent"])
        self.assertEqual(denied["status"], 403)

        allowed = build_html_escaped_email_preview(
            att,
            bundle["viewedProofId"],
            "usr_alice_019",
            "usr_alice_019",
            "a@b.com",
            "<script>alert(1)</script>",
        )
        self.assertTrue(allowed["sent"])
        self.assertNotIn("<script>", allowed["escapedHtmlPreview"])
        self.assertIn("&lt;script&gt;", allowed["escapedHtmlPreview"])
