from __future__ import annotations

import unittest

from pqc_lab.key_storage import (
    DEMO_VAULT_MASTER_KEY,
    attacker_decrypt_v1_offline,
    attacker_decrypt_v2_without_vault,
    decrypt_v2_repaired,
    encrypt_v1_vulnerable,
    encrypt_v2_repaired,
    run_key_storage_break_and_fix,
)


class TestKeyStorage(unittest.TestCase):
    def test_v1_decrypts_offline_using_only_public_jwt_prefix(self) -> None:
        secret = "synthetic-third-party-api-key-991"
        row = encrypt_v1_vulnerable(secret, user_id="usr_alice_019")
        exploit = attacker_decrypt_v1_offline(row)
        self.assertTrue(exploit["recovered"])
        self.assertEqual(exploit["recovered_plaintext"], secret)
        self.assertFalse(exploit["attacker_inputs"]["vault_secret_needed"])

    def test_v2_blocks_offline_attack_and_cross_user_row_copy(self) -> None:
        secret = "synthetic-third-party-api-key-991"
        row = encrypt_v2_repaired(
            secret, user_id="usr_alice_019", master_key=DEMO_VAULT_MASTER_KEY
        )

        offline = attacker_decrypt_v2_without_vault(row)
        self.assertFalse(offline["recovered"])

        legit = decrypt_v2_repaired(row, "usr_alice_019", DEMO_VAULT_MASTER_KEY)
        self.assertTrue(legit["ok"])
        self.assertEqual(legit["plaintext"], secret)

        cross_user = decrypt_v2_repaired(row, "usr_bob_042", DEMO_VAULT_MASTER_KEY)
        self.assertFalse(cross_user["ok"])
        self.assertIn("InvalidTag", cross_user["error"])

    def test_break_and_fix_summary_structure(self) -> None:
        res = run_key_storage_break_and_fix("tok-abc", "usr_1", "usr_2")
        self.assertTrue(res["v1_vulnerable"]["offline_exploit"]["recovered"])
        self.assertFalse(res["v2_repaired"]["offline_attacker_attempt"]["recovered"])
        self.assertTrue(res["v2_repaired"]["legitimate_service_role_decrypt"]["ok"])
        self.assertFalse(res["v2_repaired"]["cross_user_row_copy_attempt"]["ok"])
