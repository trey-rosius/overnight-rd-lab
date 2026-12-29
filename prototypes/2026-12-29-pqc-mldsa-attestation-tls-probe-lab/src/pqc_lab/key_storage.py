"""Key-storage break-and-fix module modeling arXiv:2612.41225 Section 3.1.

Reproduces the vulnerable v1 schema (AES-256-GCM with a key derived by PBKDF2
over the fixed 32-character JWT header prefix of a service-role token) and the
repaired v2 schema (256-bit Vault master key + HKDF-SHA-256 per-user subkeys +
user_id bound as AES-256-GCM Associated Authenticated Data).
"""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import asdict, dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Every HS256 JWT begins with base64url('{"alg":"HS256","typ":"JWT"}')
SYNTHETIC_SERVICE_ROLE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoic3FybC1kZW1vIn0."
    "synthetic-signature-placeholder-only"
)
PUBLIC_JWT_PREFIX = SYNTHETIC_SERVICE_ROLE_JWT[:32]
V1_PBKDF2_ITERATIONS = 100_000
V2_HKDF_SALT = b"sqll/vault-key-storage/v2"
DEMO_VAULT_MASTER_KEY = hashlib.sha256(b"sqll-demo-vault-master-key-256bit").digest()


@dataclass(frozen=True)
class EncryptedTokenRow:
    version: str
    user_id: str
    provider: str
    nonce_b64: str
    ciphertext_b64: str
    kdf: str
    aad_bound: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _derive_v1_key(jwt_prefix: str, user_id: str) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=user_id.encode("utf-8"),
        iterations=V1_PBKDF2_ITERATIONS,
    )
    return kdf.derive(jwt_prefix.encode("utf-8"))


def _derive_v2_subkey(master_key: bytes, user_id: str) -> bytes:
    if len(master_key) != 32:
        raise ValueError("Vault master key must be exactly 32 bytes (256 bits).")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=V2_HKDF_SALT,
        info=f"user:{user_id}".encode(),
    )
    return hkdf.derive(master_key)


def encrypt_v1_vulnerable(
    plaintext_token: str,
    user_id: str,
    service_role_jwt: str = SYNTHETIC_SERVICE_ROLE_JWT,
    nonce: bytes | None = None,
    provider: str = "ibm_quantum",
) -> EncryptedTokenRow:
    """Encrypt using the flawed v1 derivation: PBKDF2 over service_role_jwt[:32]."""
    prefix = service_role_jwt[:32]
    key = _derive_v1_key(prefix, user_id)
    iv = nonce if nonce is not None else os.urandom(12)
    ciphertext = AESGCM(key).encrypt(iv, plaintext_token.encode("utf-8"), None)
    return EncryptedTokenRow(
        version="v1",
        user_id=user_id,
        provider=provider,
        nonce_b64=base64.b64encode(iv).decode("ascii"),
        ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        kdf="PBKDF2-HMAC-SHA256(jwt[:32], salt=user_id, iter=100000)",
        aad_bound=False,
    )


def attacker_decrypt_v1_offline(row: EncryptedTokenRow) -> dict[str, Any]:
    """Reproduce the offline exploit: decrypt v1 row using only public constants."""
    if row.version != "v1":
        return {
            "recovered": False,
            "reason": "Row is not v1; JWT prefix derivation does not apply.",
        }
    key = _derive_v1_key(PUBLIC_JWT_PREFIX, row.user_id)
    iv = base64.b64decode(row.nonce_b64)
    ct = base64.b64decode(row.ciphertext_b64)
    plaintext = AESGCM(key).decrypt(iv, ct, None).decode("utf-8")
    return {
        "recovered": True,
        "recovered_plaintext": plaintext,
        "derived_key_fingerprint": hashlib.sha256(key).hexdigest()[:16],
        "attacker_inputs": {
            "jwt_prefix_used": PUBLIC_JWT_PREFIX,
            "decoded_jwt_header": '{"alg":"HS256","typ":"JWT"}',
            "row_user_id": row.user_id,
            "vault_secret_needed": False,
        },
    }


def encrypt_v2_repaired(
    plaintext_token: str,
    user_id: str,
    master_key: bytes = DEMO_VAULT_MASTER_KEY,
    nonce: bytes | None = None,
    provider: str = "ibm_quantum",
) -> EncryptedTokenRow:
    """Encrypt using the repaired v2 scheme: Vault 256-bit key + HKDF + user_id AAD."""
    subkey = _derive_v2_subkey(master_key, user_id)
    iv = nonce if nonce is not None else os.urandom(12)
    aad = user_id.encode("utf-8")
    ciphertext = AESGCM(subkey).encrypt(iv, plaintext_token.encode("utf-8"), aad)
    return EncryptedTokenRow(
        version="v2",
        user_id=user_id,
        provider=provider,
        nonce_b64=base64.b64encode(iv).decode("ascii"),
        ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        kdf="HKDF-SHA-256(vault_master_key, info='user:'+user_id) + AES-256-GCM(AAD=user_id)",
        aad_bound=True,
    )


def decrypt_v2_repaired(
    row: EncryptedTokenRow,
    expected_user_id: str,
    master_key: bytes = DEMO_VAULT_MASTER_KEY,
) -> dict[str, Any]:
    """Decrypt a v2 row enforcing both per-user HKDF subkey and AES-GCM AAD."""
    if row.version != "v2":
        return {"ok": False, "error": "Unsupported row version for v2 decryptor."}
    subkey = _derive_v2_subkey(master_key, expected_user_id)
    iv = base64.b64decode(row.nonce_b64)
    ct = base64.b64decode(row.ciphertext_b64)
    try:
        plaintext = AESGCM(subkey).decrypt(iv, ct, expected_user_id.encode("utf-8")).decode("utf-8")
    except InvalidTag:
        return {
            "ok": False,
            "error": "InvalidTag: HKDF subkey or AES-GCM AAD mismatch rejected ciphertext.",
            "expected_user_id": expected_user_id,
            "row_user_id": row.user_id,
        }
    return {
        "ok": True,
        "plaintext": plaintext,
        "expected_user_id": expected_user_id,
        "subkey_fingerprint": hashlib.sha256(subkey).hexdigest()[:16],
    }


def attacker_decrypt_v2_without_vault(row: EncryptedTokenRow) -> dict[str, Any]:
    """Demonstrate that an attacker with DB backup + public JWT prefix cannot decrypt v2."""
    guessed_key = _derive_v1_key(PUBLIC_JWT_PREFIX, row.user_id)
    iv = base64.b64decode(row.nonce_b64)
    ct = base64.b64decode(row.ciphertext_b64)
    try:
        AESGCM(guessed_key).decrypt(iv, ct, row.user_id.encode("utf-8"))
        return {"recovered": True}
    except InvalidTag:
        return {
            "recovered": False,
            "error": "InvalidTag: cannot decrypt v2 ciphertext without 256-bit Vault master key.",
            "grover_post_quantum_margin_bits": 128,
        }


def run_key_storage_break_and_fix(
    plaintext_token: str = "demo-ibm-quantum-token-8f3c91a2",
    owner_user_id: str = "usr_alice_019",
    attacker_target_user_id: str = "usr_bob_042",
) -> dict[str, Any]:
    """Run an end-to-end v1 exploit vs. v2 HKDF+AAD repair demonstration."""
    v1_row = encrypt_v1_vulnerable(plaintext_token, owner_user_id)
    v1_exploit = attacker_decrypt_v1_offline(v1_row)

    v2_row = encrypt_v2_repaired(plaintext_token, owner_user_id, DEMO_VAULT_MASTER_KEY)
    v2_offline_attempt = attacker_decrypt_v2_without_vault(v2_row)
    v2_legit_decrypt = decrypt_v2_repaired(v2_row, owner_user_id, DEMO_VAULT_MASTER_KEY)

    # Simulate copying Alice's ciphertext onto Bob's DB row
    swapped_row = EncryptedTokenRow(
        version=v2_row.version,
        user_id=attacker_target_user_id,
        provider=v2_row.provider,
        nonce_b64=v2_row.nonce_b64,
        ciphertext_b64=v2_row.ciphertext_b64,
        kdf=v2_row.kdf,
        aad_bound=v2_row.aad_bound,
    )
    cross_row_copy_attempt = decrypt_v2_repaired(
        swapped_row,
        attacker_target_user_id,
        DEMO_VAULT_MASTER_KEY,
    )

    return {
        "owner_user_id": owner_user_id,
        "attacker_target_user_id": attacker_target_user_id,
        "v1_vulnerable": {
            "row": v1_row.to_dict(),
            "offline_exploit": v1_exploit,
        },
        "v2_repaired": {
            "row": v2_row.to_dict(),
            "offline_attacker_attempt": v2_offline_attempt,
            "legitimate_service_role_decrypt": v2_legit_decrypt,
            "cross_user_row_copy_attempt": cross_row_copy_attempt,
        },
        "operational_note": (
            "Re-encrypting live rows to v2 removes v1 ciphertexts from the active database, "
            "but integration owners must still rotate tokens that existed in v1 backups."
        ),
    }
