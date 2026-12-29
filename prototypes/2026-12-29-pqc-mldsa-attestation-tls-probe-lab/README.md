# PQC Platform Migration Lab (`arXiv:2612.41225`)

An interactive, 100% offline **Post-Quantum Platform Audit & Break-and-Fix Workbench** modeling the migration audit and cryptographic controls from [arXiv:2612.41225](https://arxiv.org/abs/2612.41225) (*Post-quantum migration of a deployed quantum-computing web platform: key-storage repair, ML-DSA attestation and remote readiness measurement*).

## Quick Start (One Command)

```bash
PYTHONPATH=src MOCK_MODE=1 python3 -m pqc_lab
```

Then open `http://127.0.0.1:8765` in your browser.

## What It Demonstrates

1. **Key-Storage Break-and-Fix (`v1` vs. `v2`)** — Reproduces offline decryption of `v1` AES-256-GCM ciphertexts using only the public 32-character HS256 JWT header prefix (`eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9`) + `user_id`, then demonstrates `v2` protection with a 256-bit Vault master key, per-user `HKDF-SHA-256` subkeys, and `user_id` AES-GCM Associated Authenticated Data (blocking cross-user row copy attacks).
2. **FIPS 204 `ML-DSA-65` Attestation** — Signs fixed-order server facts with real OpenSSL/FIPS 204 `ML-DSA-65` (`context=sqll/quantum-proof/v1`, 1,952-byte pinned public key served at `/.well-known/sqll-pqc-keys.json`), rejects legacy `?cert=<base64>` links as `UNVERIFIED LINK`, blocks payload tampering, cross-proof `proofId` replay, and unpinned keys, and demonstrates owner-checked HTML-escaped certificate emails.
3. **Wire-Format TLS `X25519MLKEM768` & SSH `KEXINIT` Loopback Probes** — Sends real RFC 8446 `ClientHello` packets carrying a genuine 1,216-byte `X25519MLKEM768` key share (1,184 B `ML-KEM-768` + 32 B `X25519`) and SSH `SSH_MSG_KEXINIT` probes against ephemeral `127.0.0.1` listeners—contrasting warranted wire verdicts (`ServerHello`, `HelloRetryRequest`, Alert 40 `handshake_failure` vs. Alert 70 `protocol_version`) and exposing the outbound edge-runtime `X25519`-only gap.

## Verification

```bash
./verify.sh
```
