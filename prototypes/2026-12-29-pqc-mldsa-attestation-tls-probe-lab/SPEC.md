# SPEC: PQC Platform Migration Lab (arXiv:2612.41225)

## 1. Opportunity & Source
- **Title**: Post-Quantum Platform Migration Lab: HKDF Key-Storage Repair, ML-DSA-65 Attestation & TLS `X25519MLKEM768` Probe
- **Source**: [arXiv:2612.41225](https://arxiv.org/abs/2612.41225) ([HTML](https://arxiv.org/html/2612.41225), published Dec 24, 2026)
- **Radar Score**: `9.00 / 10` (Novelty: 9.0 | Buildability: 9.0 | Leverage: 9.0 | Demoability: 9.0)
- **Why Now**: Post-quantum migration audits often uncover classical implementation flaws that defeat PQC primitives layered on top. In `arXiv:2612.41225`, auditing a deployed quantum-computing web platform revealed two critical flaws—stored API keys encrypted with PBKDF2 over a fixed 32-char JWT header (`eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9`) and forgeable `/verify?cert=<base64>` certificates—alongside a subtle TLS readiness blind spot where all six external endpoints supported `X25519MLKEM768` while the open-source edge runtime's outbound `fetch()` offered only `X25519`.

## 2. Vertical Slice Goal (< 30 Second Demo)
A developer or security engineer opens the local **PQC Platform Audit & Break-and-Fix Workbench** (`http://127.0.0.1:8765`) and explores three interactive tabs plus the **Platform Asset Inventory (Table 1)**:
1. **Key-Storage Break-and-Fix (`v1` vs. `v2`)**: Clicks *Reproduce v1 Offline Exploit* to watch a synthetic stored API key get decrypted using only the public JWT header prefix + `user_id`, then switches to `v2` (256-bit Vault master key + `HKDF-SHA-256` per-user subkey + `user_id` AES-256-GCM AAD) and tests a cross-user row-copy attack that fails `InvalidTag`.
2. **ML-DSA-65 Attestation & Legacy `?cert=` Rejection**: Inspects a real FIPS 204 `ML-DSA-65` signed proof (`context=sqll/quantum-proof/v1`, 1,952-byte public key pinned at `/.well-known/sqll-pqc-keys.json`), then toggles *Forge Legacy `?cert=` Link*, *Tamper Payload*, *Cross-Proof Replay (`proofId` mismatch)*, or *Unpinned Key* and sees immediate rejection with measured verification latency.
3. **Wire-Format TLS `X25519MLKEM768` & SSH `KEXINIT` Loopback Probes**: Fires real RFC 8446 `ClientHello` packets (carrying a genuine 1,216-byte `ML-KEM-768 + X25519` key share) and SSH `KEXINIT` probes against ephemeral local `127.0.0.1` listeners—inspecting `ServerHello`, `HelloRetryRequest`, Alert 40 (`handshake_failure`) vs. Alert 70 (`protocol_version`, highlighting the Table 4 warranted-verdict bug), and the outbound edge-runtime `X25519`-only gap.

## 3. Architecture
Self-contained Python 3.12 (`cryptography` 50.0.2 with native OpenSSL FIPS 203 `ML-KEM-768` & FIPS 204 `ML-DSA-65` + stdlib `ThreadingHTTPServer`) and vanilla HTML/CSS/JS frontend:
- `src/pqc_lab/key_storage.py`: `v1` JWT-prefix PBKDF2 vulnerability + offline attacker exploit, `v2` Vault master key + `HKDF-SHA-256` + `user_id` AAD encryption/decryption, and synthetic row migration audit.
- `src/pqc_lab/attestation.py`: Deterministic `proof_facts_from_record()` serialization, FIPS 204 `ML-DSA-65` key derivation from 32-byte Vault seed, `sqll/quantum-proof/v1` signing/verification, pinned `.well-known` registry, legacy `?cert=` rejection, and HTML-escaped email preview check.
- `src/pqc_lab/probes.py`: Real wire-format TLS 1.3 `ClientHello` builder (`0x11EC` `X25519MLKEM768`, `0x11EB` `SecP256r1MLKEM768`, `0x11ED` `SecP384r1MLKEM1024`), ephemeral `127.0.0.1` TCP fixture listeners covering Table 4 & Table 5 cases, SSH `SSH_MSG_KEXINIT` probe/listener, and Table 1 asset inventory.
- `src/pqc_lab/server.py` & `src/pqc_lab/static/index.html`: Local `ThreadingHTTPServer` and interactive 3-panel + inventory workbench.

## 4. Local & Mockable Fallback
- Runs 100% locally and offline in `MOCK_MODE=1` (default) with zero paid cloud infrastructure, zero live internet probing, and zero real API keys or Vault tokens.
- All cryptographic operations use real local FIPS 203 (`ML-KEM-768`), FIPS 204 (`ML-DSA-65`), `X25519`, `HKDF-SHA-256`, and `AES-256-GCM` over synthetic fixtures and ephemeral `127.0.0.1` loopback sockets.

## 5. Acceptance Criteria (`verify.sh`)
- **Lint**: `ruff check src tests` and `bash -n verify.sh` pass with 0 errors.
- **Build**: `python3 -m compileall -q src tests` and `python3 -c "import pqc_lab"` succeed.
- **Smoke**:
  - `pytest -q` passes unit tests for `key_storage`, `attestation`, `probes`, and HTTP E2E endpoints.
  - Live `MOCK_MODE=1` server starts on `127.0.0.1`, passes `/health`, `/`, `/.well-known/sqll-pqc-keys.json`, `/api/key-storage/demo`, `/api/attestation/verify`, and `/api/probes/run` assertions, and shuts down cleanly via `trap`.

## 6. Out of Scope
- Probing external internet hosts or connecting to live IBM Quantum, Supabase, or Resend APIs.
- Full TLS 1.3 record-layer traffic encryption after `ServerHello` (the readiness probe intentionally stops after reading the server's opening `ServerHello` / `HelloRetryRequest` / `Alert`, matching the paper's one-message protocol).
- Production key-history transparency logs for historical vs. current key compromise.
