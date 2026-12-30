# SPEC: Post-Quantum OIDC & JWK-Agility Workbench (`pqc-oidc-mldsa-oskan-lab`)

- **Date**: `2026-12-30`
- **Opportunity & Source**: [Post-Quantum OpenID Connect: Measuring the Performance Overhead of ML-DSA Token Signatures and Hybrid TLS in Authorization Code Flows](https://arxiv.org/html/2612.40065v1) (`arXiv:2612.40065v1`, Dec 23–24, 2026; MIT benchmark companion `fujie/oidc-pqc-bench`)
- **Radar Score**: `9.00 / 10` (`Novelty: 9.0 | Buildability: 9.0 | Leverage: 9.0 | Demoability: 9.0`)
- **Why Now**: First quantitative end-to-end study across RFC 9964 (`ML-DSA` JOSE), RFC 10024 (`X25519MLKEM768` TLS 1.3), and the OpenID Connect WG's Dec 2026 **OSKAN** negotiation & cache-bounded key-withdrawal proposals—proving that **wire byte limits** (`4,096 B` RFC 6265 cookies, `14.6 KB` TCP IW10, and brittle JWK Set parsers) break PQC identity migrations before CPU does.

## Vertical Slice Goal

Provide a single-command, zero-cloud local workbench (`http://127.0.0.1:8730`) where an engineer can demonstrate in `< 30 seconds`:
1. Toggling the 7 paper configurations (`A` RS256, `A'` ES256, `B` TLS-First, `C` ML-DSA-44 tokens, `D` Composite ML-DSA-44-ES256, `E` Full PQ ML-DSA-44, `F` Full PQ ML-DSA-65) and generating **real compact JWS tokens** using Python 3.12 + OpenSSL FIPS 204 `ML-DSA` / `ES256` / `RS256` primitives (with deterministic `MOCK_MODE=1` timing/fallback).
2. Watching live wire-size bars cross the **`4,096 B` RFC 6265 cookie cliff** (`ML-DSA-65` ID Token = `~4,974 B`) and the **`14.6 KB` TCP IW10 cliff** (`ML-DSA-65` cert chain = `16.0 KB`, adding `+1 RTT` / `~148–157 ms` on mobile links; `ML-DSA-44` fitting only without SCTs).
3. Toggling **Fragile vs. OSKAN-Compliant JWK Set parsing** against injected `AKP` (`ML-DSA`) or `GREASE` keys, separate `keys_uri` isolation, and `Cache-Control`-bounded key withdrawal.

## Architecture

```text
prototypes/2026-12-30-pqc-oidc-mldsa-oskan-lab/
├── src/pqc_oidc_lab/
│   ├── __main__.py        # CLI & local HTTP server entrypoint (127.0.0.1:8730)
│   ├── crypto_jws.py      # Real RFC 9964 ML-DSA / ES256 / RS256 / Composite JWS + OIDC flow engine
│   ├── tls_wan.py         # RFC 10024 TLS 1.3 flight sizing, TCP IW10 / QUIC limits & WAN RTT model
│   ├── oskan.py           # Fragile vs. OSKAN JWK Set parser, keys_uri, alg negotiation & cache withdrawal
│   ├── server.py          # Stdlib ThreadingHTTPServer + REST & .well-known OIDC endpoints
│   └── static/index.html  # Interactive workbench UI (size cliffs, 5-step trace, OSKAN lab)
├── tests/                 # Deterministic unit & live HTTP E2E tests
└── verify.sh              # Lint (ruff + bash -n) -> Build (compileall) -> Smoke (pytest + curl)
```

## Local & Mockable Fallback

- **Zero Paid Cloud Infrastructure**: Runs 100% on `127.0.0.1` with Python 3.12 stdlib + preinstalled `cryptography` (OpenSSL FIPS 204 `MLDSA44`/`MLDSA65`).
- **`MOCK_MODE=1` (Default)**: Uses deterministic ephemeral/seeded keys, synthetic benchmark reference latencies from `arXiv:2612.40065v1` alongside live local µs measurements, and in-memory JWK Set fixtures—requiring zero external IdPs, KMS/HSMs, or internet access. If `cryptography` lacks `mldsa` on another machine, `crypto_jws.py` cleanly falls back to deterministic RFC 9964-sized synthetic signatures labeled `mode=mock-fallback`.

## Acceptance Criteria

1. `ruff check src tests` and `bash -n verify.sh` exit `0`.
2. `python3 -m compileall -q src tests` and package import succeed.
3. `pytest -q` passes all unit and E2E tests (JWS sign/verify/tamper, cookie & IW10 overflow assertions, Fragile vs. OSKAN JWK parser & withdrawal checks).
4. Live `MOCK_MODE=1` HTTP smoke assertions confirm `/health`, `/`, `/api/simulate/flow`, `/api/simulate/oskan`, and `/.well-known/openid-configuration` return expected structured results and shut down cleanly via `trap`.

## Out of Scope

- Production IdP database persistence, live network packet capture, or external TLS termination.
- Hardware HSM/KMS integration or non-mocked WAN emulation via `tc`/`netem`.
- Full OIDC Dynamic Client Registration or OpenID Federation multi-hop resolution.
