# Post-Quantum OIDC & JWK-Agility Workbench

Local vertical-slice prototype for [arXiv:2612.40065v1 (*Post-Quantum OpenID Connect: Measuring the Performance Overhead of ML-DSA Token Signatures and Hybrid TLS in Authorization Code Flows*)](https://arxiv.org/html/2612.40065v1).

Runs 100% locally (`MOCK_MODE=1` default) with zero paid infrastructure, generating real compact JWS tokens (`ES256`, `RS256`, `ML-DSA-44`, `ML-DSA-44-ES256`, `ML-DSA-65`) via Python `cryptography` (FIPS 204), modeling RFC 6265 cookie caps (`4,096 B`) and TCP IW10 (`14.6 KB`) / QUIC (`4.5 KB`) flight cliffs, and demonstrating **Fragile vs. OSKAN-Compliant** JWK Set agility and `Cache-Control` key withdrawal.

## Quick Start

```bash
cp .env.example .env
PYTHONPATH=src MOCK_MODE=1 python3 -m pqc_oidc_lab
```

Then open `http://127.0.0.1:8730` in a browser (or query `/health`, `/api/presets`, `/api/simulate/flow`, `/api/simulate/oskan`, and `/.well-known/openid-configuration`).

## Verification

```bash
./verify.sh
```

Runs `ruff` lint + `bash -n`, `python3 -m compileall`, `pytest -q`, and a live `MOCK_MODE=1` loopback HTTP smoke suite with automatic `trap` cleanup.
