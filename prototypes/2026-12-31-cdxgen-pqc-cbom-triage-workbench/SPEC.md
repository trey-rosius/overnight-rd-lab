# SPEC: CycloneDX v13.12 CBOM — Entry-Point Call-Path & PQC Config-vs-Code Triage Workbench (`cdxgen-pqc-cbom-triage-workbench`)

- **Date**: `2026-12-31`
- **Opportunity & Source**: [CycloneDX v13.12 CBOM: Entry-Point Call-Path & PQC Config-vs-Code Triage Workbench](https://github.com/cdxgen/cdxgen/releases/tag/v13.12.0) (`cdxgen v13.12.0`, Dec 24, 2026; paired with `spies-at-tamu/pre-q-day-watch`, Dec 30, 2026)
- **Radar Score**: `9.00 / 10` (`Novelty: 9.0 | Buildability: 9.0 | Leverage: 9.0 | Demoability: 9.0`)
- **Why Now**: `cdxgen v13.12.0` upgrades CycloneDX 1.7 CBOM generation to trace HTTP entry-point call paths to cryptographic primitives, distinguish hardcoded (`CODE_REFACTOR`) vs. config-driven (`CONFIG_FLIP`) algorithms across application languages and proxy/TLS configs (`nginx`, Envoy, K8s TLS Secrets), and prevent private package name leaks via `--internal-package-policy strict`—74 days ahead of Chrome/Edge/Safari's March 15, 2027 P-256 CA distrust cutoff.

## Vertical Slice Goal

Provide a single-command, zero-cloud local workbench (`http://127.0.0.1:8731`) where an engineer can demonstrate in `< 30 seconds`:
1. Scanning a local multi-service fixture repository (`nginx`, Envoy, Kubernetes TLS Secret YAML, Python, Go, and Node.js handlers + manifests) into a CycloneDX 1.7 CBOM.
2. Inspecting the **HTTP Entry Route → Call Path → Crypto Asset → Quantum Risk** graph, filtering **Config-Flip (`CONFIG_FLIP`)** vs. **Code-Refactor (`CODE_REFACTOR`)** remediations and **P-256 CA Chain Distrust (March 15, 2027)** alerts.
3. Toggling `--internal-package-policy strict` vs. `permissive` to observe blocked vs. leaked internal package metadata egress events.
4. Previewing a **Before vs. After PQC Remediation Diff** and re-scanning the patched workspace to verify readiness score improvement (`X25519MLKEM768`, `ML-DSA-44`, `TLSv1.3`).

## Architecture

```text
prototypes/2026-12-31-cdxgen-pqc-cbom-triage-workbench/
├── src/cbom_triage/
│   ├── __init__.py       # Package metadata
│   ├── __main__.py       # CLI & HTTP server entrypoint (127.0.0.1:8731)
│   ├── fixtures.py       # Multi-service fixture repo (nginx, Envoy, K8s, Python, Go, JS, manifests)
│   ├── scanner.py        # Entry-point call-path tracer, Config-vs-Code classifier, policy guard, CycloneDX 1.7 CBOM & diff engine
│   ├── server.py         # Stdlib ThreadingHTTPServer + JSON API endpoints
│   └── static/index.html # Interactive PQC CBOM triage & call-path workbench UI
├── tests/                # Deterministic unit & HTTP E2E tests
└── verify.sh             # Lint (ruff + bash -n) -> Build (compileall) -> Smoke (pytest + curl)
```

## Local & Mockable Fallback

- **Zero Paid Cloud Infrastructure**: Runs 100% locally on `127.0.0.1` using Python 3.12 stdlib only (no external pip dependencies, cloud KMS, or live TLS probes).
- **`MOCK_MODE=1` (Default)**: Scans synthetic local source/config fixtures in-memory or in ephemeral temporary directories, simulates `--internal-package-policy` registry lookup telemetry offline without any external HTTP requests, and generates deterministic CycloneDX 1.7 CBOM JSON.

## Acceptance Criteria

1. `ruff check src tests` and `bash -n verify.sh` exit `0`.
2. `python3 -m compileall -q src tests` and package import succeed.
3. `pytest -q` passes all unit and E2E tests (call-path tracing, `CONFIG_FLIP` vs `CODE_REFACTOR` classification, P-256 CA distrust detection, `--internal-package-policy strict` leak blocking, CycloneDX 1.7 schema fields, and before/after remediation diff re-scan).
4. Live `MOCK_MODE=1` HTTP smoke assertions confirm `/health`, `/`, `/api/scan`, and `/api/remediate` return valid expected payloads and the temporary server terminates cleanly via `trap`.

## Out of Scope

- Running the full Node.js `cdxgen` binary or external Maven/Cargo/NuGet package registries.
- Live network TLS handshakes against external hosts or cloud HSM/KMS integration.
- Automated git commit/push of remediated target repositories.
