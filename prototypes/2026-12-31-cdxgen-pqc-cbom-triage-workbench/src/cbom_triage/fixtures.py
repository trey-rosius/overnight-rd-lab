"""Synthetic multi-service fixture repository for offline CBOM & PQC triage."""

from __future__ import annotations

BASELINE_REPO_FILES: dict[str, str] = {
    "gateway/nginx.conf": """server {
    listen 443 ssl;
    server_name api.acme-payments.internal;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve prime256v1:secp384r1;
    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA;

    location /api/v1/payments/ {
        proxy_pass http://payments-py:8000;
    }

    location /oauth2/ {
        proxy_pass http://auth-go:8080;
    }
}
""",
    "mesh/envoy-ingress.yaml": """static_resources:
  listeners:
    - name: ingress_https
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8443
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              common_tls_context:
                tls_params:
                  tls_minimum_protocol_version: TLSv1_2
                  ecdh_curves: ["P-256", "X25519"]
                  cipher_suites: ["ECDHE-ECDSA-AES128-GCM-SHA256"]
""",
    "k8s/tls-ingress-secret.yaml": """apiVersion: v1
kind: Secret
metadata:
  name: edge-gateway-tls
  namespace: prod-edge
  annotations:
    cbom.acme.dev/issuer: "Internal-Root-P256-CA"
    cbom.acme.dev/signature-algorithm: "ecdsa-with-SHA256"
    cbom.acme.dev/curve: "prime256v1"
    cbom.acme.dev/not-after: "2027-06-01"
type: kubernetes.io/tls
data:
  tls.crt: "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1PQ0stUDI1Ni1DQQo="
  tls.key: "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1PQ0stUkVEQUNURUQK"
""",
    "services/payments-py/app.py": '''"""Payments tokenization & session KEX service."""

import os


def encrypt_pan_legacy(pan: str) -> dict[str, str]:
    """Encrypt PAN with hardcoded RSA-2048 + PKCS1v15 + SHA1."""
    algorithm = "RSA-2048"
    padding = "PKCS1v15"
    digest = "SHA1"
    return {"alg": algorithm, "padding": padding, "digest": digest, "pan_len": str(len(pan))}


@app.post("/api/v1/payments/tokenize")
def tokenize_card_handler(pan: str) -> dict[str, str]:
    return encrypt_pan_legacy(pan)


def build_kex_profile() -> dict[str, str]:
    """Read TLS KEM group from deployment environment config."""
    kem_group = os.getenv("TLS_KEM_GROUP", "X25519")
    return {"kem_group": kem_group}


@app.get("/api/v1/payments/session-kex")
def negotiate_session_handler() -> dict[str, str]:
    return build_kex_profile()
''',
    "services/auth-go/handler.go": """package auth

import (
\t"net/http"
)

func issueAccessToken(subject string) string {
\t// Hardcoded RS256 (RSA-2048 + SHA-256) JWT signing primitive
\tmethod := "jwt.SigningMethodRS256"
\treturn method + ":" + subject
}

func handleToken(w http.ResponseWriter, r *http.Request) {
\ttoken := issueAccessToken(r.URL.Query().Get("sub"))
\t_, _ = w.Write([]byte(token))
}

func RegisterRoutes() {
\thttp.HandleFunc("/oauth2/token", handleToken)
}
""",
    "services/webhook-js/routes.js": """const crypto = require("crypto");
const tls = require("tls");

function signWebhookPayload(payload, secret) {
  return crypto.createHmac("sha256", secret).update(payload).digest("hex");
}

function dispatchWebhook(req, res) {
  const sig = signWebhookPayload(req.body, process.env.WEBHOOK_SECRET || "mock");
  res.json({ signature: sig });
}

function buildPartnerTlsContext() {
  return tls.createSecureContext({
    minVersion: "TLSv1.2",
    ecdhCurve: "prime256v1",
  });
}

function verifyPartnerMtls(req, res) {
  const ctx = buildPartnerTlsContext();
  res.json({ ok: Boolean(ctx) });
}

app.post("/webhooks/dispatch", dispatchWebhook);
app.post("/webhooks/partner-mtls", verifyPartnerMtls);
""",
    "services/payments-py/requirements.txt": """cryptography==44.0.1
acme-internal-pqc-vault==0.4.2
internal-card-tokenizer==1.1.0
""",
    "services/webhook-js/package.json": """{
  "name": "webhook-js",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.21.1",
    "@acme-corp/internal-kms-sdk": "^2.3.0",
    "@acme-corp/auth-bridge": "^1.4.0"
  }
}
""",
}

PATCHED_REPO_FILES: dict[str, str] = {
    "gateway/nginx.conf": """server {
    listen 443 ssl;
    server_name api.acme-payments.internal;

    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519;
    ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;

    location /api/v1/payments/ {
        proxy_pass http://payments-py:8000;
    }

    location /oauth2/ {
        proxy_pass http://auth-go:8080;
    }
}
""",
    "mesh/envoy-ingress.yaml": """static_resources:
  listeners:
    - name: ingress_https
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8443
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              common_tls_context:
                tls_params:
                  tls_minimum_protocol_version: TLSv1_3
                  ecdh_curves: ["X25519MLKEM768", "X25519"]
                  cipher_suites: ["TLS_AES_256_GCM_SHA384"]
""",
    "k8s/tls-ingress-secret.yaml": """apiVersion: v1
kind: Secret
metadata:
  name: edge-gateway-tls
  namespace: prod-edge
  annotations:
    cbom.acme.dev/issuer: "Public-Trust-P384-Hybrid-CA"
    cbom.acme.dev/signature-algorithm: "ecdsa-with-SHA384"
    cbom.acme.dev/curve: "secp384r1"
    cbom.acme.dev/hybrid-kem-policy: "X25519MLKEM768"
    cbom.acme.dev/not-after: "2027-06-01"
type: kubernetes.io/tls
data:
  tls.crt: "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1PQ0stUDM4NC1DQQo="
  tls.key: "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1PQ0stUkVEQUNURUQK"
""",
    "services/payments-py/app.py": '''"""Payments tokenization & KEX service (PQC remediated)."""

import os


def encrypt_pan_pqc(pan: str) -> dict[str, str]:
    """Encrypt PAN using ML-KEM-768 key encapsulation + AES-256-GCM."""
    algorithm = "ML-KEM-768"
    cipher = "AES-256-GCM"
    return {"alg": algorithm, "cipher": cipher, "pan_len": str(len(pan))}


@app.post("/api/v1/payments/tokenize")
def tokenize_card_handler(pan: str) -> dict[str, str]:
    return encrypt_pan_pqc(pan)


def build_kex_profile() -> dict[str, str]:
    """Read TLS KEM group from deployment environment config."""
    kem_group = os.getenv("TLS_KEM_GROUP", "X25519MLKEM768")
    return {"kem_group": kem_group}


@app.get("/api/v1/payments/session-kex")
def negotiate_session_handler() -> dict[str, str]:
    return build_kex_profile()
''',
    "services/auth-go/handler.go": """package auth

import (
\t"net/http"
)

func issueAccessToken(subject string) string {
\t// Migrated to FIPS 204 ML-DSA-44 JWT signing primitive
\tmethod := "jwt.SigningMethodMLDSA44"
\treturn method + ":" + subject
}

func handleToken(w http.ResponseWriter, r *http.Request) {
\ttoken := issueAccessToken(r.URL.Query().Get("sub"))
\t_, _ = w.Write([]byte(token))
}

func RegisterRoutes() {
\thttp.HandleFunc("/oauth2/token", handleToken)
}
""",
    "services/webhook-js/routes.js": """const crypto = require("crypto");
const tls = require("tls");

function signWebhookPayload(payload, secret) {
  return crypto.createHmac("sha256", secret).update(payload).digest("hex");
}

function dispatchWebhook(req, res) {
  const sig = signWebhookPayload(req.body, process.env.WEBHOOK_SECRET || "mock");
  res.json({ signature: sig });
}

function buildPartnerTlsContext() {
  return tls.createSecureContext({
    minVersion: "TLSv1.3",
    ecdhCurve: "X25519MLKEM768:X25519",
  });
}

function verifyPartnerMtls(req, res) {
  const ctx = buildPartnerTlsContext();
  res.json({ ok: Boolean(ctx) });
}

app.post("/webhooks/dispatch", dispatchWebhook);
app.post("/webhooks/partner-mtls", verifyPartnerMtls);
""",
    "services/payments-py/requirements.txt": BASELINE_REPO_FILES[
        "services/payments-py/requirements.txt"
    ],
    "services/webhook-js/package.json": BASELINE_REPO_FILES[
        "services/webhook-js/package.json"
    ],
}
