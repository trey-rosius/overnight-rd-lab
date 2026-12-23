"""Configuration, hardening profiles, and synthetic mock fixtures."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass

# Strictly synthetic placeholder credentials for offline break-and-fix simulation.
# Never real keys or live secrets.
MOCK_MASTER_KEY = os.environ.get("MOCK_MASTER_KEY", "MOCK_LITELLM_MASTER_KEY_DO_NOT_USE")
MOCK_UPSTREAM_KEY = os.environ.get("MOCK_UPSTREAM_KEY", "MOCK_UPSTREAM_OPENAI_KEY_DO_NOT_USE")
MOCK_SCOPED_KEY = "sk-mock-scoped-dev-01"
MOCK_SECOND_KEY = "sk-mock-team-ops-02"
MOCK_INVALID_KEY = "sk-mock-invalid-caller-999"

MOCK_IMDS_PAYLOAD = {
    "Code": "Success",
    "LastUpdated": "2026-12-23T00:00:00Z",
    "Type": "AWS-HMAC",
    "AccessKeyId": "MOCK_ASIA_EXAMPLE_ACCESS_KEY",
    "SecretAccessKey": "MOCK_SECRET_ACCESS_KEY_DO_NOT_USE",
    "Token": "MOCK_IMDS_STS_TOKEN_DO_NOT_USE",
    "Expiration": "2026-12-23T06:00:00Z",
}

DEFAULT_GLOBAL_BUDGET = 100.0

CONTROL_CATALOG: list[dict[str, str]] = [
    {
        "id": "normalize_content_type",
        "advisory": "GHSA-6g5v-v6mm-qqfv",
        "label": "Normalize Content-Type & Reject Ambiguous Headers",
        "description": (
            "Lowercase and strip MIME parameters before middleware inspection; reject "
            "mixed-case form headers on JSON endpoints with HTTP 415."
        ),
    },
    {
        "id": "unified_body_parse",
        "advisory": "GHSA-6g5v-v6mm-qqfv",
        "label": "Single Canonical Body Parse & Strip Client Routing Overrides",
        "description": (
            "Share one parsed payload between auth middleware and route handler, and "
            "forbid non-admin keys from supplying api_base, api_key, or env overrides."
        ),
    },
    {
        "id": "ssrf_ip_redirect_guard",
        "advisory": "GHSA-p8hg-wgxh-3m7x",
        "label": "MCP OAuth Discovery SSRF & Redirect Guard",
        "description": (
            "Enforce HTTPS, validate resolved IPs against loopback/private/link-local "
            "CIDRs (169.254.0.0/16, 127.0.0.0/8, 10.0.0.0/8), disable HTTP 302 "
            "redirects, and re-validate every discovered .well-known endpoint."
        ),
    },
    {
        "id": "reject_unauth_spend_write",
        "advisory": "GHSA-9wxp-g93x-vmcv",
        "label": "Block Spend Mutations on 401 & Ignore Client Cost Headers",
        "description": (
            "Abort before spend accounting on 401/403 responses and compute usage "
            "strictly server-side instead of trusting x-litellm-guardrail-cost."
        ),
    },
    {
        "id": "strict_typed_ledger_query",
        "advisory": "GHSA-w3rf-r5cc-8jcg",
        "label": "Typed Spend-Log Filter & Disable Unsafe custom_code",
        "description": (
            "Enforce scalar string types + parameterized SQLite queries on /spend/logs, "
            "block role promotion, and reject custom_code guardrail payloads."
        ),
    },
]


@dataclass(frozen=True)
class GatewayControls:
    """Boolean controls toggling between LiteLLM <=1.114.0 (Vulnerable) and 1.114.1+ (Hardened)."""

    normalize_content_type: bool = False
    unified_body_parse: bool = False
    ssrf_ip_redirect_guard: bool = False
    reject_unauth_spend_write: bool = False
    strict_typed_ledger_query: bool = False

    @classmethod
    def vulnerable(cls) -> GatewayControls:
        return cls()

    @classmethod
    def hardened(cls) -> GatewayControls:
        return cls(
            normalize_content_type=True,
            unified_body_parse=True,
            ssrf_ip_redirect_guard=True,
            reject_unauth_spend_write=True,
            strict_typed_ledger_query=True,
        )

    @classmethod
    def from_payload(cls, mode: str | None, controls: list[str] | None = None) -> GatewayControls:
        if mode == "hardened":
            base = cls.hardened()
        elif mode == "vulnerable":
            base = cls.vulnerable()
        else:
            base = cls.vulnerable()

        if controls is not None:
            enabled = set(controls)
            return cls(
                normalize_content_type="normalize_content_type" in enabled,
                unified_body_parse="unified_body_parse" in enabled,
                ssrf_ip_redirect_guard="ssrf_ip_redirect_guard" in enabled,
                reject_unauth_spend_write="reject_unauth_spend_write" in enabled,
                strict_typed_ledger_query="strict_typed_ledger_query" in enabled,
            )
        return base

    def enabled_list(self) -> list[str]:
        return [k for k, v in asdict(self).items() if v]

    def profile_label(self) -> str:
        vals = list(asdict(self).values())
        if all(vals):
            return "hardened (1.114.1+ & Proxy Controls)"
        if not any(vals):
            return "vulnerable (<=1.114.0)"
        return f"custom ({len([v for v in vals if v])}/{len(vals)} controls)"


def is_mock_mode() -> bool:
    return os.environ.get("MOCK_MODE", "1") != "0"
