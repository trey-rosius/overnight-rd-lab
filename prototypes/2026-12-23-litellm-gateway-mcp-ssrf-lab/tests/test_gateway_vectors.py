"""Unit & loopback tests verifying Vulnerable vs Hardened behavior across all 4 advisories."""

from __future__ import annotations

import pytest

from litellm_ssrf_lab.config import (
    MOCK_IMDS_PAYLOAD,
    MOCK_MASTER_KEY,
    MOCK_SCOPED_KEY,
    MOCK_UPSTREAM_KEY,
    GatewayControls,
)
from litellm_ssrf_lab.gateway import GatewaySimulator, validate_outbound_url
from litellm_ssrf_lab.scenarios import SCENARIOS


@pytest.fixture()
def simulator() -> GatewaySimulator:
    sim = GatewaySimulator()
    try:
        yield sim
    finally:
        sim.close()


def test_ghsa_6g5v_content_type_parser_differential(simulator: GatewaySimulator) -> None:
    vuln = simulator.simulate(
        "content_type_parser_differential",
        GatewayControls.vulnerable(),
    )
    assert vuln["outcome"] == "EXPOSED"
    assert vuln["parser_differential"] is True
    assert vuln["middleware_parse"] == {}
    assert "api_base" in vuln["handler_parse"]
    assert MOCK_UPSTREAM_KEY in vuln["leaked_artifacts"]
    assert MOCK_MASTER_KEY in vuln["leaked_artifacts"]

    hard = simulator.simulate(
        "content_type_parser_differential",
        GatewayControls.hardened(),
    )
    assert hard["outcome"] == "BLOCKED"
    assert hard["http_status"] == 415
    assert hard["parser_differential"] is False
    assert hard["leaked_artifacts"] == []


def test_ghsa_6g5v_unified_body_guard_blocks_json_override(simulator: GatewaySimulator) -> None:
    hard = simulator.simulate(
        "content_type_parser_differential",
        GatewayControls.hardened(),
        overrides={"content_type": "application/json"},
    )
    assert hard["outcome"] == "BLOCKED"
    assert hard["http_status"] == 403
    assert hard["leaked_artifacts"] == []


def test_ghsa_p8hg_mcp_oauth_discovery_ssrf(simulator: GatewaySimulator) -> None:
    vuln = simulator.simulate(
        "mcp_oauth_discovery_ssrf",
        GatewayControls.vulnerable(),
        overrides={"discovery_mode": "imds_endpoint"},
    )
    assert vuln["outcome"] == "EXPOSED"
    assert MOCK_IMDS_PAYLOAD["Token"] in vuln["leaked_artifacts"]

    hard_imds = simulator.simulate(
        "mcp_oauth_discovery_ssrf",
        GatewayControls.hardened(),
        overrides={"discovery_mode": "imds_endpoint"},
    )
    assert hard_imds["outcome"] == "BLOCKED"
    assert hard_imds["http_status"] == 403
    assert "authorization_endpoint" in hard_imds["discovery_metadata"]
    assert hard_imds["leaked_artifacts"] == []

    hard_redir = simulator.simulate(
        "mcp_oauth_discovery_ssrf",
        GatewayControls.hardened(),
        overrides={"discovery_mode": "http_302_redirect"},
    )
    assert hard_redir["outcome"] == "BLOCKED"
    assert hard_redir["http_status"] == 403
    assert "token_endpoint" in hard_redir["discovery_metadata"]


def test_validate_outbound_url_ssrf_rules() -> None:
    ok_pub, _, _ = validate_outbound_url("https://mcp.partner-mock.local/mcp")
    assert ok_pub is True

    ok_imds, reason_imds, _ = validate_outbound_url("http://169.254.169.254/latest/meta-data/")
    assert ok_imds is False
    assert "non-HTTPS" in reason_imds or "metadata" in reason_imds

    ok_loop, reason_loop, _ = validate_outbound_url("https://127.0.0.1/admin")
    assert ok_loop is False
    assert "blocked non-public IP" in reason_loop


def test_ghsa_9wxp_unauth_401_budget_dos(simulator: GatewaySimulator) -> None:
    vuln = simulator.simulate(
        "unauth_401_budget_dos",
        GatewayControls.vulnerable(),
        overrides={"guardrail_cost": 150.0},
    )
    assert vuln["outcome"] == "EXPOSED"
    assert vuln["http_status"] == 429
    assert vuln["ledger"]["budget"]["exhausted"] is True

    hard = simulator.simulate(
        "unauth_401_budget_dos",
        GatewayControls.hardened(),
        overrides={"guardrail_cost": 150.0},
    )
    assert hard["outcome"] == "BLOCKED"
    assert hard["http_status"] == 401
    assert hard["ledger"]["budget"]["exhausted"] is False
    assert hard["ledger"]["budget"]["budget_remaining"] == 98.75


def test_ghsa_w3rf_spend_log_query_escalation(simulator: GatewaySimulator) -> None:
    vuln = simulator.simulate(
        "spend_log_query_escalation",
        GatewayControls.vulnerable(),
    )
    assert vuln["outcome"] == "EXPOSED"
    assert vuln["query_result"]["escalated_to_admin"] is True
    roles = {k["api_key"]: k["role"] for k in vuln["ledger"]["virtual_keys"]}
    assert roles[MOCK_SCOPED_KEY] == "proxy_admin"

    hard = simulator.simulate(
        "spend_log_query_escalation",
        GatewayControls.hardened(),
    )
    assert hard["outcome"] == "BLOCKED"
    assert hard["http_status"] == 422
    assert hard["query_result"]["escalated_to_admin"] is False
    roles_hard = {k["api_key"]: k["role"] for k in hard["ledger"]["virtual_keys"]}
    assert roles_hard[MOCK_SCOPED_KEY] == "internal_user"


def test_remediation_diffs_present() -> None:
    assert len(SCENARIOS) == 4
    for sc in SCENARIOS:
        assert "--- a/" in sc["remediation_diff"]
        assert "+++ b/" in sc["remediation_diff"]
