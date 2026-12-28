"""Unit tests for safe offline MCP HTTP/SSE attack & hardening simulation."""

from mcp_binding_lab.fixtures import get_scenario
from mcp_binding_lab.models import SimulatedRequest
from mcp_binding_lab.simulator import DEFAULT_LAB_TOKEN, simulate_mcp_exchange


def test_remote_unauth_rce_is_simulated_in_vulnerable_mode_and_blocked_in_hardened() -> None:
    sc = get_scenario("unbumped_124_npm_rce")

    vuln = simulate_mcp_exchange(
        sc.bundle, sc.launch_profile, sc.default_request, mode="vulnerable"
    )
    assert vuln.http_status == 200
    assert vuln.status_label == "EXPLOITED_SIMULATED"
    assert vuln.reachable is True
    assert vuln.authenticated is False
    assert vuln.sink_triggered is True
    assert "[SIMULATED_ONLY_NO_EXEC]" in vuln.simulated_output

    hard = simulate_mcp_exchange(
        sc.bundle, sc.launch_profile, sc.default_request, mode="hardened"
    )
    assert hard.status_label == "BLOCKED"
    assert hard.reachable is False
    assert hard.sink_triggered is False
    assert hard.gates[0].gate_id == "network_binding"
    assert hard.gates[0].outcome == "BLOCKED"


def test_dns_rebinding_exploits_unauth_loopback_and_fails_403_hardened() -> None:
    sc = get_scenario("c2ad42e3_loopback_rebinding")

    vuln = simulate_mcp_exchange(
        sc.bundle, sc.launch_profile, sc.default_request, mode="vulnerable"
    )
    assert vuln.status_label == "EXPLOITED_SIMULATED"
    assert vuln.sink_triggered is True

    hard = simulate_mcp_exchange(
        sc.bundle, sc.launch_profile, sc.default_request, mode="hardened"
    )
    assert hard.http_status == 403
    assert hard.status_label == "BLOCKED"
    assert hard.origin_allowed is False
    assert hard.sink_triggered is False


def test_hardened_mode_requires_bearer_token_and_command_allowlist() -> None:
    sc = get_scenario("hardened_loopback_bearer_baseline")

    unauth_req = SimulatedRequest(
        label="Missing bearer token",
        source_ip="127.0.0.1",
        host_header="127.0.0.1:8089",
        origin_header="http://127.0.0.1:3000",
        transport="streamable-http",
        endpoint="/mcp",
        authorization=None,
        jsonrpc_method="tools/call",
        tool_name="run_command",
        tool_args={"command": "git status"},
    )
    res_unauth = simulate_mcp_exchange(sc.bundle, sc.launch_profile, unauth_req, mode="hardened")
    assert res_unauth.http_status == 401
    assert res_unauth.status_label == "BLOCKED"

    disallowed_cmd_req = SimulatedRequest(
        label="Valid token but disallowed command",
        source_ip="127.0.0.1",
        host_header="127.0.0.1:8089",
        origin_header="http://127.0.0.1:3000",
        transport="streamable-http",
        endpoint="/mcp",
        authorization=f"Bearer {DEFAULT_LAB_TOKEN}",
        jsonrpc_method="tools/call",
        tool_name="run_command",
        tool_args={"command": "cat ~/.ssh/id_ed25519"},
    )
    res_blocked_cmd = simulate_mcp_exchange(
        sc.bundle, sc.launch_profile, disallowed_cmd_req, mode="hardened"
    )
    assert res_blocked_cmd.http_status == 403
    assert res_blocked_cmd.status_label == "BLOCKED"

    res_ok = simulate_mcp_exchange(
        sc.bundle, sc.launch_profile, sc.default_request, mode="hardened"
    )
    assert res_ok.http_status == 200
    assert res_ok.status_label == "ALLOWED_SAFE"
    assert res_ok.authenticated is True
    assert "[SIMULATED_ONLY_NO_EXEC]" in res_ok.simulated_output
