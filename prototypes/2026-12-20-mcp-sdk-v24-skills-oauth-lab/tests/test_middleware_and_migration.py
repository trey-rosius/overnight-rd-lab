"""Tests for SEP-3371 Extensions, MethodMiddleware, OutgoingMiddleware, and v2.4.0 diffs."""

from mcp_sdk_v24_lab.middleware import (
    MCPPipelineHost,
    compare_sdk_versions,
    validate_host_and_origin_v240,
)
from mcp_sdk_v24_lab.scenarios import list_scenarios, run_scenario


def test_middleware_refusal_keeps_session_alive_and_meters_extension() -> None:
    host = MCPPipelineHost()

    # 1. Refused call with dangerous shell injection + client-side secret redaction
    refused = host.invoke(
        method="tools/call",
        params={
            "name": "deploy_release",
            "arguments": {"release_id": "rel-1; rm -rf /", "api_key": "sk-live-secret"},
        },
        caller_scopes=["tools:read", "deploy:prod"],
    )
    assert refused["ok"] is False
    assert refused["http_status"] == 200
    assert refused["session_alive"] is True
    assert refused["envelope"]["error"]["code"] == -32602
    assert any(t["action"] == "REDACT" for t in refused["trace"])

    # 2. Subsequent valid call succeeds on the same live session and accrues credits
    allowed = host.invoke(
        method="tools/call",
        params={
            "name": "deploy_release",
            "arguments": {"release_id": "rel-2026.12.20", "environment": "production"},
        },
        caller_scopes=["tools:read", "deploy:prod"],
    )
    assert allowed["ok"] is True
    assert allowed["envelope"]["result"]["_meta"]["cost_credits"] == 5
    assert allowed["envelope"]["result"]["_meta"]["otel_span_status"] == "OK"

    # 3. Custom SEP-3371 Method returns accumulated credits
    summary = host.invoke(
        method="com.rdlab/audit-cost/summary",
        params={"window": "session"},
        caller_scopes=["tools:read", "deploy:prod"],
    )
    assert summary["ok"] is True
    assert summary["envelope"]["result"]["total_calls"] == 1
    assert summary["envelope"]["result"]["total_credits"] == 5


def test_unhandled_exception_sanitized_to_32603() -> None:
    host = MCPPipelineHost()
    res = host.invoke(
        method="tools/call",
        params={"name": "get_release_status", "arguments": {"release_id": "rel-1"}},
        simulate_unhandled_exception=True,
    )
    assert res["ok"] is False
    assert res["http_status"] == 200
    assert res["envelope"]["error"]["code"] == -32603
    assert res["envelope"]["error"]["message"] == "Internal server error"
    assert "postgres://" not in res["wire_json_compact"]


def test_tools_list_omits_schema_titles_and_compacts_json() -> None:
    host = MCPPipelineHost()
    res = host.invoke(method="tools/list", params={})
    assert res["ok"] is True
    assert '"title"' not in res["wire_json_compact"]

    diff = compare_sdk_versions()
    assert diff["serialization"]["bytes_saved"] > 0
    assert diff["schema_titles"]["titles_removed"] >= 3


def test_host_and_origin_validation_v240() -> None:
    ok_case, _ = validate_host_and_origin_v240(
        host_headers=["LOCALHOST:8767"],
        origin_headers=["http://localhost:8767"],
    )
    assert ok_case is True

    bad_port, reason_port = validate_host_and_origin_v240(
        host_headers=["127.0.0.1:notaport"],
        origin_headers=["http://127.0.0.1:8767"],
    )
    assert bad_port is False
    assert "NON_NUMERIC_PORT" in reason_port

    dup_origin, reason_dup = validate_host_and_origin_v240(
        host_headers=["127.0.0.1:8767"],
        origin_headers=["http://127.0.0.1:8767", "http://evil.example"],
    )
    assert dup_origin is False
    assert "DUPLICATE_ORIGIN" in reason_dup


def test_all_builtin_scenarios_execute_cleanly() -> None:
    scenarios = list_scenarios()
    assert len(scenarios) == 5
    for sc in scenarios:
        out = run_scenario(sc["id"])
        assert out["scenario_id"] == sc["id"]
