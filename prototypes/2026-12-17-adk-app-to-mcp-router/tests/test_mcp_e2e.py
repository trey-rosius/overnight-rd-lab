"""End-to-end MCP stdio integration tests for adk_mcp_router.server."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from adk_mcp_router.server import TOOL_NAME

REQUIRED_PAYLOAD_KEYS = {
    "route",
    "specialist",
    "priority",
    "escalation_reason",
    "triage_answers",
    "request_preview",
    "recommended_action",
}

E2E_SCENARIOS: list[tuple[str, str, str | None]] = [
    (
        "Please refund the duplicate charge on invoice #4421.",
        "billing_triage",
        None,
    ),
    (
        "Security alert: unauthorized access detected and an API key was leaked!",
        "security_incident",
        None,
    ),
    (
        "How do I export a monthly report from the dashboard?",
        "general_support",
        None,
    ),
    (
        "Hi, can someone check on my thing from last week please?",
        "human_escalation",
        "low_confidence",
    ),
    (
        "Urgent production outage: our subscription payment is blocked immediately!",
        "human_escalation",
        "urgent_billing_escalation",
    ),
    (
        "[SIMULATE_REFUSAL] Trigger default fallback route over MCP.",
        "human_escalation",
        "classifier_refusal",
    ),
]


def _extract_json_payload(call_result: Any) -> dict[str, Any]:
    assert not getattr(call_result, "isError", False), f"MCP tool call failed: {call_result}"
    text_blocks = [
        block.text
        for block in call_result.content
        if getattr(block, "type", None) == "text" and getattr(block, "text", None)
    ]
    assert text_blocks, f"Expected text content blocks in MCP response, got: {call_result.content}"
    return json.loads("\n".join(text_blocks))


@pytest.mark.asyncio
async def test_mcp_stdio_server_list_tools_and_route_scenarios() -> None:
    env = os.environ.copy()
    env["CLASSIFIER_MODE"] = "mock"
    env["MCP_TRANSPORT"] = "stdio"

    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "adk_mcp_router.server"],
        env=env,
    )

    async with stdio_client(server_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            tools_response = await session.list_tools()
            tool_names = {tool.name for tool in tools_response.tools}
            assert TOOL_NAME in tool_names
            assert "adk_triage_router" in tool_names

            for prompt, expected_route, expected_reason in E2E_SCENARIOS:
                result = await session.call_tool(
                    "adk_triage_router",
                    arguments={"request": prompt},
                )
                payload = _extract_json_payload(result)

                assert REQUIRED_PAYLOAD_KEYS.issubset(payload.keys())
                assert payload["route"] == expected_route
                assert payload["escalation_reason"] == expected_reason
                assert payload["priority"] in {"P0", "P1", "P2"}
                assert isinstance(payload["triage_answers"], dict)
                assert set(payload["triage_answers"].keys()) >= {"domain", "is_urgent"}
                assert len(payload["request_preview"]) <= 160
