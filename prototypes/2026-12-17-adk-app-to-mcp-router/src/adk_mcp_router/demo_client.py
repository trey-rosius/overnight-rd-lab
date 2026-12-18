"""End-to-end MCP stdio demo client for the exported ADK triage router."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from collections.abc import Sequence
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import TextContent

from .server import TOOL_NAME

DEMO_SCENARIOS: list[tuple[str, str]] = [
    (
        "standard_billing",
        "Please issue a refund for duplicate invoice #4821 on our monthly subscription.",
    ),
    (
        "urgent_security",
        "URGENT: Production API key leaked and unauthorized breach detected in staging.",
    ),
    (
        "general_support",
        "How do I export a weekly analytics report from the onboarding dashboard?",
    ),
    (
        "low_confidence_ambiguous",
        "Hello, could someone take a quick look at our workspace setup sometime this week?",
    ),
    (
        "urgent_billing_compound",
        "Production payment outage — our credit card was charged twice and checkout is blocked "
        "immediately!",
    ),
]


def _extract_json_payload(content: Sequence[Any]) -> dict[str, Any]:
    text_blocks = [block.text for block in content if isinstance(block, TextContent) and block.text]
    if not text_blocks:
        raise RuntimeError(f"Expected TextContent from MCP tool {TOOL_NAME!r}, got: {content!r}")
    raw = "\n".join(text_blocks)
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Expected JSON object payload from {TOOL_NAME!r}, got: {parsed!r}")
    return parsed


def _format_summary_table(rows: Sequence[tuple[str, dict[str, Any]]]) -> str:
    headers = ("Scenario", "Route", "Priority", "Escalation", "Domain", "UrgentP")
    table_rows: list[tuple[str, str, str, str, str, str]] = []
    for label, payload in rows:
        answers = payload.get("triage_answers") or {}
        domain_ans = answers.get("domain") or {}
        urgent_ans = answers.get("is_urgent") or {}
        domain_choice = str(domain_ans.get("choice", domain_ans.get("type", "-")))
        urgent_prob = (
            f"{float(urgent_ans['probability']):.2f}"
            if isinstance(urgent_ans, dict) and "probability" in urgent_ans
            else "-"
        )
        table_rows.append(
            (
                label,
                str(payload.get("route", "-")),
                str(payload.get("priority", "-")),
                str(payload.get("escalation_reason") or "-"),
                domain_choice,
                urgent_prob,
            )
        )

    widths = [
        max(len(headers[i]), *(len(row[i]) for row in table_rows))
        if table_rows
        else len(headers[i])
        for i in range(len(headers))
    ]
    fmt = " | ".join(f"{{:<{w}}}" for w in widths)
    sep = "-+-".join("-" * w for w in widths)
    lines = [fmt.format(*headers), sep]
    lines.extend(fmt.format(*row) for row in table_rows)
    return "\n".join(lines)


async def run_demo(
    scenarios: Sequence[tuple[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Spawns the MCP server over stdio, invokes all scenarios, and prints a summary table."""
    selected_scenarios = list(scenarios) if scenarios is not None else list(DEMO_SCENARIOS)

    server_env = dict(os.environ)
    server_env.setdefault("CLASSIFIER_MODE", "mock")
    server_env["MCP_TRANSPORT"] = "stdio"

    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "adk_mcp_router.server"],
        env=server_env,
    )

    parsed_results: list[dict[str, Any]] = []
    labeled_results: list[tuple[str, dict[str, Any]]] = []

    async with stdio_client(server_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools_response = await session.list_tools()
            tool_names = [tool.name for tool in tools_response.tools]
            if TOOL_NAME not in tool_names:
                raise RuntimeError(
                    f"Expected MCP tool {TOOL_NAME!r} in server tools, got: {tool_names!r}"
                )

            for label, prompt in selected_scenarios:
                call_result = await session.call_tool(TOOL_NAME, {"request": prompt})
                if getattr(call_result, "isError", False):
                    raise RuntimeError(
                        f"MCP tool {TOOL_NAME!r} returned an error for scenario {label!r}: "
                        f"{call_result.content!r}"
                    )
                payload = _extract_json_payload(call_result.content)
                parsed_results.append(payload)
                labeled_results.append((label, payload))

    print(f"MCP Server Tools: {tool_names}")
    print(_format_summary_table(labeled_results))
    return parsed_results


def main() -> None:
    """CLI entry point for the end-to-end MCP stdio demo."""
    asyncio.run(run_demo())


if __name__ == "__main__":
    main()
