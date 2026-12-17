"""MCP server exporter for the ADK triage router App."""

from __future__ import annotations

import logging
import os
import sys
import warnings
from typing import Any

from google.adk.labs.classifiers import BaseClassifier
from google.adk.tools.mcp_tool import to_mcp_server

from .workflow import APP_NAME, build_app

TOOL_NAME = APP_NAME

_SERVER_INSTRUCTIONS = (
    "Multi-question ADK ClassifierNode triage router. Invoke the "
    f"`{TOOL_NAME}` tool with a plain-text `request` to receive a JSON routing "
    "decision containing route, specialist, priority, escalation_reason, "
    "triage_answers, request_preview, and recommended_action."
)
_SUPPORTED_TRANSPORTS: frozenset[str] = frozenset({"stdio", "streamable-http"})


def _configure_stdio_safe_logging() -> None:
    """Ensures all logs and warnings stay off stdout so MCP JSON-RPC frames remain clean."""
    logging.basicConfig(
        level=logging.WARNING,
        stream=sys.stderr,
        format="%(levelname)s:%(name)s:%(message)s",
        force=True,
    )
    warnings.filterwarnings("ignore", category=UserWarning, module=r"google\.adk")


def build_mcp_server(
    classifier: BaseClassifier | None = None,
    *,
    name: str = TOOL_NAME,
) -> Any:
    """Exports the ADK triage router `App` directly as a FastMCP server."""
    app = build_app(classifier=classifier)
    return to_mcp_server(app, name=name, instructions=_SERVER_INSTRUCTIONS)


def main() -> None:
    """Runs the exported ADK MCP server on the configured transport (`stdio` default)."""
    _configure_stdio_safe_logging()
    transport = os.getenv("MCP_TRANSPORT", "stdio").strip().lower() or "stdio"
    if transport not in _SUPPORTED_TRANSPORTS:
        raise ValueError(
            f"Unsupported MCP_TRANSPORT {transport!r}. "
            f"Expected one of {sorted(_SUPPORTED_TRANSPORTS)}."
        )
    server = build_mcp_server()
    server.run(transport=transport)


if __name__ == "__main__":
    main()
