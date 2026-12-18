"""Public package exports for `adk_mcp_router`."""

from __future__ import annotations

from typing import Any

from .classifier import LocalMockDecisionsClassifier, build_classifier, extract_input_text
from .workflow import (
    ANSWER_KEY,
    APP_NAME,
    CONFIDENCE_THRESHOLD,
    ROUTES,
    TRIAGE_QUESTIONS,
    URGENCY_THRESHOLD,
    billing_triage_node,
    build_app,
    build_workflow,
    general_support_node,
    human_escalation_node,
    pick_route,
    security_incident_node,
)

TOOL_NAME = APP_NAME

__all__ = [
    "ANSWER_KEY",
    "APP_NAME",
    "CONFIDENCE_THRESHOLD",
    "LocalMockDecisionsClassifier",
    "ROUTES",
    "TOOL_NAME",
    "TRIAGE_QUESTIONS",
    "URGENCY_THRESHOLD",
    "billing_triage_node",
    "build_app",
    "build_classifier",
    "build_mcp_server",
    "build_workflow",
    "extract_input_text",
    "general_support_node",
    "human_escalation_node",
    "pick_route",
    "security_incident_node",
]


def __getattr__(name: str) -> Any:
    # Lazily expose server exports so `python -m adk_mcp_router.server` never triggers
    # runpy's "found in sys.modules prior to execution" RuntimeWarning.
    if name == "build_mcp_server":
        from .server import build_mcp_server

        return build_mcp_server
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
