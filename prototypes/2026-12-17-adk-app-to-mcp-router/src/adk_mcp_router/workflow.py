"""Multi-question ClassifierNode routing Workflow and ADK App builder."""

from __future__ import annotations

import json
from collections.abc import AsyncGenerator
from typing import Any

from google.adk import Context, Event, Workflow
from google.adk.agents.readonly_context import ReadonlyContext
from google.adk.apps import App
from google.adk.labs.classifiers import (
    BaseClassifier,
    Binary,
    BinaryAnswer,
    Choice,
    ChoiceAnswer,
    ClassifierNode,
    ClassifierResponse,
    Question,
    RefusalAnswer,
)
from google.adk.workflow import DEFAULT_ROUTE, START

from .classifier import build_classifier, extract_input_text

APP_NAME = "adk_triage_router"
ANSWER_KEY = "triage_answers"
CONFIDENCE_THRESHOLD = 0.65
URGENCY_THRESHOLD = 0.70

ROUTES: frozenset[str] = frozenset(
    {
        "billing_triage",
        "security_incident",
        "general_support",
        "human_escalation",
    }
)

TRIAGE_QUESTIONS: dict[str, Question] = {
    "domain": Choice(
        instructions="Classify the incoming request into the primary triage domain.",
        criteria={
            "billing_triage": (
                "Invoices, refunds, duplicate charges, billing, payments, "
                "subscriptions, or credit card issues."
            ),
            "security_incident": (
                "Security breaches, leaked API keys, unauthorized access, phishing, "
                "compromised accounts, vulnerabilities, CVEs, hacks, or malware."
            ),
            "general_support": (
                "How-to questions, exports, dashboards, onboarding, features, "
                "documentation, reports, tutorials, or configuration help."
            ),
        },
    ),
    "is_urgent": Binary(
        instructions=(
            "Is this request urgent, production-impacting, blocked, or a P0 incident?"
        ),
        criteria=(
            "True when the request indicates an outage, production impact, security "
            "compromise/breach/leak, blocked workflow, P0 severity, or immediate urgency."
        ),
    ),
}


def pick_route(response: ClassifierResponse, ctx: ReadonlyContext) -> str | None:
    """Routes a multi-question `ClassifierResponse` with confidence and urgency gates."""
    _ = ctx
    domain_ans = response.answers.get("domain")
    urgent_ans = response.answers.get("is_urgent")

    if (
        domain_ans is None
        or urgent_ans is None
        or isinstance(domain_ans, RefusalAnswer)
        or isinstance(urgent_ans, RefusalAnswer)
        or not isinstance(domain_ans, ChoiceAnswer)
        or not isinstance(urgent_ans, BinaryAnswer)
    ):
        return None

    domain_prob = domain_ans.probabilities.get(domain_ans.choice, 0.0)
    domain_conf = domain_ans.confidence if domain_ans.confidence is not None else domain_prob
    if domain_prob < CONFIDENCE_THRESHOLD or domain_conf < CONFIDENCE_THRESHOLD:
        return "human_escalation"

    if domain_ans.choice == "security_incident":
        return "security_incident"

    if domain_ans.choice == "billing_triage" and urgent_ans.probability >= URGENCY_THRESHOLD:
        return "human_escalation"

    if domain_ans.choice in ROUTES:
        return domain_ans.choice
    return "human_escalation"


def _make_request_preview(node_input: Any, max_len: int = 160) -> str:
    text = " ".join(extract_input_text(node_input).split())
    if len(text) <= max_len:
        return text
    return text[: max_len - 3].rstrip() + "..."


def _read_triage_answers(ctx: Context) -> dict[str, Any]:
    raw = ctx.state.get(ANSWER_KEY, {})
    return dict(raw) if isinstance(raw, dict) else {}


def _urgency_probability(triage_answers: dict[str, Any]) -> float:
    urgent = triage_answers.get("is_urgent")
    if isinstance(urgent, dict) and urgent.get("type") != "refusal":
        try:
            return float(urgent.get("probability", 0.0))
        except (TypeError, ValueError):
            return 0.0
    return 0.0


def _determine_escalation_reason(triage_answers: dict[str, Any]) -> str:
    domain = triage_answers.get("domain")
    urgent = triage_answers.get("is_urgent")
    if (
        not isinstance(domain, dict)
        or not isinstance(urgent, dict)
        or domain.get("type") == "refusal"
        or urgent.get("type") == "refusal"
    ):
        return "classifier_refusal"

    choice = domain.get("choice")
    probabilities = domain.get("probabilities")
    domain_prob = (
        float(probabilities.get(choice, 0.0))
        if isinstance(probabilities, dict) and isinstance(choice, str)
        else 0.0
    )
    raw_conf = domain.get("confidence")
    domain_conf = float(raw_conf) if raw_conf is not None else domain_prob
    if domain_prob < CONFIDENCE_THRESHOLD or domain_conf < CONFIDENCE_THRESHOLD:
        return "low_confidence"

    urgent_prob = _urgency_probability(triage_answers)
    if choice == "billing_triage" and urgent_prob >= URGENCY_THRESHOLD:
        return "urgent_billing_escalation"

    return "low_confidence"


def _build_payload(
    *,
    route: str,
    specialist: str,
    priority: str,
    escalation_reason: str | None,
    triage_answers: dict[str, Any],
    node_input: Any,
    recommended_action: str,
) -> dict[str, Any]:
    return {
        "route": route,
        "specialist": specialist,
        "priority": priority,
        "escalation_reason": escalation_reason,
        "triage_answers": triage_answers,
        "request_preview": _make_request_preview(node_input),
        "recommended_action": recommended_action,
    }


async def billing_triage_node(
    ctx: Context, node_input: Any = None
) -> AsyncGenerator[Event, None]:
    """Handles standard non-urgent billing requests."""
    triage_answers = _read_triage_answers(ctx)
    payload = _build_payload(
        route="billing_triage",
        specialist="billing_triage_specialist",
        priority="P1",
        escalation_reason=None,
        triage_answers=triage_answers,
        node_input=node_input,
        recommended_action=(
            "Queue in billing operations ledger for invoice, refund, or subscription review."
        ),
    )
    yield Event(message=json.dumps(payload))
    yield Event(output=payload)


async def security_incident_node(
    ctx: Context, node_input: Any = None
) -> AsyncGenerator[Event, None]:
    """Handles security incidents, leaked credentials, breaches, and vulnerability reports."""
    triage_answers = _read_triage_answers(ctx)
    urgent_prob = _urgency_probability(triage_answers)
    payload = _build_payload(
        route="security_incident",
        specialist="security_incident_responder",
        priority="P0" if urgent_prob >= URGENCY_THRESHOLD else "P1",
        escalation_reason=None,
        triage_answers=triage_answers,
        node_input=node_input,
        recommended_action=(
            "Open security incident ticket, revoke/rotate affected credentials, "
            "and notify on-call SecOps immediately."
        ),
    )
    yield Event(message=json.dumps(payload))
    yield Event(output=payload)


async def general_support_node(
    ctx: Context, node_input: Any = None
) -> AsyncGenerator[Event, None]:
    """Handles documentation, onboarding, export, and product usage questions."""
    triage_answers = _read_triage_answers(ctx)
    urgent_prob = _urgency_probability(triage_answers)
    payload = _build_payload(
        route="general_support",
        specialist="general_support_specialist",
        priority="P1" if urgent_prob >= URGENCY_THRESHOLD else "P2",
        escalation_reason=None,
        triage_answers=triage_answers,
        node_input=node_input,
        recommended_action=(
            "Provide guided documentation links and self-service configuration steps."
        ),
    )
    yield Event(message=json.dumps(payload))
    yield Event(output=payload)


async def human_escalation_node(
    ctx: Context, node_input: Any = None
) -> AsyncGenerator[Event, None]:
    """Handles classifier refusals, low-confidence ambiguity, and urgent billing escalations."""
    triage_answers = _read_triage_answers(ctx)
    reason = _determine_escalation_reason(triage_answers)
    urgent_prob = _urgency_probability(triage_answers)

    if reason == "urgent_billing_escalation":
        priority = "P0"
        action = (
            "Page on-call billing escalation lead immediately for high-urgency "
            "production payment or checkout outage resolution."
        )
    elif reason == "classifier_refusal":
        priority = "P1"
        action = (
            "Route to human triage operator: classifier declined to answer one or more questions."
        )
    else:
        priority = "P1" if urgent_prob >= URGENCY_THRESHOLD else "P2"
        action = (
            "Assign to human triage desk for manual intent verification before specialist dispatch."
        )

    payload = _build_payload(
        route="human_escalation",
        specialist="human_escalation_desk",
        priority=priority,
        escalation_reason=reason,
        triage_answers=triage_answers,
        node_input=node_input,
        recommended_action=action,
    )
    yield Event(message=json.dumps(payload))
    yield Event(output=payload)


def build_workflow(classifier: BaseClassifier | None = None) -> Workflow:
    """Builds the multi-question `ClassifierNode` routing `Workflow`."""
    triage_classifier = ClassifierNode(
        name="triage_classifier",
        classifier=classifier or build_classifier(),
        questions=TRIAGE_QUESTIONS,
        route_fn=pick_route,
        routes=set(ROUTES),
        answer_key=ANSWER_KEY,
    )
    return Workflow(
        name=APP_NAME,
        description=(
            "Routes incoming requests via a single-call multi-question ADK ClassifierNode "
            "into billing_triage, security_incident, general_support, or human_escalation."
        ),
        edges=[
            (START, triage_classifier),
            (
                triage_classifier,
                {
                    "billing_triage": billing_triage_node,
                    "security_incident": security_incident_node,
                    "general_support": general_support_node,
                    "human_escalation": human_escalation_node,
                    DEFAULT_ROUTE: human_escalation_node,
                },
            ),
        ],
    )


def build_app(classifier: BaseClassifier | None = None) -> App:
    """Wraps the triage routing `Workflow` in an ADK `App`."""
    return App(name=APP_NAME, root_agent=build_workflow(classifier=classifier))
