"""Unit and integration tests for adk_mcp_router.workflow."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
from google.adk import Runner
from google.adk.labs.classifiers import (
    BinaryAnswer,
    ChoiceAnswer,
    ClassifierResponse,
    RefusalAnswer,
)
from google.adk.sessions import InMemorySessionService
from google.genai import types

from adk_mcp_router.classifier import LocalMockDecisionsClassifier
from adk_mcp_router.workflow import (
    ANSWER_KEY,
    APP_NAME,
    CONFIDENCE_THRESHOLD,
    ROUTES,
    URGENCY_THRESHOLD,
    build_app,
    pick_route,
)

REQUIRED_PAYLOAD_KEYS = {
    "route",
    "specialist",
    "priority",
    "escalation_reason",
    "triage_answers",
    "request_preview",
    "recommended_action",
}


def _dummy_ctx() -> Any:
    return SimpleNamespace(state={})


def _make_response(
    *,
    choice: str = "general_support",
    prob: float = 0.90,
    confidence: float | None = 0.90,
    urgency_prob: float = 0.18,
) -> ClassifierResponse:
    other_prob = round(max(0.0, (1.0 - prob) / 2), 4)
    probs = {
        "billing_triage": other_prob,
        "security_incident": other_prob,
        "general_support": other_prob,
    }
    probs[choice] = prob
    return ClassifierResponse(
        answers={
            "domain": ChoiceAnswer(
                choice=choice,
                probabilities=probs,
                confidence=confidence,
            ),
            "is_urgent": BinaryAnswer(probability=urgency_prob, confidence=0.90),
        },
        model_version="unit-test-v1",
    )


def test_workflow_constants_match_spec() -> None:
    assert APP_NAME == "adk_triage_router"
    assert ANSWER_KEY == "triage_answers"
    assert CONFIDENCE_THRESHOLD == pytest.approx(0.65)
    assert URGENCY_THRESHOLD == pytest.approx(0.70)
    assert ROUTES == frozenset(
        {"billing_triage", "security_incident", "general_support", "human_escalation"}
    )


def test_pick_route_confidence_boundaries() -> None:
    ctx = _dummy_ctx()

    # Below threshold on probability (0.64 < 0.65)
    assert (
        pick_route(_make_response(choice="general_support", prob=0.64, confidence=0.90), ctx)
        == "human_escalation"
    )
    # Below threshold on confidence (0.64 < 0.65)
    assert (
        pick_route(_make_response(choice="billing_triage", prob=0.90, confidence=0.64), ctx)
        == "human_escalation"
    )
    # Exactly at threshold (0.65 >= 0.65) passes through
    assert (
        pick_route(_make_response(choice="general_support", prob=0.65, confidence=0.65), ctx)
        == "general_support"
    )
    # None confidence falls back to domain_prob
    assert (
        pick_route(_make_response(choice="general_support", prob=0.64, confidence=None), ctx)
        == "human_escalation"
    )
    assert (
        pick_route(_make_response(choice="general_support", prob=0.65, confidence=None), ctx)
        == "general_support"
    )


def test_pick_route_urgency_boundaries_for_billing() -> None:
    ctx = _dummy_ctx()

    # 0.69 < 0.70 -> standard billing_triage
    assert (
        pick_route(
            _make_response(choice="billing_triage", prob=0.90, confidence=0.90, urgency_prob=0.69),
            ctx,
        )
        == "billing_triage"
    )
    # 0.70 >= 0.70 -> compound escalation to human_escalation
    assert (
        pick_route(
            _make_response(choice="billing_triage", prob=0.90, confidence=0.90, urgency_prob=0.70),
            ctx,
        )
        == "human_escalation"
    )
    # Security incident stays security_incident regardless of urgency
    assert (
        pick_route(
            _make_response(
                choice="security_incident", prob=0.93, confidence=0.93, urgency_prob=0.95
            ),
            ctx,
        )
        == "security_incident"
    )
    assert (
        pick_route(
            _make_response(
                choice="security_incident", prob=0.93, confidence=0.93, urgency_prob=0.10
            ),
            ctx,
        )
        == "security_incident"
    )


def test_pick_route_refusal_and_missing_answers_return_none() -> None:
    ctx = _dummy_ctx()

    refusal_domain = ClassifierResponse(
        answers={
            "domain": RefusalAnswer(),
            "is_urgent": BinaryAnswer(probability=0.18, confidence=0.90),
        }
    )
    assert pick_route(refusal_domain, ctx) is None

    refusal_urgent = ClassifierResponse(
        answers={
            "domain": ChoiceAnswer(
                choice="billing_triage",
                probabilities={
                    "billing_triage": 0.9,
                    "security_incident": 0.05,
                    "general_support": 0.05,
                },
                confidence=0.9,
            ),
            "is_urgent": RefusalAnswer(),
        }
    )
    assert pick_route(refusal_urgent, ctx) is None

    missing_answer = ClassifierResponse(answers={})
    assert pick_route(missing_answer, ctx) is None


async def _run_app_once(prompt: str) -> tuple[dict[str, Any], dict[str, Any], int]:
    classifier = LocalMockDecisionsClassifier()
    app = build_app(classifier=classifier)
    session_service = InMemorySessionService()
    runner = Runner(app=app, session_service=session_service)

    session = await session_service.create_session(
        app_name=app.name,
        user_id="test-user",
    )

    final_text: str | None = None
    async for event in runner.run_async(
        user_id="test-user",
        session_id=session.id,
        new_message=types.Content(role="user", parts=[types.Part(text=prompt)]),
    ):
        if event.content and event.content.parts and event.is_final_response():
            parts_text = [part.text for part in event.content.parts if part.text]
            if parts_text:
                final_text = "\n".join(parts_text)

    assert final_text is not None, "Expected a final response event with JSON message payload"
    payload = json.loads(final_text)

    updated_session = await session_service.get_session(
        app_name=app.name,
        user_id="test-user",
        session_id=session.id,
    )
    assert updated_session is not None
    return payload, dict(updated_session.state), classifier.call_count


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "expected_route", "expected_reason"),
    [
        (
            "Please send a refund for the duplicate invoice charge on my credit card.",
            "billing_triage",
            None,
        ),
        (
            "Critical security alert: our API key was leaked and the account looks compromised!",
            "security_incident",
            None,
        ),
        (
            "How do I export a weekly usage report from the dashboard?",
            "general_support",
            None,
        ),
        (
            "Hello, could someone please take a look at my thing from earlier today?",
            "human_escalation",
            "low_confidence",
        ),
        (
            "Urgent production outage: our subscription payment is blocked immediately!",
            "human_escalation",
            "urgent_billing_escalation",
        ),
        (
            "[SIMULATE_REFUSAL] Unable to determine category for this ticket.",
            "human_escalation",
            "classifier_refusal",
        ),
    ],
)
async def test_full_adk_workflow_all_routes_single_call(
    prompt: str,
    expected_route: str,
    expected_reason: str | None,
) -> None:
    payload, state, call_count = await _run_app_once(prompt)

    assert call_count == 1
    assert REQUIRED_PAYLOAD_KEYS.issubset(payload.keys())
    assert payload["route"] == expected_route
    assert payload["escalation_reason"] == expected_reason
    assert payload["priority"] in {"P0", "P1", "P2"}
    assert isinstance(payload["specialist"], str) and payload["specialist"]
    assert isinstance(payload["recommended_action"], str) and payload["recommended_action"]
    assert isinstance(payload["request_preview"], str)
    assert len(payload["request_preview"]) <= 160
    assert isinstance(payload["triage_answers"], dict)
    assert set(payload["triage_answers"].keys()) >= {"domain", "is_urgent"}

    assert ANSWER_KEY in state
    assert isinstance(state[ANSWER_KEY], dict)
    assert set(state[ANSWER_KEY].keys()) >= {"domain", "is_urgent"}
