"""Unit tests for adk_mcp_router.classifier."""

from __future__ import annotations

import json

import pytest
from google.adk.labs.classifiers import (
    BinaryAnswer,
    ChoiceAnswer,
    GeminiDecisionsClassifier,
    RefusalAnswer,
)
from google.genai import types

from adk_mcp_router.classifier import (
    LocalMockDecisionsClassifier,
    build_classifier,
    extract_input_text,
)
from adk_mcp_router.workflow import TRIAGE_QUESTIONS

ENV_VARS_TO_CLEAR = (
    "CLASSIFIER_MODE",
    "CLASSIFIER_MODEL",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "USE_VERTEXAI",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "GOOGLE_CLOUD_PROJECT",
    "VERTEX_LOCATION",
)


@pytest.fixture
def clean_classifier_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear all classifier-related environment variables for isolated tests."""
    for var in ENV_VARS_TO_CLEAR:
        monkeypatch.delenv(var, raising=False)


def test_extract_input_text_from_str() -> None:
    text = "Please refund my duplicate invoice charge."
    assert extract_input_text(text) == text


def test_extract_input_text_from_content_skips_thoughts() -> None:
    content = types.Content(
        role="user",
        parts=[
            types.Part(text="internal chain-of-thought", thought=True),
            types.Part(text="Our production API key was leaked."),
        ],
    )
    extracted = extract_input_text(content)
    assert "Our production API key was leaked." in extracted
    assert "internal chain-of-thought" not in extracted


def test_extract_input_text_from_mapping() -> None:
    payload = {"ticket_id": 42, "message": "How do I export a report?"}
    extracted = extract_input_text(payload)
    assert json.loads(extracted) == payload


@pytest.mark.asyncio
async def test_mock_classifier_single_call_batching_billing() -> None:
    classifier = LocalMockDecisionsClassifier()
    assert classifier.model == "local-mock-decisions-v1"
    assert classifier.call_count == 0

    response = await classifier.classify(
        input="Can you refund the duplicate charge on my monthly invoice?",
        questions=TRIAGE_QUESTIONS,
    )

    assert classifier.call_count == 1
    assert response.model_version == "local-mock-decisions-v1"
    assert set(response.answers.keys()) == {"domain", "is_urgent"}

    domain = response.answers["domain"]
    urgent = response.answers["is_urgent"]
    assert isinstance(domain, ChoiceAnswer)
    assert isinstance(urgent, BinaryAnswer)
    assert domain.choice == "billing_triage"
    assert domain.probabilities["billing_triage"] == pytest.approx(0.90)
    assert domain.confidence == pytest.approx(0.90)
    assert urgent.probability == pytest.approx(0.18)
    assert urgent.confidence == pytest.approx(0.88)


@pytest.mark.asyncio
async def test_mock_classifier_security_incident_and_high_urgency() -> None:
    classifier = LocalMockDecisionsClassifier()
    content = types.Content(
        role="user",
        parts=[types.Part(text="Security alert: unauthorized user leaked an API key!")],
    )

    response = await classifier.classify(input=content, questions=TRIAGE_QUESTIONS)

    assert classifier.call_count == 1
    domain = response.answers["domain"]
    urgent = response.answers["is_urgent"]
    assert isinstance(domain, ChoiceAnswer)
    assert isinstance(urgent, BinaryAnswer)
    assert domain.choice == "security_incident"
    assert domain.probabilities["security_incident"] == pytest.approx(0.93)
    assert domain.confidence == pytest.approx(0.93)
    assert urgent.probability == pytest.approx(0.92)
    assert urgent.confidence == pytest.approx(0.94)


@pytest.mark.asyncio
async def test_mock_classifier_general_support() -> None:
    classifier = LocalMockDecisionsClassifier()

    response = await classifier.classify(
        input="How do I export a weekly report from the dashboard?",
        questions=TRIAGE_QUESTIONS,
    )

    assert classifier.call_count == 1
    domain = response.answers["domain"]
    urgent = response.answers["is_urgent"]
    assert isinstance(domain, ChoiceAnswer)
    assert isinstance(urgent, BinaryAnswer)
    assert domain.choice == "general_support"
    assert domain.probabilities["general_support"] == pytest.approx(0.88)
    assert domain.confidence == pytest.approx(0.88)
    assert urgent.probability == pytest.approx(0.18)


@pytest.mark.asyncio
async def test_mock_classifier_ambiguous_low_confidence_fallback() -> None:
    classifier = LocalMockDecisionsClassifier()

    response = await classifier.classify(
        input="Hey there, could someone take a look at my thing from yesterday?",
        questions=TRIAGE_QUESTIONS,
    )

    assert classifier.call_count == 1
    domain = response.answers["domain"]
    urgent = response.answers["is_urgent"]
    assert isinstance(domain, ChoiceAnswer)
    assert isinstance(urgent, BinaryAnswer)
    assert domain.choice == "general_support"
    assert domain.probabilities["general_support"] == pytest.approx(0.48)
    assert domain.confidence == pytest.approx(0.45)
    assert domain.confidence < 0.65
    assert urgent.probability == pytest.approx(0.18)


@pytest.mark.asyncio
async def test_mock_classifier_urgent_billing_cross_question() -> None:
    classifier = LocalMockDecisionsClassifier()

    response = await classifier.classify(
        input="Urgent P0: production subscription payment is blocked immediately!",
        questions=TRIAGE_QUESTIONS,
    )

    assert classifier.call_count == 1
    domain = response.answers["domain"]
    urgent = response.answers["is_urgent"]
    assert isinstance(domain, ChoiceAnswer)
    assert isinstance(urgent, BinaryAnswer)
    assert domain.choice == "billing_triage"
    assert urgent.probability == pytest.approx(0.92)


@pytest.mark.asyncio
@pytest.mark.parametrize("marker", ["[SIMULATE_REFUSAL]", "[simulate_refusal]"])
async def test_mock_classifier_refusal_answer(marker: str) -> None:
    classifier = LocalMockDecisionsClassifier()

    response = await classifier.classify(
        input=f"{marker} Cannot classify this request.",
        questions=TRIAGE_QUESTIONS,
    )

    assert classifier.call_count == 1
    assert set(response.answers.keys()) == {"domain", "is_urgent"}
    assert isinstance(response.answers["domain"], RefusalAnswer)
    assert isinstance(response.answers["is_urgent"], RefusalAnswer)


def test_build_classifier_mock_default_and_explicit(clean_classifier_env: None) -> None:
    default_clf = build_classifier()
    explicit_clf = build_classifier(mode="mock")
    assert isinstance(default_clf, LocalMockDecisionsClassifier)
    assert isinstance(explicit_clf, LocalMockDecisionsClassifier)


def test_build_classifier_live_with_google_api_key(
    clean_classifier_env: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CLASSIFIER_MODE", "live")
    monkeypatch.setenv("GOOGLE_API_KEY", "placeholder-test-key-not-real")

    classifier = build_classifier()
    assert isinstance(classifier, GeminiDecisionsClassifier)
    assert classifier.model == "gemini-decision-2"


def test_build_classifier_live_with_vertexai(
    clean_classifier_env: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CLASSIFIER_MODE", "live")
    monkeypatch.setenv("USE_VERTEXAI", "1")
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "example-offline-project")
    monkeypatch.setenv("VERTEX_LOCATION", "us")

    classifier = build_classifier()
    assert isinstance(classifier, GeminiDecisionsClassifier)
    assert classifier.model == "gemini-decision-2"
    assert classifier.vertexai is True
    assert classifier.project == "example-offline-project"
    assert classifier.location == "us"


def test_build_classifier_live_missing_credentials_raises(
    clean_classifier_env: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CLASSIFIER_MODE", "live")
    with pytest.raises(ValueError):
        build_classifier()


def test_build_classifier_live_vertex_missing_project_raises(
    clean_classifier_env: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CLASSIFIER_MODE", "live")
    monkeypatch.setenv("USE_VERTEXAI", "1")
    with pytest.raises(ValueError):
        build_classifier()


def test_build_classifier_invalid_mode_raises(
    clean_classifier_env: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError):
        build_classifier(mode="unsupported")

    monkeypatch.setenv("CLASSIFIER_MODE", "not-a-mode")
    with pytest.raises(ValueError):
        build_classifier()
