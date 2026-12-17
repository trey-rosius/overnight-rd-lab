"""Classifier backends and input normalization for the ADK MCP router."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from typing import Any

from google.adk.labs.classifiers import (
    BaseClassifier,
    Binary,
    BinaryAnswer,
    Choice,
    ChoiceAnswer,
    ClassifierInput,
    ClassifierResponse,
    GeminiDecisionsClassifier,
    Question,
    RefusalAnswer,
)
from google.genai import types

_BILLING_KEYWORDS: tuple[str, ...] = (
    "invoice",
    "refund",
    "charged",
    "charge",
    "billing",
    "payment",
    "subscription",
    "credit card",
)
_SECURITY_KEYWORDS: tuple[str, ...] = (
    "breach",
    "leaked",
    "unauthorized",
    "phishing",
    "compromised",
    "api key",
    "vulnerability",
    "cve",
    "hacked",
    "malware",
)
_SUPPORT_KEYWORDS: tuple[str, ...] = (
    "how do i",
    "export",
    "dashboard",
    "onboarding",
    "feature",
    "docs",
    "documentation",
    "report",
    "tutorial",
    "help me configure",
)
_URGENCY_KEYWORDS: tuple[str, ...] = (
    "urgent",
    "outage",
    "production",
    "compromised",
    "leaked",
    "breach",
    "blocked",
    "p0",
    "immediately",
    "down",
)
_EXACT_WORD_KEYWORDS: frozenset[str] = frozenset({"cve", "p0", "down"})
_TRUTHY_VALUES: frozenset[str] = frozenset({"1", "true", "yes"})


def _matches_keyword(text_lower: str, keyword: str) -> bool:
    """Checks whether `keyword` appears in `text_lower` without short-word false hits."""
    if keyword in _EXACT_WORD_KEYWORDS:
        return re.search(rf"\b{re.escape(keyword)}\b", text_lower) is not None
    return keyword in text_lower


def _count_keyword_hits(text_lower: str, keywords: tuple[str, ...]) -> int:
    return sum(1 for kw in keywords if _matches_keyword(text_lower, kw))


def extract_input_text(value: ClassifierInput | Any) -> str:
    """Normalizes a `ClassifierInput` (`str`, `types.Content`, mapping/sequence) to plain text."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, types.Content):
        parts = value.parts or []
        texts = [
            part.text
            for part in parts
            if not getattr(part, "thought", False) and isinstance(part.text, str) and part.text
        ]
        return "\n".join(texts)
    if isinstance(value, Mapping):
        return json.dumps(dict(value), ensure_ascii=False, sort_keys=True, default=str)
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return json.dumps(list(value), ensure_ascii=False, default=str)
    return str(value)


class LocalMockDecisionsClassifier(BaseClassifier):
    """Deterministic offline `BaseClassifier` answering all questions in a single call."""

    model: str = "local-mock-decisions-v1"
    call_count: int = 0

    def _score_domain(self, text_lower: str) -> ChoiceAnswer:
        security_hits = _count_keyword_hits(text_lower, _SECURITY_KEYWORDS)
        billing_hits = _count_keyword_hits(text_lower, _BILLING_KEYWORDS)
        support_hits = _count_keyword_hits(text_lower, _SUPPORT_KEYWORDS)

        best_hits = max(security_hits, billing_hits, support_hits)
        if best_hits == 0:
            return ChoiceAnswer(
                choice="general_support",
                probabilities={
                    "general_support": 0.48,
                    "billing_triage": 0.28,
                    "security_incident": 0.24,
                },
                confidence=0.45,
            )

        # Tie-break toward higher-risk domains: security > billing > general_support.
        if security_hits == best_hits:
            return ChoiceAnswer(
                choice="security_incident",
                probabilities={
                    "security_incident": 0.93,
                    "billing_triage": 0.02,
                    "general_support": 0.05,
                },
                confidence=0.93,
            )
        if billing_hits == best_hits:
            return ChoiceAnswer(
                choice="billing_triage",
                probabilities={
                    "billing_triage": 0.90,
                    "security_incident": 0.04,
                    "general_support": 0.06,
                },
                confidence=0.90,
            )
        return ChoiceAnswer(
            choice="general_support",
            probabilities={
                "general_support": 0.88,
                "billing_triage": 0.06,
                "security_incident": 0.06,
            },
            confidence=0.88,
        )

    def _score_urgency(self, text_lower: str) -> BinaryAnswer:
        if any(_matches_keyword(text_lower, kw) for kw in _URGENCY_KEYWORDS):
            return BinaryAnswer(probability=0.92, confidence=0.94)
        return BinaryAnswer(probability=0.18, confidence=0.88)

    async def classify(
        self,
        *,
        input: ClassifierInput,
        questions: Mapping[str, Question],
    ) -> ClassifierResponse:
        """Scores every requested question in one deterministic local call."""
        self.call_count += 1
        text_lower = extract_input_text(input).lower()

        if "[simulate_refusal]" in text_lower:
            return ClassifierResponse(
                answers={name: RefusalAnswer() for name in questions},
                model_version=self.model,
            )

        answers: dict[str, ChoiceAnswer | BinaryAnswer | RefusalAnswer] = {}
        for name, question in questions.items():
            if name == "domain" and isinstance(question, Choice):
                answers[name] = self._score_domain(text_lower)
            elif name == "is_urgent" and isinstance(question, Binary):
                answers[name] = self._score_urgency(text_lower)
            elif isinstance(question, Choice):
                labels = list(question.criteria.keys())
                prob = round(1.0 / len(labels), 6)
                probabilities = {label: prob for label in labels}
                probabilities[labels[0]] = round(1.0 - prob * (len(labels) - 1), 6)
                answers[name] = ChoiceAnswer(
                    choice=labels[0],
                    probabilities=probabilities,
                    confidence=0.5,
                )
            elif isinstance(question, Binary):
                answers[name] = BinaryAnswer(probability=0.5, confidence=0.5)
            else:
                answers[name] = RefusalAnswer()

        return ClassifierResponse(answers=answers, model_version=self.model)


def build_classifier(mode: str | None = None) -> BaseClassifier:
    """Constructs either `LocalMockDecisionsClassifier` (`mock`) or `GeminiDecisionsClassifier`."""
    resolved_mode = (mode or os.getenv("CLASSIFIER_MODE", "mock")).strip().lower()
    if resolved_mode == "mock":
        return LocalMockDecisionsClassifier()

    if resolved_mode == "live":
        model = os.getenv("CLASSIFIER_MODEL", "gemini-decision-2").strip() or "gemini-decision-2"
        use_vertexai = (
            os.getenv("USE_VERTEXAI", "").strip().lower() in _TRUTHY_VALUES
            or os.getenv("GOOGLE_GENAI_USE_VERTEXAI", "").strip().lower() in _TRUTHY_VALUES
        )
        if use_vertexai:
            project = os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
            if not project:
                raise ValueError(
                    "GOOGLE_CLOUD_PROJECT must be set when CLASSIFIER_MODE=live "
                    "and USE_VERTEXAI is enabled."
                )
            location = os.getenv("VERTEX_LOCATION", "global").strip() or "global"
            return GeminiDecisionsClassifier(
                model=model,
                vertexai=True,
                project=project,
                location=location,
            )

        api_key = (os.getenv("GOOGLE_API_KEY") or os.getenv("GEMINI_API_KEY") or "").strip()
        if not api_key:
            raise ValueError(
                "GOOGLE_API_KEY (or GEMINI_API_KEY) must be set when CLASSIFIER_MODE=live "
                "without Vertex AI."
            )
        return GeminiDecisionsClassifier(model=model, api_key=api_key)

    raise ValueError(
        f"Invalid CLASSIFIER_MODE {resolved_mode!r}. Expected 'mock' or 'live'."
    )
