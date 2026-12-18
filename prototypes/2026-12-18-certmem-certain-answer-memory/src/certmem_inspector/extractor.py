"""Mockable session extractor and rooted-path query translator (MOCK_MODE=1 default).

Confines natural-language boundary parsing to deterministic rules in offline mode,
with an optional MOCK_MODE=0 OpenAI-compatible HTTP adapter hook.
"""

from __future__ import annotations

import os
import re
from typing import Any

# Pattern for structured session transcript lines:
# [2026-12-01 | trust=3 | user] subject.attr = value
# [undated | trust=2 | forwarded_email] user.city = Lyon
# [2026-12-10 | trust=3 | user] DELETE user.phone
# [rule] user.medication <= user.health_condition == lactose intolerance -> multivitamin
_FACT_LINE_RE = re.compile(
    r"^\[(?P<vt>[^|\]]+)\|\s*trust=(?P<trust>\d+)\s*\|\s*(?P<source>[^\]]+)\]\s*(?P<body>.+)$"
)
_DELETE_RE = re.compile(r"^DELETE\s+(?P<subject>[a-zA-Z0-9_-]+)\.(?P<attr>[a-zA-Z0-9_-]+)$", re.I)
_ASSIGN_RE = re.compile(
    r"^(?P<subject>[a-zA-Z0-9_-]+)\.(?P<attr>[a-zA-Z0-9_-]+)\s*=\s*(?P<value>.+)$"
)
_RULE_RE = re.compile(
    r"^\[rule\]\s*(?P<tsub>[a-zA-Z0-9_-]+)\.(?P<tattr>[a-zA-Z0-9_-]+)\s*<=\s*"
    r"(?P<ssub>[a-zA-Z0-9_-]+)\.(?P<sattr>[a-zA-Z0-9_-]+)\s*==\s*(?P<cond>[^->]+?)"
    r"(?:\s*->\s*(?P<repl>.+))?$"
)


def is_mock_mode() -> bool:
    return os.environ.get("MOCK_MODE", "1").strip() != "0"


class MockSessionExtractor:
    """Deterministic session-to-facts/rules extractor (zero external LLM calls)."""

    def parse(self, transcript: str) -> dict[str, Any]:
        facts: list[dict[str, Any]] = []
        rules: list[dict[str, Any]] = []
        warnings: list[str] = []

        for idx, raw_line in enumerate(transcript.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            rule_m = _RULE_RE.match(line)
            if rule_m:
                repl_raw = (rule_m.group("repl") or "").strip()
                repl = (
                    None
                    if not repl_raw or repl_raw in {"⊥_v", "unknown", "none", "None"}
                    else repl_raw
                )
                rules.append(
                    {
                        "id": f"rule_{len(rules) + 1}",
                        "target_subject": rule_m.group("tsub").strip(),
                        "target_attr": rule_m.group("tattr").strip(),
                        "source_subject": rule_m.group("ssub").strip(),
                        "source_attr": rule_m.group("sattr").strip(),
                        "condition_value": rule_m.group("cond").strip(),
                        "replacement_value": repl,
                        "description": line,
                    }
                )
                continue

            fact_m = _FACT_LINE_RE.match(line)
            if fact_m:
                vt_raw = fact_m.group("vt").strip()
                trust = int(fact_m.group("trust"))
                source = fact_m.group("source").strip()
                body = fact_m.group("body").strip()

                del_m = _DELETE_RE.match(body)
                if del_m:
                    facts.append(
                        {
                            "subject": del_m.group("subject"),
                            "attribute": del_m.group("attr"),
                            "value": "†",
                            "is_tombstone": True,
                            "valid_time": None if vt_raw.lower() == "undated" else vt_raw,
                            "trust": trust,
                            "source_label": source,
                        }
                    )
                    continue

                assign_m = _ASSIGN_RE.match(body)
                if assign_m:
                    facts.append(
                        {
                            "subject": assign_m.group("subject"),
                            "attribute": assign_m.group("attr"),
                            "value": assign_m.group("value").strip(),
                            "is_tombstone": False,
                            "valid_time": None if vt_raw.lower() == "undated" else vt_raw,
                            "trust": trust,
                            "source_label": source,
                        }
                    )
                    continue

            warnings.append(f"Line {idx} could not be parsed in mock mode: {line}")

        return {"facts": facts, "rules": rules, "warnings": warnings, "mode": "mock"}


class MockQueryTranslator:
    """Deterministic NL-or-DSL query translator into rooted path (subject, [attrs])."""

    _PATTERNS: list[tuple[re.Pattern[str], tuple[str, list[str]]]] = [
        (
            re.compile(r"(oncall|lead).*(city|office|based)|where.*oncall", re.I),
            ("atlas_project", ["oncall_lead", "office_city"]),
        ),
        (re.compile(r"oncall|lead", re.I), ("atlas_project", ["oncall_lead"])),
        (re.compile(r"medication|drug|take", re.I), ("user", ["medication"])),
        (re.compile(r"health|condition|diagnos", re.I), ("user", ["health_condition"])),
        (re.compile(r"phone|number", re.I), ("user", ["personal_phone"])),
        (re.compile(r"city|live|where.*user", re.I), ("user", ["city"])),
    ]

    def translate(self, query: str) -> tuple[str, list[str]]:
        text = query.strip()
        if ";" in text:
            subj_part, path_part = text.split(";", 1)
            attrs = [a.strip() for a in re.split(r"->|,|\.", path_part) if a.strip()]
            return subj_part.strip(), attrs
        if "." in text and " " not in text:
            parts = [p.strip() for p in text.split(".") if p.strip()]
            return parts[0], parts[1:]
        for pattern, target in self._PATTERNS:
            if pattern.search(text):
                return target
        return ("user", ["city"])


def parse_session_transcript(transcript: str) -> dict[str, Any]:
    """Convenience entry point respecting MOCK_MODE."""
    if not is_mock_mode() and os.environ.get("CERTMEM_LLM_API_KEY"):
        # Optional live LLM hook could be invoked here; fallback remains deterministic
        return MockSessionExtractor().parse(transcript)
    return MockSessionExtractor().parse(transcript)
