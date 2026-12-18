"""Curated multi-session scenarios and Proposition 4.3 order-independence verification."""

from __future__ import annotations

import random
from typing import Any

from .baselines import NewestByArrivalBaseline, ValidTimeOverwriteBaseline
from .engine import CertMemEngine, DependencyRule

SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "partial_order_city",
        "title": "1. Partially Ordered Cities (Undated Report)",
        "subtitle": (
            "Paper Figure 2 — Undated forwarded email conflicts with verified user statement"
        ),
        "question": "Where does the user live right now?",
        "query_subject": "user",
        "query_attributes": ["city"],
        "description": (
            "The user stated Munich on 2026-09-15 and Berlin on 2026-11-01 (both trust=3). "
            "An undated note of equal trust=3 claims Lyon. Berlin outranks Munich, "
            "but Berlin and undated Lyon are incomparable under ≻. Single-winner baselines guess; "
            "CertMem reports `undetermined`."
        ),
        "facts": [
            {
                "id": "f1",
                "subject": "user",
                "attribute": "city",
                "value": "Munich",
                "valid_time": "2026-09-15",
                "trust": 3,
                "source_label": "session_1_user",
            },
            {
                "id": "f2",
                "subject": "user",
                "attribute": "city",
                "value": "Berlin",
                "valid_time": "2026-11-01",
                "trust": 3,
                "source_label": "session_2_user",
            },
            {
                "id": "f3",
                "subject": "user",
                "attribute": "city",
                "value": "Lyon",
                "valid_time": None,
                "trust": 3,
                "source_label": "undated_profile_sync",
            },
        ],
        "rules": [],
    },
    {
        "id": "dependency_absence",
        "title": "2. Medication Dependency Retraction (⊥_v)",
        "subtitle": (
            "Paper Section 3 / MEME Absence — Condition changed with no declared replacement"
        ),
        "question": "What medication does the user take?",
        "query_subject": "user",
        "query_attributes": ["medication"],
        "description": (
            "Medication `Quelmithin` held while `health_condition == lactose intolerance`. "
            "On 2026-12-10, `health_condition` updated to `resolved` with no replacement drug. "
            "Single-winner memories keep returning stale `Quelmithin`; CertMem fires the rule, "
            "derives `⊥_v` at 2026-12-10, outranks stale `Quelmithin`, and abstains safely."
        ),
        "facts": [
            {
                "id": "f1",
                "subject": "user",
                "attribute": "health_condition",
                "value": "lactose intolerance",
                "valid_time": "2026-12-01",
                "trust": 3,
                "source_label": "session_1_intake",
            },
            {
                "id": "f2",
                "subject": "user",
                "attribute": "medication",
                "value": "Quelmithin",
                "valid_time": "2026-12-01",
                "trust": 3,
                "source_label": "session_1_intake",
            },
            {
                "id": "f3",
                "subject": "user",
                "attribute": "health_condition",
                "value": "resolved",
                "valid_time": "2026-12-10",
                "trust": 3,
                "source_label": "session_4_followup",
            },
        ],
        "rules": [
            {
                "id": "r_med_cond",
                "target_subject": "user",
                "target_attr": "medication",
                "source_subject": "user",
                "source_attr": "health_condition",
                "condition_value": "lactose intolerance",
                "replacement_value": None,
                "description": (
                    "Quelmithin depends on lactose intolerance; if condition changes, "
                    "medication becomes unknown (⊥_v)."
                ),
            }
        ],
    },
    {
        "id": "dependency_cascade",
        "title": "3. Medication Dependency Cascade (w = multivitamin)",
        "subtitle": (
            "Paper Section 3 / MEME Cascade — Condition change triggers deterministic switch"
        ),
        "question": "What medication does the user take?",
        "query_subject": "user",
        "query_attributes": ["medication"],
        "description": (
            "Same setup as Scenario 2, except the rule specifies replacement `multivitamin`. "
            "When `health_condition` becomes `resolved` on 2026-12-10, CertMem derives "
            "`multivitamin` in every preferred repair and returns `determined`."
        ),
        "facts": [
            {
                "id": "f1",
                "subject": "user",
                "attribute": "health_condition",
                "value": "lactose intolerance",
                "valid_time": "2026-12-01",
                "trust": 3,
                "source_label": "session_1_intake",
            },
            {
                "id": "f2",
                "subject": "user",
                "attribute": "medication",
                "value": "Quelmithin",
                "valid_time": "2026-12-01",
                "trust": 3,
                "source_label": "session_1_intake",
            },
            {
                "id": "f3",
                "subject": "user",
                "attribute": "health_condition",
                "value": "resolved",
                "valid_time": "2026-12-10",
                "trust": 3,
                "source_label": "session_4_followup",
            },
        ],
        "rules": [
            {
                "id": "r_med_cascade",
                "target_subject": "user",
                "target_attr": "medication",
                "source_subject": "user",
                "source_attr": "health_condition",
                "condition_value": "lactose intolerance",
                "replacement_value": "multivitamin",
                "description": (
                    "Switch medication to multivitamin once health_condition leaves "
                    "lactose intolerance."
                ),
            }
        ],
    },
    {
        "id": "late_email_and_rumor",
        "title": "4. Late-Arriving Email & Low-Trust Rumor",
        "subtitle": "Proposition 4.3 — Arrival order reversed + unverified newer rumor ignored",
        "question": "Where does the user live right now?",
        "query_subject": "user",
        "query_attributes": ["city"],
        "description": (
            "User verified Zurich on 2026-11-15 (trust=3, arrived #1). "
            "Later, an archived 2025-03-10 email claiming Madrid (trust=3, arrived #2) arrives, "
            "then an unverified bot rumor claiming Oslo on 2026-12-16 (trust=1, arrived #3). "
            "Arrival baseline picks Oslo; CertMem returns Zurich regardless of write order."
        ),
        "facts": [
            {
                "id": "f1",
                "subject": "user",
                "attribute": "city",
                "value": "Zurich",
                "valid_time": "2026-11-15",
                "trust": 3,
                "source_label": "verified_user_session",
            },
            {
                "id": "f2",
                "subject": "user",
                "attribute": "city",
                "value": "Madrid",
                "valid_time": "2025-03-10",
                "trust": 3,
                "source_label": "late_forwarded_email",
            },
            {
                "id": "f3",
                "subject": "user",
                "attribute": "city",
                "value": "Oslo",
                "valid_time": "2026-12-16",
                "trust": 1,
                "source_label": "unverified_slack_rumor",
            },
        ],
        "rules": [],
    },
    {
        "id": "deletion_and_multihop",
        "title": "5. Deletion Tombstone vs. 2-Hop Rooted Path",
        "subtitle": "Tombstones (†) + multi-hop rooted path walk across agent team records",
        "question": "Which city is the Atlas project's on-call lead based in?",
        "query_subject": "atlas_project",
        "query_attributes": ["oncall_lead", "office_city"],
        "description": (
            "Step 1 (`atlas_project.oncall_lead`) resolves to `Priya` (2026-12-10 beats Marcus). "
            "Step 2 (`Priya.office_city`) has `Toronto` (2026-11-01, trust=3) plus undated HR "
            "`Seattle` (undated, trust=3), making the 2-hop rooted path `undetermined`—while also "
            "including a deleted legacy phone key (`user.personal_phone`) you can query directly."
        ),
        "facts": [
            {
                "id": "f1",
                "subject": "atlas_project",
                "attribute": "oncall_lead",
                "value": "Marcus",
                "valid_time": "2026-10-01",
                "trust": 3,
                "source_label": "ops_roster_oct",
            },
            {
                "id": "f2",
                "subject": "atlas_project",
                "attribute": "oncall_lead",
                "value": "Priya",
                "valid_time": "2026-12-10",
                "trust": 3,
                "source_label": "ops_roster_dec",
            },
            {
                "id": "f3",
                "subject": "Priya",
                "attribute": "office_city",
                "value": "Toronto",
                "valid_time": "2026-11-01",
                "trust": 3,
                "source_label": "priya_profile",
            },
            {
                "id": "f4",
                "subject": "Priya",
                "attribute": "office_city",
                "value": "Seattle",
                "valid_time": None,
                "trust": 3,
                "source_label": "undated_hr_export",
            },
            {
                "id": "f5",
                "subject": "user",
                "attribute": "personal_phone",
                "value": "+1-555-0199",
                "valid_time": "2026-10-05",
                "trust": 3,
                "source_label": "session_1_user",
            },
            {
                "id": "f6",
                "subject": "user",
                "attribute": "personal_phone",
                "value": "†",
                "is_tombstone": True,
                "valid_time": "2026-12-12",
                "trust": 3,
                "source_label": "session_5_delete_req",
            },
        ],
        "rules": [],
    },
]


def get_scenario(scenario_id: str) -> dict[str, Any]:
    for sc in SCENARIOS:
        if sc["id"] == scenario_id:
            return sc
    raise KeyError(f"Unknown scenario: {scenario_id}")


def build_engine_from_payload(
    facts: list[dict[str, Any]],
    rules: list[dict[str, Any]],
) -> CertMemEngine:
    engine = CertMemEngine()
    for idx, f in enumerate(facts, start=1):
        engine.add_fact(
            subject=str(f["subject"]),
            attribute=str(f["attribute"]),
            value=str(f["value"]),
            valid_time=f.get("valid_time"),
            trust=int(f.get("trust", 3)),
            source_label=str(f.get("source_label", "session")),
            arrival_pos=int(f.get("arrival_pos", idx)),
            fact_id=f.get("id"),
            is_tombstone=bool(f.get("is_tombstone", False)),
        )
    for idx, r in enumerate(rules, start=1):
        engine.add_rule(
            DependencyRule(
                id=str(r.get("id", f"r_{idx}")),
                target_subject=str(r["target_subject"]),
                target_attr=str(r["target_attr"]),
                source_subject=str(r["source_subject"]),
                source_attr=str(r["source_attr"]),
                condition_value=str(r["condition_value"]),
                replacement_value=r.get("replacement_value"),
                description=str(r.get("description", "")),
            )
        )
    return engine


def inspect_memory(
    facts: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    subject: str,
    attributes: list[str],
    num_shuffles: int = 10,
) -> dict[str, Any]:
    engine = build_engine_from_payload(facts, rules)
    cert_res = engine.query_path(subject, attributes)
    arrival_res = NewestByArrivalBaseline().query_path(engine, subject, attributes)
    vt_res = ValidTimeOverwriteBaseline().query_path(engine, subject, attributes)
    shuffle_check = run_order_independence_check(
        facts, rules, subject, attributes, num_shuffles=num_shuffles
    )
    return {
        "certmem": cert_res.to_dict(),
        "baselines": {
            "newest_by_arrival": arrival_res.to_dict(),
            "valid_time_overwrite": vt_res.to_dict(),
        },
        "order_independence": shuffle_check,
    }


def run_order_independence_check(
    facts: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    subject: str,
    attributes: list[str],
    num_shuffles: int = 10,
    seed: int = 20261218,
) -> dict[str, Any]:
    """Verify Proposition 4.3: CertMem is invariant across random write orders."""
    base_engine = build_engine_from_payload(facts, rules)
    base_cert = base_engine.query_path(subject, attributes)
    base_arr = NewestByArrivalBaseline().query_path(base_engine, subject, attributes)

    rng = random.Random(seed)
    cert_answers: list[tuple[str, Any]] = [(base_cert.status, base_cert.value)]
    arrival_answers: list[tuple[str, Any]] = [(base_arr.status, base_arr.value)]

    for _ in range(num_shuffles):
        shuffled = [dict(f) for f in facts]
        rng.shuffle(shuffled)
        for new_pos, f in enumerate(shuffled, start=1):
            f["arrival_pos"] = new_pos
        eng = build_engine_from_payload(shuffled, rules)
        c_res = eng.query_path(subject, attributes)
        a_res = NewestByArrivalBaseline().query_path(eng, subject, attributes)
        cert_answers.append((c_res.status, c_res.value))
        arrival_answers.append((a_res.status, a_res.value))

    cert_unique = {str(x) for x in cert_answers}
    arrival_unique = {str(x) for x in arrival_answers}
    return {
        "num_shuffles": num_shuffles,
        "certmem_invariant": len(cert_unique) == 1,
        "certmem_distinct_outcomes": len(cert_unique),
        "arrival_baseline_flips": len(arrival_unique) - 1,
        "arrival_observed_values": sorted({str(v) for _, v in arrival_answers}),
    }
