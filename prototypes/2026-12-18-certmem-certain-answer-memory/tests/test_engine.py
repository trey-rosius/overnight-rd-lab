"""Unit, property-based, and scenario tests for the CertMem engine & baselines."""

from __future__ import annotations

import random

import pytest

from certmem_inspector.baselines import NewestByArrivalBaseline, ValidTimeOverwriteBaseline
from certmem_inspector.engine import (
    TOMBSTONE,
    UNKNOWN_DERIVED,
    CertMemEngine,
    CycleError,
    DependencyRule,
    FactVersion,
    maximal_versions,
    outranks,
)
from certmem_inspector.extractor import MockQueryTranslator, MockSessionExtractor
from certmem_inspector.scenarios import SCENARIOS, build_engine_from_payload, inspect_memory


def test_partial_order_properties() -> None:
    f_old = FactVersion("1", "user", "city", "Munich", valid_time=10, trust=3, arrival_pos=1)
    f_new = FactVersion("2", "user", "city", "Berlin", valid_time=20, trust=3, arrival_pos=2)
    f_undated = FactVersion("3", "user", "city", "Lyon", valid_time=None, trust=3, arrival_pos=3)
    f_low_trust = FactVersion("4", "user", "city", "Oslo", valid_time=99, trust=1, arrival_pos=4)

    assert outranks(f_new, f_old)
    assert not outranks(f_old, f_new)
    # Undated is incomparable at equal trust
    assert not outranks(f_new, f_undated)
    assert not outranks(f_undated, f_new)
    # Higher trust beats newer timestamp from lower-trust source
    assert outranks(f_old, f_low_trust)
    assert outranks(f_undated, f_low_trust)
    assert not outranks(f_low_trust, f_old)

    surviving = maximal_versions([f_old, f_new, f_undated, f_low_trust])
    assert {v.value for v in surviving} == {"Berlin", "Lyon"}


def test_deletion_tombstone_semantics() -> None:
    eng = CertMemEngine()
    eng.add_fact("user", "phone", "+1-555-0100", valid_time="2026-12-01", trust=3)
    eng.add_deletion("user", "phone", valid_time="2026-12-10", trust=3)

    res = eng.query_path("user", ["phone"])
    assert res.status == "not_stored"
    assert res.tool_output["status"] == "not_stored"

    # Undated equal-trust version makes deletion uncertain
    eng.add_fact("user", "phone", "+1-555-0199", valid_time=None, trust=3)
    res2 = eng.query_path("user", ["phone"])
    assert res2.status == "undetermined"
    assert "value" not in res2.tool_output


def test_dependency_rules_cascade_absence_and_cycle_guard() -> None:
    eng = CertMemEngine()
    eng.add_fact("user", "cond", "lactose", valid_time=1, trust=3)
    eng.add_fact("user", "med", "Quelmithin", valid_time=1, trust=3)
    eng.add_rule(
        DependencyRule(
            id="r1",
            target_subject="user",
            target_attr="med",
            source_subject="user",
            source_attr="cond",
            condition_value="lactose",
            replacement_value="multivitamin",
        )
    )
    # Before change: Quelmithin is certain
    assert eng.query_path("user", ["med"]).value == "Quelmithin"

    # After change: cascades to multivitamin
    eng.add_fact("user", "cond", "healthy", valid_time=5, trust=3)
    res_cascade = eng.query_path("user", ["med"])
    assert res_cascade.status == "determined"
    assert res_cascade.value == "multivitamin"

    # Baseline without rules returns stale Quelmithin
    vt = ValidTimeOverwriteBaseline().query_path(eng, "user", ["med"])
    assert vt.value == "Quelmithin"

    # Explicit user update after condition change overrides derived replacement
    eng.add_fact("user", "med", "VitaminD", valid_time=8, trust=3)
    assert eng.query_path("user", ["med"]).value == "VitaminD"

    # Cycle rejection
    with pytest.raises(CycleError):
        eng.add_rule(
            DependencyRule(
                id="r_cycle",
                target_subject="user",
                target_attr="cond",
                source_subject="user",
                source_attr="med",
                condition_value="VitaminD",
                replacement_value=None,
            )
        )


def test_revisited_key_consistency_in_rooted_path() -> None:
    """Path revisiting a key must keep one consistent choice per repair (Section 4.3)."""
    eng = CertMemEngine()
    # Two incomparable versions for (a, next): "a" (self-loop) or "b"
    eng.add_fact("a", "next", "a", valid_time=None, trust=3)
    eng.add_fact("a", "next", "b", valid_time=None, trust=3)
    # Note: in repair R1 where (a, next) = "a", second hop (a, next) must ALSO pick "a"!
    # In repair R2 where (a, next) = "b", second hop (b, next) picks "done".
    eng.add_fact("b", "next", "done", valid_time=1, trust=3)

    res = eng.query_path("a", ["next", "next"])
    assert res.status == "undetermined"
    # Verify only 2 consistent repair branches exist (R1: a->a->a, R2: a->b->done), NOT 4!
    assert res.branch_count == 2
    branch_finals = {b["final_value"] for b in res.branches}
    assert branch_finals == {"a", "done"}


def test_soundness_and_maximality_against_brute_force_repairs() -> None:
    """Randomized check (Appendix A style): compare query_path vs enumerate_preferred_repairs."""
    rng = random.Random(42)
    subjects = ["s0", "s1", "s2"]
    attrs = ["a1", "a2"]
    values = ["s1", "s2", "v_end", TOMBSTONE]

    for _trial in range(40):
        eng = CertMemEngine()
        for _ in range(rng.randint(3, 10)):
            subj = rng.choice(subjects)
            attr = rng.choice(attrs)
            val = rng.choice(values)
            vt = None if rng.random() < 0.3 else rng.randint(1, 5)
            trust = rng.choice([1, 2, 3])
            eng.add_fact(subj, attr, val, valid_time=vt, trust=trust)

        # Optionally add an acyclic single-source dependency rule (s0, a2) <= (s0, a1)
        if rng.random() < 0.5:
            eng.add_rule(
                DependencyRule(
                    id="r_rand",
                    target_subject="s0",
                    target_attr="a2",
                    source_subject="s0",
                    source_attr="a1",
                    condition_value="s1",
                    replacement_value=rng.choice([None, "fallback"]),
                )
            )

        q_attrs = ["a1"] if rng.random() < 0.5 else ["a1", "a2"]
        res = eng.query_path("s0", q_attrs)

        # Brute-force evaluate query in every preferred repair
        repairs = eng.enumerate_preferred_repairs()
        brute_outcomes: set[tuple[str, str | None]] = set()
        for rep in repairs:
            cur = "s0"
            outcome: tuple[str, str | None] = ("VALUE", cur)
            for attr in q_attrs:
                chosen = rep.get((cur, attr))
                if chosen is None:
                    outcome = ("NOT_FOUND", None)
                    break
                if chosen.is_tombstone:
                    outcome = ("NOT_STORED", None)
                    break
                if chosen.is_unknown_derived or chosen.value == UNKNOWN_DERIVED:
                    outcome = ("UNKNOWN_DERIVED", None)
                    break
                cur = chosen.value
                outcome = ("VALUE", cur)
            brute_outcomes.add(outcome)

        kinds = {k for k, _ in brute_outcomes}
        vals = {v for k, v in brute_outcomes if k == "VALUE"}
        if kinds == {"VALUE"} and len(vals) == 1:
            assert res.status == "determined"
            assert res.value == next(iter(vals))
        elif kinds == {"NOT_STORED"}:
            assert res.status == "not_stored"
        elif kinds == {"NOT_FOUND"}:
            assert res.status == "not_found"
        else:
            assert res.status == "undetermined"


def test_all_curated_scenarios_and_order_independence() -> None:
    expected = {
        "partial_order_city": ("undetermined", None),
        "dependency_absence": ("undetermined", None),
        "dependency_cascade": ("determined", "multivitamin"),
        "late_email_and_rumor": ("determined", "Zurich"),
        "deletion_and_multihop": ("undetermined", None),
    }
    for sc in SCENARIOS:
        out = inspect_memory(
            facts=sc["facts"],
            rules=sc["rules"],
            subject=sc["query_subject"],
            attributes=sc["query_attributes"],
            num_shuffles=10,
        )
        cm = out["certmem"]
        exp_status, exp_val = expected[sc["id"]]
        assert cm["status"] == exp_status
        assert cm["value"] == exp_val
        assert out["order_independence"]["certmem_invariant"] is True

        # Stage-3 non-leakage rule: undetermined tool_output must not contain candidate list
        if exp_status == "undetermined":
            assert "value" not in cm["tool_output"]
            assert "candidates" not in cm["tool_output"]

    # Also verify deletion key in scenario 5 directly
    sc5 = next(s for s in SCENARIOS if s["id"] == "deletion_and_multihop")
    eng5 = build_engine_from_payload(sc5["facts"], sc5["rules"])
    phone_res = eng5.query_path("user", ["personal_phone"])
    assert phone_res.status == "not_stored"

    # Arrival baseline fails on scenario 4
    sc4 = next(s for s in SCENARIOS if s["id"] == "late_email_and_rumor")
    eng4 = build_engine_from_payload(sc4["facts"], sc4["rules"])
    arr4 = NewestByArrivalBaseline().query_path(eng4, "user", ["city"])
    assert arr4.value == "Oslo"  # wrong unverified rumor!


def test_mock_extractor_and_query_translator() -> None:
    transcript = """
    [2026-12-01 | trust=3 | user] user.health_condition = lactose intolerance
    [2026-12-01 | trust=3 | user] user.medication = Quelmithin
    [rule] user.medication <= user.health_condition == lactose intolerance -> multivitamin
    [2026-12-10 | trust=3 | user] user.health_condition = resolved
    [2026-12-11 | trust=3 | user] DELETE user.temp_note
    """
    parsed = MockSessionExtractor().parse(transcript)
    assert len(parsed["facts"]) == 4
    assert len(parsed["rules"]) == 1
    assert parsed["facts"][3]["is_tombstone"] is True

    subj, attrs = MockQueryTranslator().translate("Where does the atlas oncall lead office city?")
    assert (subj, attrs) == ("atlas_project", ["oncall_lead", "office_city"])
    subj2, attrs2 = MockQueryTranslator().translate("user; oncall_lead -> office_city")
    assert (subj2, attrs2) == ("user", ["oncall_lead", "office_city"])
