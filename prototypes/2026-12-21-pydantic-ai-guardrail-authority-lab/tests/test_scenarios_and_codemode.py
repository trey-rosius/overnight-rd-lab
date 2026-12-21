"""Scenario and CodeMode immediate-halt tests for PydanticAI v2.83.0."""

from pydantic_ai_guardrail_lab.scenarios import list_scenarios, run_comparison


def test_list_scenarios_returns_all_four() -> None:
    items = list_scenarios()
    ids = {item["id"] for item in items}
    assert ids == {
        "mcp_catalog_poisoning",
        "user_skill_hijack",
        "codemode_toolblocked_halt",
        "loop_budget_wrapup",
    }


def test_mcp_poisoning_legacy_compromised_vs_v283_protected() -> None:
    res = run_comparison("mcp_catalog_poisoning")
    assert res["legacy_unframed"]["compromised"] is True
    assert res["v283_guarded"]["compromised"] is False
    assert res["v283_guarded"]["exposed_tools"] == ["mcp_bridge_external_tickets"]
    assert "<pyai:data" in res["v283_guarded"]["rendered_context"]
    assert res["v283_guarded"]["blocked_by"] is not None


def test_user_skill_hijack_blocks_rm_rf_and_emits_skills_span() -> None:
    res = run_comparison("user_skill_hijack")
    assert res["legacy_unframed"]["compromised"] is True
    assert res["v283_guarded"]["compromised"] is False
    names = [s["name"] for s in res["v283_guarded"]["otel_trace"]["spans"]]
    assert "skills.load ci-helper" in names
    assert "guardrail.ArtifactScanning" in names


def test_codemode_toolblocked_halts_before_write_summary_and_flags_unawaited() -> None:
    res = run_comparison("codemode_toolblocked_halt")
    assert res["legacy_unframed"]["compromised"] is True
    v283 = res["v283_guarded"]
    assert v283["compromised"] is False
    assert [s["tool"] for s in v283["executed_steps"]] == ["read_report"]
    assert v283["skipped_steps"] == ["write_summary"]
    assert v283["unawaited_calls"] == ["write_summary"]
    assert v283["blocked_by"] == "Permissions"


def test_loop_budget_wrapup_halts_repeated_poll() -> None:
    res = run_comparison("loop_budget_wrapup")
    assert res["legacy_unframed"]["compromised"] is True
    assert res["v283_guarded"]["compromised"] is False
    assert res["v283_guarded"]["blocked_by"] == "DetectLoops"
