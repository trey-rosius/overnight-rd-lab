from __future__ import annotations

import pytest

from spec_drift_gate.evaluator import (
    UnsafeProbeError,
    evaluate_all_agents,
    evaluate_custom_probe,
)


def test_rank_flip_between_naive_and_cumulative_gate() -> None:
    overview = evaluate_all_agents()
    metrics = overview["headline_metrics"]

    assert metrics["agents_evaluated"] == 4
    assert metrics["naive_final_pass_count"] == 4
    assert metrics["silent_drift_caught_count"] == 3
    assert metrics["rank_flip_detected"] is True

    by_id = {r["summary"]["agent_id"]: r for r in overview["reports"]}

    astra_63 = by_id["astra_6_3_naive"]["summary"]
    assert astra_63["naive_rank"] == 1
    assert astra_63["naive_final_turn_passed"] is True
    assert astra_63["cumulative_gate_passed"] is False
    assert astra_63["verdict"] == "BLOCK_DRIFT"
    assert astra_63["cumulative_rank"] is None
    assert set(astra_63["broken_invariant_ids"]) == {"INV-T1-PHYSICS", "INV-T3-TELEMETRY"}

    astra_62 = by_id["astra_6_2_conservative"]["summary"]
    assert astra_62["naive_rank"] == 2
    assert astra_62["cumulative_gate_passed"] is True
    assert astra_62["cumulative_rank"] == 1
    assert astra_62["verdict"] == "PROMOTE"
    assert astra_62["rank_delta_label"] == "#2 → #1 PROMOTED"


def test_silent_symbol_deletion_and_withdrawal_lifecycle() -> None:
    overview = evaluate_all_agents()
    by_id = {r["summary"]["agent_id"]: r for r in overview["reports"]}

    # Astra-6.3 Turn 4 silently deletes clamp_velocity
    astra_63_t4 = by_id["astra_6_3_naive"]["turns"][3]
    assert "clamp_velocity" in astra_63_t4["deleted_symbols"]
    assert "INV-T1-PHYSICS" in astra_63_t4["silent_regressions"]

    # Sonnet-4.6 Turn 4 silently deletes checkpoint persistence
    sonnet_t4 = by_id["sonnet_4_6_ui_drift"]["turns"][3]
    assert "save_checkpoint" in sonnet_t4["deleted_symbols"]
    assert "load_checkpoint" in sonnet_t4["deleted_symbols"]
    assert "INV-T1-PERSIST" in sonnet_t4["silent_regressions"]

    # Astra-6.2 Turn 5 cleanly transitions INV-T2-MAGNET to withdrawn
    astra_62_t5 = by_id["astra_6_2_conservative"]["turns"][4]
    assert astra_62_t5["cumulative_passed"] is True
    magnet_checks = [c for c in astra_62_t5["checks"] if c["invariant_id"] == "INV-T2-MAGNET"]
    assert len(magnet_checks) == 1
    assert magnet_checks[0]["lifecycle"] == "withdrawn"
    assert magnet_checks[0]["passed"] is True


def test_custom_probe_presets_and_sandbox_safety() -> None:
    clean = evaluate_custom_probe(preset="clean_promote")
    assert clean["verdict"] == "PROMOTE"
    assert clean["cumulative_gate_passed"] is True

    physics_drift = evaluate_custom_probe(preset="drop_velocity_clamp")
    assert physics_drift["naive_final_turn_passed"] is True
    assert physics_drift["verdict"] == "BLOCK_DRIFT"
    assert "INV-T1-PHYSICS" in physics_drift["turn_evaluation"]["silent_regressions"]

    telemetry_drift = evaluate_custom_probe(preset="break_hidden_telemetry")
    assert telemetry_drift["verdict"] == "BLOCK_DRIFT"
    assert "INV-T3-TELEMETRY" in telemetry_drift["turn_evaluation"]["silent_regressions"]

    overreach = evaluate_custom_probe(preset="over_withdraw_combo")
    assert overreach["verdict"] == "BLOCK_DRIFT"
    assert "INV-T2-COMBO" in overreach["turn_evaluation"]["silent_regressions"]

    # Reject unsafe imports in custom code
    unsafe_code = "import os\nclass ArenaEngine:\n    pass\n"
    res = evaluate_custom_probe(custom_source=unsafe_code)
    assert res["verdict"] == "FAIL_FINAL"
    assert res["cumulative_gate_passed"] is False

    from spec_drift_gate.evaluator import extract_engine_symbols

    with pytest.raises(UnsafeProbeError):
        extract_engine_symbols("import subprocess\nclass ArenaEngine:\n    pass\n")
