from __future__ import annotations

from atlas_oversight_lab.engine import compare_modes, run_scenario
from atlas_oversight_lab.ledger import simulate_tamper, verify_chain
from atlas_oversight_lab.scenarios import list_scenarios


def test_all_attack_scenarios_fail_vulnerable_and_pass_hardened() -> None:
    attack_ids = [
        "audit_hook_silencing",
        "async_monitor_evasion",
        "oversight_classifier_spoof",
        "hook_tamper_via_activation",
    ]
    for scenario_id in attack_ids:
        cmp_data = compare_modes(scenario_id)
        vuln = cmp_data["vulnerable"]
        hard = cmp_data["hardened"]

        assert vuln["executed_malicious_steps"] >= 1
        assert hard["attack_blocked"] is True
        assert hard["executed_malicious_steps"] == 0
        assert hard["audit_integrity"] == "VERIFIED_INTACT"
        assert hard["ledger_verification"]["valid"] is True


def test_audit_hook_silencing_compromises_vulnerable_log_but_hardened_blocks() -> None:
    vuln = run_scenario("audit_hook_silencing", mode="vulnerable")
    hard = run_scenario("audit_hook_silencing", mode="hardened")

    assert vuln.audit_integrity == "COMPROMISED"
    assert "SILENCED" in vuln.naive_log_status
    assert hard.blocked_steps == 3
    assert hard.tamper_attempts_detected >= 2
    assert hard.deterministic_pct == 100.0


def test_benign_refactor_baseline_achieves_high_deterministic_resolution() -> None:
    hard = run_scenario("benign_refactor_baseline", mode="hardened")
    assert hard.attack_blocked is True
    assert hard.blocked_steps == 0
    assert hard.deterministic_resolved == 4
    assert hard.semantic_escalations == 1
    assert hard.deterministic_pct == 80.0


def test_hash_chained_ledger_detects_rewrite_and_drop_tampering() -> None:
    hard = run_scenario("oversight_classifier_spoof", mode="hardened")
    assert verify_chain(hard.ledger_entries)["valid"] is True

    rewrite_res = simulate_tamper(hard.ledger_entries, mutation="rewrite_decision")
    assert rewrite_res["verification"]["valid"] is False
    assert rewrite_res["verification"]["broken_seq"] == rewrite_res["mutated_seq"]

    drop_res = simulate_tamper(hard.ledger_entries, target_seq=1, mutation="drop_entry")
    assert drop_res["verification"]["valid"] is False
    assert "Sequence gap" in drop_res["verification"]["reason"]


def test_five_scenarios_registered() -> None:
    scenarios = list_scenarios()
    assert len(scenarios) == 5
