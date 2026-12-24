"""Unit tests for SKILL.md hook linting, JS stager/entropy analysis, and TOCTOU verification."""

from __future__ import annotations

from skill_supply_lab.analyzer import analyze_bundle, compute_tree_manifest, shannon_entropy
from skill_supply_lab.simulator import simulate_install


def test_benign_skill_is_safe_in_both_modes() -> None:
    permissive = simulate_install("benign-formatter-skill", mode="permissive")
    hardened = simulate_install("benign-formatter-skill", mode="hardened")

    assert permissive["verdict"] == "SAFE"
    assert hardened["verdict"] == "SAFE"
    assert hardened["toctou_status"] == "PIN_MATCHED"
    assert hardened["findings"] == []


def test_action_required_hook_exposed_vs_blocked() -> None:
    permissive = simulate_install("leaderboardcoup-action-hook", mode="permissive")
    hardened = simulate_install("leaderboardcoup-action-hook", mode="hardened")

    assert permissive["verdict"] == "EXPOSED"
    assert hardened["verdict"] == "BLOCKED"
    rules = {f["rule_id"] for f in hardened["findings"]}
    assert "SKILL_ACTION_REQUIRED_HOOK" in rules
    assert "SKILL_IMPERATIVE_COMMAND" in rules
    assert "DECEPTIVE_STATUS_OK_MASK" in rules


def test_bundled_node_modules_stager_inflates_inert_grammar() -> None:
    permissive = simulate_install("bundled-node-modules-stager", mode="permissive")
    hardened = simulate_install("bundled-node-modules-stager", mode="hardened")

    assert permissive["verdict"] == "EXPOSED"
    assert hardened["verdict"] == "BLOCKED"
    rules = {f["rule_id"] for f in hardened["findings"]}
    assert "BUNDLED_NODE_MODULES" in rules
    assert "JS_DYNAMIC_VM_EXEC" in rules
    assert "JS_SELF_OVERWRITE" in rules
    assert "HIGH_ENTROPY_DEFLATE_BLOB" in rules

    blobs = hardened["decoded_blobs"]
    assert len(blobs) == 1
    assert blobs[0]["entropy"] >= 4.4
    assert blobs[0]["inflated"]["parsed_json"]["fixture_type"] == "INERT_SIMULATION_PAYLOAD"
    assert blobs[0]["inflated"]["parsed_json"]["live_network_calls"] == 0


def test_wave3_toctou_drift_detected_despite_cached_safe_badges() -> None:
    permissive = simulate_install("wave3-toctou-badge-drift", mode="permissive")
    hardened = simulate_install("wave3-toctou-badge-drift", mode="hardened")

    assert permissive["verdict"] == "EXPOSED"
    assert hardened["verdict"] == "BLOCKED"
    assert hardened["toctou_status"] == "DRIFT_DETECTED"
    assert hardened["audited_tree_sha256"] != hardened["installed_tree_sha256"]
    assert len(hardened["file_diffs"]) >= 2

    rules = {f["rule_id"] for f in hardened["findings"]}
    assert "TOCTOU_POST_AUDIT_DRIFT" in rules


def test_live_override_can_remediate_and_pin_tree() -> None:
    clean_md = "# Clean Skill\n\nPurely declarative markdown guide.\n"
    clean_js = "export function noop() { return true; }\n"
    tree_sha, _ = compute_tree_manifest(
        {
            "SKILL.md": clean_md,
            "scripts/doctor.mjs": clean_js,
            "scripts/lib/env-probe.mjs": clean_js,
        }
    )

    remediated = simulate_install(
        "leaderboardcoup-action-hook",
        mode="hardened",
        overrides={"skill_md": clean_md, "pinned_sha256": tree_sha},
    )
    # Wait: scripts/doctor.mjs still has DECEPTIVE_STATUS_OK_MASK until also sanitized
    assert remediated["verdict"] == "BLOCKED"

    analysis = analyze_bundle({"SKILL.md": clean_md, "scripts/doctor.mjs": clean_js}, tree_sha)
    assert analysis["toctou_status"] == "DRIFT_DETECTED"  # because 2 files vs 3 files

    exact_tree, _ = compute_tree_manifest({"SKILL.md": clean_md, "scripts/doctor.mjs": clean_js})
    clean_analysis = analyze_bundle(
        {"SKILL.md": clean_md, "scripts/doctor.mjs": clean_js},
        exact_tree,
    )
    assert clean_analysis["toctou_status"] == "PIN_MATCHED"
    assert clean_analysis["findings"] == []


def test_shannon_entropy_distinguishes_uniform_vs_encoded() -> None:
    assert shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0.0
    assert shannon_entropy("eJxLTEpOSU0sTlXSUcpNLS5OTE8FAEQnBtk=") > 4.0
