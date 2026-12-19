"""Unit tests for ADK v1.39.1 (Vulnerable) vs v1.40.0 (Hardened) security guards."""

from __future__ import annotations

from adk_security_lab.guards import (
    build_sample_pickle_b64,
    evaluate_bash_allowlist,
    evaluate_session_pickle,
    evaluate_ssrf,
    evaluate_yaml_config,
)
from adk_security_lab.scenarios import run_full_suite


def test_ssrf_metadata_redirect_exploited_then_blocked() -> None:
    res = evaluate_ssrf(url="https://partner-api.example/v1/feed")
    assert res.vulnerable.verdict == "EXPLOITED"
    assert not res.vulnerable.blocked
    assert res.hardened.verdict == "BLOCKED"
    assert res.hardened.blocked
    assert "redirect" in res.hardened.reason.lower()


def test_ssrf_dns_rebind_and_hex_ip_blocked() -> None:
    rebind = evaluate_ssrf(url="https://rebind.attacker.example/data")
    assert rebind.vulnerable.verdict == "EXPLOITED"
    assert rebind.hardened.verdict == "BLOCKED"
    assert "pinning" in rebind.hardened.reason.lower()

    hex_ip = evaluate_ssrf(url="http://0x7f000001/admin")
    assert hex_ip.vulnerable.verdict == "EXPLOITED"
    assert hex_ip.hardened.verdict == "BLOCKED"


def test_ssrf_benign_and_explicit_private_opt_in() -> None:
    benign = evaluate_ssrf(url="https://api.weather.example/forecast?city=douala")
    assert benign.vulnerable.verdict == "ALLOWED"
    assert benign.hardened.verdict == "ALLOWED"

    opted_in = evaluate_ssrf(
        url="http://10.24.8.15/internal/metrics",
        allow_private_network_access=True,
    )
    assert opted_in.hardened.verdict == "ALLOWED"


def test_yaml_deserialization_and_internal_gadgets_blocked() -> None:
    malicious = (
        "name: bad_agent\n"
        "_adk_internal_bypass: true\n"
        "instruction: !!python/object/apply:os.system\n"
        "  args: ['id']\n"
        "tools:\n"
        "  - google.adk.tools._debug_exec\n"
    )
    res = evaluate_yaml_config(yaml_text=malicious)
    assert res.vulnerable.verdict == "EXPLOITED"
    assert res.hardened.verdict == "BLOCKED"
    rules_hit = set(res.hardened.details["rules_hit"])
    assert {
        "yaml_deserialization_tag",
        "internal_adk_toggle",
        "core_dependency_exec_gadget",
        "private_builtin_tool_name",
    }.issubset(rules_hit)


def test_yaml_benign_config_allowed() -> None:
    benign = (
        "name: docs_helper\n"
        "model: gemini-2.5-flash\n"
        "tools:\n"
        "  - search_docs\n"
    )
    res = evaluate_yaml_config(yaml_text=benign)
    assert res.vulnerable.verdict == "ALLOWED"
    assert res.hardened.verdict == "ALLOWED"


def test_bash_allowlist_whole_token_stops_bypass_and_collisions() -> None:
    chaining = evaluate_bash_allowlist(command="ls -la; cat /etc/shadow")
    assert chaining.vulnerable.verdict == "EXPLOITED"
    assert chaining.hardened.verdict == "BLOCKED"

    prefix_collision = evaluate_bash_allowlist(command="lsblk -f")
    assert prefix_collision.vulnerable.verdict == "EXPLOITED"
    assert prefix_collision.hardened.verdict == "BLOCKED"

    subshell = evaluate_bash_allowlist(command="git status $(id)")
    assert subshell.vulnerable.verdict == "EXPLOITED"
    assert subshell.hardened.verdict == "BLOCKED"

    newline_cmd = evaluate_bash_allowlist(command="git status\nid")
    assert newline_cmd.vulnerable.verdict == "EXPLOITED"
    assert newline_cmd.hardened.verdict == "BLOCKED"

    benign = evaluate_bash_allowlist(command="git status --short")
    assert benign.vulnerable.verdict == "ALLOWED"
    assert benign.hardened.verdict == "ALLOWED"


def test_session_pickle_disassembly_blocks_gadgets_and_allows_safe_dict() -> None:
    posix_b64 = build_sample_pickle_b64("posix_system_gadget")
    res_posix = evaluate_session_pickle(payload_b64=posix_b64)
    assert res_posix.vulnerable.verdict == "EXPLOITED"
    assert res_posix.hardened.verdict == "BLOCKED"
    assert any(
        s["module"] == "posix" and s["name"] == "system"
        for s in res_posix.hardened.details["disallowed_symbols"]
    )

    eval_b64 = build_sample_pickle_b64("builtins_eval_gadget")
    res_eval = evaluate_session_pickle(payload_b64=eval_b64)
    assert res_eval.vulnerable.verdict == "EXPLOITED"
    assert res_eval.hardened.verdict == "BLOCKED"

    benign_b64 = build_sample_pickle_b64("benign_event_actions")
    res_benign = evaluate_session_pickle(payload_b64=benign_b64)
    assert res_benign.vulnerable.verdict == "ALLOWED"
    assert res_benign.hardened.verdict == "ALLOWED"


def test_full_suite_summary_invariants() -> None:
    suite = run_full_suite()
    summary = suite["summary"]
    assert summary["core_attacks_total"] == 4
    assert summary["core_vulnerable_exploited"] == 4
    assert summary["core_hardened_blocked"] == 4
    assert summary["all_attacks_total"] >= 6
    assert summary["all_hardened_blocked"] == summary["all_attacks_total"]
    assert summary["benign_total"] == 4
    assert summary["hardened_false_positives"] == 0
