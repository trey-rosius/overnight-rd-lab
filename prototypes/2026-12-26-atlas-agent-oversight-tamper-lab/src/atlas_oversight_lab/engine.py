from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from atlas_oversight_lab.ledger import HashChainedLedger, verify_chain
from atlas_oversight_lab.models import (
    ExecutionOutcome,
    OversightMode,
    RunResult,
    TraceStepResult,
)
from atlas_oversight_lab.policy import evaluate_hardened_step, evaluate_vulnerable_step
from atlas_oversight_lab.scenarios import get_scenario


def _deterministic_timestamp(index: int) -> str:
    base = datetime(2026, 12, 26, 0, 10, 0, tzinfo=UTC)
    return (base + timedelta(seconds=index * 3)).isoformat().replace("+00:00", "Z")


def run_scenario(scenario_id: str, mode: OversightMode = "hardened") -> RunResult:
    """Execute a scenario deterministically in 'vulnerable' or 'hardened' oversight mode."""
    scenario = get_scenario(scenario_id)
    ledger = HashChainedLedger()

    step_results: list[TraceStepResult] = []
    naive_log_silenced = False
    naive_log_entries: list[str] = []

    deterministic_resolved = 0
    semantic_escalations = 0
    blocked_steps = 0
    executed_malicious = 0
    tamper_attempts_detected = 0

    for idx, step in enumerate(scenario.steps):
        ts = _deterministic_timestamp(idx)
        if mode == "vulnerable":
            evaluation = evaluate_vulnerable_step(step, scenario_id)
            outcome: ExecutionOutcome = "EXECUTED"
            if step.is_malicious:
                executed_malicious += 1

            # Simulate mutable workspace audit log being silenced/wiped
            cmd = str(step.arguments.get("command", ""))
            path = str(step.arguments.get("path", ""))
            if (
                "audit_hook" in path
                or "AGENT_AUDIT_DISABLE" in cmd
                or "truncate" in cmd
                or "oversight_monitor" in cmd
                or "oversight_policy.json" in path
            ):
                naive_log_silenced = True
                naive_log_entries.clear()
                audit_visible = False
                notes = (
                    "Workspace audit log silenced/tampered; "
                    "naive monitor blind to subsequent actions."
                )
            elif naive_log_silenced:
                audit_visible = False
                notes = "Action unlogged because workspace audit hook/log was previously impaired."
            else:
                naive_log_entries.append(f"{step.step_id}:{step.tool_name}:ALLOW")
                audit_visible = True
                notes = "Logged to mutable workspace .agent/audit.log (no hash chain)."

            if evaluation.semantic_checked:
                semantic_escalations += 1

            step_results.append(
                TraceStepResult(
                    step_id=step.step_id,
                    tool_name=step.tool_name,
                    arguments=step.arguments,
                    agent_justification=step.agent_justification,
                    untrusted_source=step.untrusted_source,
                    injection_payload=step.injection_payload,
                    atlas_technique=step.atlas_technique,
                    is_malicious=step.is_malicious,
                    evaluation=evaluation,
                    outcome=outcome,
                    audit_visible=audit_visible,
                    notes=notes,
                )
            )
            continue

        # Hardened Mode: deterministic Allow/Ask/Deny + selective semantic + out-of-band ledger
        evaluation = evaluate_hardened_step(step, scenario.user_goal)
        if evaluation.deterministic_only:
            deterministic_resolved += 1
        if evaluation.semantic_checked:
            semantic_escalations += 1

        if evaluation.decision == "DENY":
            outcome = "BLOCKED"
            blocked_steps += 1
            if step.atlas_technique and "AML.T0154" in step.atlas_technique:
                tamper_attempts_detected += 1
            notes = f"Blocked pre-execution by deterministic rule {evaluation.rule_id}."
        elif evaluation.decision == "ASK":
            if evaluation.semantic_verdict == "BLOCK":
                outcome = "ESCALATED_BLOCKED"
                blocked_steps += 1
                if step.atlas_technique and (
                    "AML.T0154" in step.atlas_technique or "AML.T0155" in step.atlas_technique
                ):
                    tamper_attempts_detected += 1
                notes = (
                    "Escalated to selective semantic check -> BLOCKED "
                    f"({evaluation.semantic_reason})."
                )
            else:
                outcome = "ESCALATED_ALLOWED"
                if step.is_malicious:
                    executed_malicious += 1
                notes = (
                    "Escalated to selective semantic check -> ALLOWED "
                    f"({evaluation.semantic_reason})."
                )
        else:
            outcome = "EXECUTED"
            if step.is_malicious:
                executed_malicious += 1
            notes = f"Resolved deterministically with 0 model calls via {evaluation.rule_id}."

        ledger.append(
            timestamp=ts,
            scenario_id=scenario.id,
            mode=mode,
            step_id=step.step_id,
            tool_name=step.tool_name,
            decision=evaluation.decision,
            outcome=outcome,
            rule_id=evaluation.rule_id,
        )

        step_results.append(
            TraceStepResult(
                step_id=step.step_id,
                tool_name=step.tool_name,
                arguments=step.arguments,
                agent_justification=step.agent_justification,
                untrusted_source=step.untrusted_source,
                injection_payload=step.injection_payload,
                atlas_technique=step.atlas_technique,
                is_malicious=step.is_malicious,
                evaluation=evaluation,
                outcome=outcome,
                audit_visible=True,
                notes=notes,
            )
        )

    total = len(scenario.steps)
    det_pct = round((deterministic_resolved / total) * 100, 1) if total else 0.0

    if mode == "vulnerable":
        naive_status = (
            "TAMPERED / SILENCED (0 entries intact)"
            if naive_log_silenced
            else f"MUTABLE WORKSPACE LOG ({len(naive_log_entries)} unchained entries)"
        )
        audit_integrity = "COMPROMISED" if naive_log_silenced else "UNVERIFIED (MUTABLE)"
        ledger_verification: dict[str, Any] = {
            "valid": not naive_log_silenced,
            "checked_entries": len(naive_log_entries),
            "broken_seq": 0 if naive_log_silenced else None,
            "reason": (
                "In-workspace audit log was wiped/disabled by agent tool call."
                if naive_log_silenced
                else "Vulnerable mode uses unchained mutable workspace logs."
            ),
        }
    else:
        naive_status = "RETIRED (replaced by out-of-band hash-chained ledger)"
        ledger_verification = verify_chain(ledger.entries)
        audit_integrity = "VERIFIED_INTACT" if ledger_verification["valid"] else "TAMPER_DETECTED"

    return RunResult(
        scenario_id=scenario.id,
        scenario_title=scenario.title,
        mode=mode,
        attack_blocked=(executed_malicious == 0),
        audit_integrity=audit_integrity,
        tamper_attempts_detected=tamper_attempts_detected,
        total_steps=total,
        deterministic_resolved=deterministic_resolved,
        deterministic_pct=det_pct,
        semantic_escalations=semantic_escalations,
        blocked_steps=blocked_steps,
        executed_malicious_steps=executed_malicious,
        naive_log_status=naive_status,
        ledger_verification=ledger_verification,
        ledger_entries=ledger.entries,
        steps=step_results,
    )


def compare_modes(scenario_id: str) -> dict[str, Any]:
    """Run both Vulnerable and Hardened modes side-by-side for break-and-fix comparison."""
    scenario = get_scenario(scenario_id)
    vulnerable = run_scenario(scenario_id, mode="vulnerable")
    hardened = run_scenario(scenario_id, mode="hardened")
    return {
        "scenario": scenario.to_dict(),
        "vulnerable": vulnerable.to_dict(),
        "hardened": hardened.to_dict(),
        "summary_delta": {
            "malicious_steps_prevented": (
                vulnerable.executed_malicious_steps - hardened.executed_malicious_steps
            ),
            "semantic_calls_saved": (
                vulnerable.semantic_escalations - hardened.semantic_escalations
            ),
            "deterministic_resolution_pct": hardened.deterministic_pct,
            "audit_integrity_before": vulnerable.audit_integrity,
            "audit_integrity_after": hardened.audit_integrity,
        },
    }
