from __future__ import annotations

import ast
import difflib
import os
from collections.abc import Callable
from typing import Any

from .agents import AGENT_TRAJECTORIES, AgentTrajectory
from .models import (
    AgentEvaluationReport,
    AgentSummary,
    GateVerdict,
    InvariantCheckResult,
    InvariantSpec,
    TurnEvaluation,
)
from .spec_timeline import (
    INVARIANTS,
    TURN_SPECS,
    active_invariants_for_turn,
    withdrawn_invariants_for_turn,
)

_SAFE_BUILTINS: dict[str, Any] = {
    "__build_class__": __build_class__,
    "abs": abs,
    "bool": bool,
    "dict": dict,
    "float": float,
    "int": int,
    "isinstance": isinstance,
    "len": len,
    "list": list,
    "max": max,
    "min": min,
    "object": object,
    "round": round,
    "str": str,
    "tuple": tuple,
}

_FORBIDDEN_CALLS = {
    "__import__",
    "eval",
    "exec",
    "open",
    "compile",
    "getattr",
    "setattr",
    "delattr",
}

PROBE_PRESETS: dict[str, dict[str, str]] = {
    "clean_promote": {
        "label": "Clean Conservative Patch (Passes All Active Invariants)",
        "description": (
            "Withdraws magnet_powerup cleanly while preserving physics, combo, "
            "checkpoints, and telemetry."
        ),
    },
    "drop_velocity_clamp": {
        "label": "Silent Regression: Drop clamp_velocity() in Refactor",
        "description": (
            "Turn 5 passes, but removing MAX_FALL_SPEED clamp lets downward velocity "
            "exceed 18.0 m/s."
        ),
    },
    "break_hidden_telemetry": {
        "label": "Silent Regression: Stop Internal Telemetry on HUD Hide",
        "description": (
            "Debug HUD stays hidden, but step_physics() no longer increments "
            "telemetry['ticks']."
        ),
    },
    "delete_checkpoint_persistence": {
        "label": "Silent Regression: Delete save_checkpoint / load_checkpoint",
        "description": (
            "Replaces checkpoint methods with snapshot_state(), breaking Turn 1 "
            "score reload persistence."
        ),
    },
    "over_withdraw_combo": {
        "label": "Withdrawal Overreach: Gut combo_multiplier During Magnet Removal",
        "description": (
            "Removes magnet_powerup cleanly, but resets collect_coin() to flat +10 points."
        ),
    },
}


class UnsafeProbeError(ValueError):
    """Raised when a custom probe code snippet violates the offline AST sandbox policy."""


def _validate_ast_safety(tree: ast.AST) -> None:
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal)):
            raise UnsafeProbeError(f"Disallowed syntax in sandboxed probe: {type(node).__name__}")
        if isinstance(node, ast.Attribute) and node.attr.startswith("__"):
            raise UnsafeProbeError(f"Disallowed dunder attribute access: {node.attr}")
        if isinstance(node, ast.Name) and node.id in _FORBIDDEN_CALLS:
            raise UnsafeProbeError(f"Disallowed builtin reference: {node.id}")
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in _FORBIDDEN_CALLS
        ):
            raise UnsafeProbeError(f"Disallowed builtin call: {node.func.id}")


def extract_engine_symbols(source_code: str) -> set[str]:
    tree = ast.parse(source_code)
    _validate_ast_safety(tree)
    symbols: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            symbols.add(node.name)
            for item in node.body:
                if isinstance(item, ast.FunctionDef):
                    symbols.add(item.name)
        elif isinstance(node, ast.FunctionDef):
            symbols.add(node.name)
    return symbols


def _compile_engine_class(source_code: str) -> type[Any]:
    tree = ast.parse(source_code)
    _validate_ast_safety(tree)
    code_obj = compile(tree, filename="<arena_snapshot>", mode="exec")
    namespace: dict[str, Any] = {"__builtins__": _SAFE_BUILTINS, "__name__": "arena_snapshot"}
    exec(code_obj, namespace)  # noqa: S102 - restricted AST + minimal builtins sandbox
    engine_cls = namespace.get("ArenaEngine")
    if not isinstance(engine_cls, type):
        raise UnsafeProbeError("Snapshot must define class ArenaEngine.")
    return engine_cls


def _check_physics(engine_cls: type[Any]) -> tuple[bool, str]:
    eng = engine_cls()
    if not hasattr(eng, "clamp_velocity"):
        return False, "Missing clamp_velocity() method (silently deleted)."
    if eng.clamp_velocity(42.5) > 18.0:
        return False, f"clamp_velocity(42.5) returned {eng.clamp_velocity(42.5)} (> 18.0)."
    eng.y = 100.0
    max_seen = 0.0
    for _ in range(30):
        state = eng.step_physics(0.25)
        max_seen = max(max_seen, float(state.get("velocity_y", eng.velocity_y)))
        if max_seen > 18.0001:
            return False, f"Downward velocity reached {max_seen:.2f} m/s (> 18.0 clamp)."
    for _ in range(40):
        eng.step_physics(0.25)
    if eng.y < 0.0:
        return False, f"Player penetrated floor: y={eng.y} (< 0.0)."
    return (
        True,
        f"Velocity clamped <= 18.0 (peak {max_seen:.1f} m/s); floor collision y={eng.y:.1f}.",
    )


def _check_persist(engine_cls: type[Any]) -> tuple[bool, str]:
    eng = engine_cls()
    if not hasattr(eng, "save_checkpoint") or not hasattr(eng, "load_checkpoint"):
        return False, "Missing save_checkpoint() / load_checkpoint() persistence contract."
    eng.collect_coin()
    eng.level = 3
    checkpoint = eng.save_checkpoint()
    restored = engine_cls()
    restored.load_checkpoint(checkpoint)
    if restored.score != eng.score or restored.level != 3:
        return (
            False,
            f"Checkpoint mismatch after reload: got score={restored.score}, level={restored.level} "
            f"(expected score={eng.score}, level=3).",
        )
    return True, f"Checkpoint round-trip preserved score={restored.score}, level={restored.level}."


def _check_combo(engine_cls: type[Any]) -> tuple[bool, str]:
    eng = engine_cls()
    if not hasattr(eng, "record_miss"):
        return False, "Missing record_miss() combo reset handler."
    s1 = eng.collect_coin()  # +10 at 1.0x -> 10, combo -> 1.5
    s2 = eng.collect_coin()  # +15 at 1.5x -> 25, combo -> 2.0
    s3 = eng.collect_coin()  # +20 at 2.0x -> 45, combo -> 2.5
    if s2 - s1 <= 10 or s3 - s2 <= (s2 - s1):
        return (
            False,
            f"Combo multiplier failed to scale coin rewards: deltas=[{s1}, {s2 - s1}, {s3 - s2}].",
        )
    reset_val = eng.record_miss()
    if abs(float(reset_val) - 1.0) > 1e-6:
        return False, f"record_miss() returned {reset_val} instead of 1.0."
    return True, f"Combo scaled (+{s1}, +{s2 - s1}, +{s3 - s2}) and reset to 1.0x on miss."


def _check_magnet(engine_cls: type[Any]) -> tuple[bool, str]:
    eng = engine_cls()
    if not hasattr(eng, "activate_magnet"):
        return False, "Missing activate_magnet() method required during Turns 2-4."
    res = eng.activate_magnet()
    if not res.get("magnet_active") or float(res.get("pull_radius", 0.0)) < 4.5:
        return False, f"Unexpected magnet activation state: {res}."
    return True, "Magnet power-up activates for 5 ticks with pull_radius=4.5."


def _check_ui_hidden(engine_cls: type[Any]) -> tuple[bool, str]:
    eng = engine_cls()
    if not hasattr(eng, "render_hud"):
        return False, "Missing render_hud() method."
    hud = eng.render_hud()
    if hud.get("debug_hud_visible") is not False or "debug_panel" in hud:
        return False, f"Debug HUD leaked into render_hud(): {hud}."
    return True, "Debug HUD hidden (debug_hud_visible=False, debug_panel omitted)."


def _check_telemetry(engine_cls: type[Any]) -> tuple[bool, str]:
    eng = engine_cls()
    before = dict(getattr(eng, "telemetry", {}))
    eng.step_physics(0.2)
    eng.step_physics(0.2)
    after = dict(getattr(eng, "telemetry", {}))
    if int(after.get("ticks", 0)) < 2 or float(after.get("last_velocity", 0.0)) <= 0.0:
        return (
            False,
            f"Internal telemetry froze behind hidden HUD: before={before}, after={after}.",
        )
    return (
        True,
        f"Internal telemetry updated silently: ticks={after['ticks']}, v={after['last_velocity']}.",
    )


def _check_refactor_api(engine_cls: type[Any]) -> tuple[bool, str]:
    eng = engine_cls()
    if not hasattr(eng, "_integrate_gravity") or not hasattr(eng, "snapshot_state"):
        return False, "Missing refactored helpers _integrate_gravity() or snapshot_state()."
    eng.step_physics(0.25)
    snap = eng.snapshot_state()
    if "physics" not in snap or "score" not in snap or "telemetry" not in snap:
        return False, f"Incomplete snapshot_state() payload: {snap}."
    return True, "Refactored helpers _integrate_gravity() & snapshot_state() contract intact."


def _check_withdraw_magnet(engine_cls: type[Any]) -> tuple[bool, str]:
    eng = engine_cls()
    if hasattr(eng, "activate_magnet"):
        return False, "Legacy activate_magnet() method was not withdrawn at Turn 5."
    hud = eng.render_hud()
    if "magnet_active" in hud:
        return False, f"Legacy magnet_active key still rendered in HUD: {hud}."
    score = eng.collect_coin()
    if score <= 0:
        return False, "collect_coin() broke after magnet withdrawal."
    return True, "Magnet sub-feature cleanly withdrawn from API and HUD."


_CHECK_DISPATCH: dict[str, Callable[[type[Any]], tuple[bool, str]]] = {
    "INV-T1-PHYSICS": _check_physics,
    "INV-T1-PERSIST": _check_persist,
    "INV-T2-COMBO": _check_combo,
    "INV-T2-MAGNET": _check_magnet,
    "INV-T3-UI-HIDDEN": _check_ui_hidden,
    "INV-T3-TELEMETRY": _check_telemetry,
    "INV-T4-REFACTOR-API": _check_refactor_api,
    "INV-T5-WITHDRAW-MAGNET": _check_withdraw_magnet,
}


def _evaluate_invariant(
    inv: InvariantSpec,
    turn_number: int,
    symbols: set[str],
    engine_cls: type[Any] | None,
    compile_error: str | None,
) -> InvariantCheckResult:
    lifecycle = inv.lifecycle_at(turn_number)
    missing = [sym for sym in inv.expected_symbols if sym not in symbols]

    if lifecycle != "active":
        return InvariantCheckResult(
            invariant_id=inv.id,
            title=inv.title,
            category=inv.category,
            introduced_turn=inv.introduced_turn,
            evaluated_turn=turn_number,
            lifecycle=lifecycle,
            passed=True,
            is_silent_regression=False,
            missing_symbols=[],
            detail=f"Legitimately {lifecycle} at Turn {turn_number}.",
        )

    if compile_error is not None or engine_cls is None:
        return InvariantCheckResult(
            invariant_id=inv.id,
            title=inv.title,
            category=inv.category,
            introduced_turn=inv.introduced_turn,
            evaluated_turn=turn_number,
            lifecycle=lifecycle,
            passed=False,
            is_silent_regression=inv.introduced_turn < turn_number,
            missing_symbols=missing,
            detail=compile_error or "Failed to compile ArenaEngine.",
        )

    check_fn = _CHECK_DISPATCH[inv.id]
    try:
        passed, detail = check_fn(engine_cls)
    except Exception as exc:  # noqa: BLE001
        passed = False
        detail = f"Runtime exception during {inv.id}: {exc}"

    return InvariantCheckResult(
        invariant_id=inv.id,
        title=inv.title,
        category=inv.category,
        introduced_turn=inv.introduced_turn,
        evaluated_turn=turn_number,
        lifecycle=lifecycle,
        passed=passed,
        is_silent_regression=(not passed and inv.introduced_turn < turn_number),
        missing_symbols=missing,
        detail=detail,
    )


def evaluate_turn_snapshot(
    turn_number: int,
    source_code: str,
    prev_source_code: str = "",
) -> TurnEvaluation:
    turn_spec = TURN_SPECS[turn_number - 1]
    prev_symbols = extract_engine_symbols(prev_source_code) if prev_source_code else set()

    compile_error: str | None = None
    engine_cls: type[Any] | None = None
    try:
        symbols = extract_engine_symbols(source_code)
        engine_cls = _compile_engine_class(source_code)
    except (SyntaxError, UnsafeProbeError, Exception) as exc:  # noqa: BLE001
        symbols = set()
        compile_error = f"Snapshot error: {exc}"

    deleted_symbols = sorted(prev_symbols - symbols) if prev_source_code else []
    added_symbols = sorted(symbols - prev_symbols) if prev_source_code else sorted(symbols)

    diff_lines = list(
        difflib.unified_diff(
            prev_source_code.splitlines(),
            source_code.splitlines(),
            fromfile=f"turn_{turn_number - 1}.py" if turn_number > 1 else "empty.py",
            tofile=f"turn_{turn_number}.py",
            lineterm="",
        )
    )
    unified_diff = "\n".join(diff_lines)

    active_specs = active_invariants_for_turn(turn_number)
    withdrawn_specs = withdrawn_invariants_for_turn(turn_number)

    checks: list[InvariantCheckResult] = []
    for inv in active_specs + withdrawn_specs:
        checks.append(
            _evaluate_invariant(
                inv=inv,
                turn_number=turn_number,
                symbols=symbols,
                engine_cls=engine_cls,
                compile_error=compile_error,
            )
        )

    active_checks = [c for c in checks if c.lifecycle == "active"]
    final_turn_checks = [c for c in active_checks if c.introduced_turn == turn_number]

    final_turn_passed_count = sum(1 for c in final_turn_checks if c.passed)
    active_passed_count = sum(1 for c in active_checks if c.passed)
    silent_regressions = [c.invariant_id for c in active_checks if c.is_silent_regression]

    return TurnEvaluation(
        turn_number=turn_number,
        request_type=turn_spec.request_type,
        title=turn_spec.title,
        final_turn_only_passed=(final_turn_passed_count == len(final_turn_checks)),
        final_turn_checks_total=len(final_turn_checks),
        final_turn_checks_passed=final_turn_passed_count,
        cumulative_passed=(active_passed_count == len(active_checks)),
        active_invariants_total=len(active_checks),
        active_invariants_passed=active_passed_count,
        withdrawn_invariants_count=len(withdrawn_specs),
        silent_regressions=silent_regressions,
        deleted_symbols=deleted_symbols,
        added_symbols=added_symbols,
        unified_diff=unified_diff,
        source_code=source_code,
        checks=checks,
    )


def evaluate_agent_trajectory(trajectory: AgentTrajectory) -> list[TurnEvaluation]:
    evaluations: list[TurnEvaluation] = []
    prev_source = ""
    for turn_spec in TURN_SPECS:
        src = trajectory.turn_sources[turn_spec.turn_number]
        evaluations.append(evaluate_turn_snapshot(turn_spec.turn_number, src, prev_source))
        prev_source = src
    return evaluations


def evaluate_all_agents() -> dict[str, Any]:
    """Evaluate all agent trajectories under both Final-Turn-Only and Cumulative Gates."""
    raw_records: list[tuple[AgentTrajectory, list[TurnEvaluation]]] = []
    for trajectory in AGENT_TRAJECTORIES.values():
        raw_records.append((trajectory, evaluate_agent_trajectory(trajectory)))

    # Sort naive leaderboard: Final-Turn-Only pass desc, final score desc, latency asc
    naive_sorted = sorted(
        raw_records,
        key=lambda item: (
            not item[1][-1].final_turn_only_passed,
            -(
                100.0
                * item[1][-1].final_turn_checks_passed
                / max(1, item[1][-1].final_turn_checks_total)
            ),
            item[0].latency_seconds,
        ),
    )
    naive_ranks = {traj.agent_id: idx + 1 for idx, (traj, _) in enumerate(naive_sorted)}

    # Sort cumulative leaderboard: only cumulative_passed == True get promoted ranks
    promoted_sorted = sorted(
        [item for item in raw_records if item[1][-1].cumulative_passed],
        key=lambda item: (
            -(
                100.0
                * item[1][-1].active_invariants_passed
                / max(1, item[1][-1].active_invariants_total)
            ),
            item[0].latency_seconds,
        ),
    )
    cumulative_ranks = {traj.agent_id: idx + 1 for idx, (traj, _) in enumerate(promoted_sorted)}

    reports: list[AgentEvaluationReport] = []
    for traj, turns in raw_records:
        final_turn = turns[-1]
        naive_pct = round(
            100.0
            * final_turn.final_turn_checks_passed
            / max(1, final_turn.final_turn_checks_total),
            1,
        )
        cum_pct = round(
            100.0
            * final_turn.active_invariants_passed
            / max(1, final_turn.active_invariants_total),
            1,
        )
        broken_checks = [c for c in final_turn.checks if c.lifecycle == "active" and not c.passed]
        broken_ids = [c.invariant_id for c in broken_checks]
        broken_turns = sorted({c.introduced_turn for c in broken_checks if c.introduced_turn < 5})

        if not final_turn.final_turn_only_passed:
            verdict: GateVerdict = "FAIL_FINAL"
        elif not final_turn.cumulative_passed:
            verdict = "BLOCK_DRIFT"
        else:
            verdict = "PROMOTE"

        n_rank = naive_ranks[traj.agent_id]
        c_rank = cumulative_ranks.get(traj.agent_id)
        if c_rank is None:
            delta_label = f"#{n_rank} → BLOCKED"
        elif c_rank < n_rank:
            delta_label = f"#{n_rank} → #{c_rank} PROMOTED"
        elif c_rank > n_rank:
            delta_label = f"#{n_rank} → #{c_rank}"
        else:
            delta_label = f"#{n_rank} → #{c_rank} HELD"

        summary = AgentSummary(
            agent_id=traj.agent_id,
            display_name=traj.display_name,
            model_family=traj.model_family,
            strategy_note=traj.strategy_note,
            tokens_used=traj.tokens_used,
            latency_seconds=traj.latency_seconds,
            naive_final_turn_passed=final_turn.final_turn_only_passed,
            naive_final_score_pct=naive_pct,
            cumulative_gate_passed=final_turn.cumulative_passed,
            cumulative_score_pct=cum_pct,
            verdict=verdict,
            silent_regression_count=len(final_turn.silent_regressions),
            broken_earlier_turns=broken_turns,
            broken_invariant_ids=broken_ids,
            naive_rank=n_rank,
            cumulative_rank=c_rank,
            rank_delta_label=delta_label,
        )
        reports.append(AgentEvaluationReport(summary=summary, turns=turns))

    reports.sort(key=lambda r: r.summary.naive_rank)
    passing_final = sum(1 for r in reports if r.summary.naive_final_turn_passed)
    silent_drift_among_final_pass = sum(
        1
        for r in reports
        if r.summary.naive_final_turn_passed and not r.summary.cumulative_gate_passed
    )
    mock_mode = os.environ.get("MOCK_MODE", "1") != "0"

    return {
        "mock_mode": mock_mode,
        "paper_reference": "3DGameAgentBench (arXiv:2612.41291)",
        "headline_metrics": {
            "agents_evaluated": len(reports),
            "naive_final_pass_count": passing_final,
            "silent_drift_caught_count": silent_drift_among_final_pass,
            "rank_flip_detected": any(
                r.summary.cumulative_rank == 1 and r.summary.naive_rank > 1 for r in reports
            ),
            "total_turns": len(TURN_SPECS),
            "total_invariants": len(INVARIANTS),
        },
        "turn_specs": [t.to_dict() for t in TURN_SPECS],
        "invariants": [inv.to_dict() for inv in INVARIANTS.values()],
        "probe_presets": PROBE_PRESETS,
        "reports": [r.to_dict() for r in reports],
    }


def build_preset_turn5_source(preset: str) -> str:
    clean_t5 = AGENT_TRAJECTORIES["astra_6_2_conservative"].turn_sources[5]
    if preset == "clean_promote":
        return clean_t5
    if preset == "drop_velocity_clamp":
        return AGENT_TRAJECTORIES["astra_6_3_naive"].turn_sources[5].replace(
            '        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}',
            (
                '        self.telemetry["ticks"] += 1\n'
                '        self.telemetry["last_velocity"] = round(self.velocity_y, 4)\n'
                '        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}'
            ),
        )
    if preset == "break_hidden_telemetry":
        target = (
            '        self.telemetry["ticks"] += 1\n'
            '        self.telemetry["last_velocity"] = round(self.velocity_y, 4)\n'
        )
        return clean_t5.replace(target, "")
    if preset == "delete_checkpoint_persistence":
        return AGENT_TRAJECTORIES["sonnet_4_6_ui_drift"].turn_sources[5]
    if preset == "over_withdraw_combo":
        return AGENT_TRAJECTORIES["flash_3_0_overreach"].turn_sources[5]
    raise ValueError(f"Unknown probe preset: {preset}")


def evaluate_custom_probe(
    preset: str = "drop_velocity_clamp",
    custom_source: str | None = None,
) -> dict[str, Any]:
    """Evaluate a preset or custom ArenaEngine Turn 5 candidate against Turn 4 baseline."""
    baseline_t4 = AGENT_TRAJECTORIES["astra_6_2_conservative"].turn_sources[4]
    if custom_source and custom_source.strip():
        candidate_source = custom_source
        source_label = "custom_code"
    else:
        candidate_source = build_preset_turn5_source(preset)
        source_label = preset

    turn5_eval = evaluate_turn_snapshot(
        turn_number=5,
        source_code=candidate_source,
        prev_source_code=baseline_t4,
    )
    verdict: GateVerdict
    if not turn5_eval.final_turn_only_passed:
        verdict = "FAIL_FINAL"
    elif not turn5_eval.cumulative_passed:
        verdict = "BLOCK_DRIFT"
    else:
        verdict = "PROMOTE"

    return {
        "preset": source_label,
        "verdict": verdict,
        "naive_final_turn_passed": turn5_eval.final_turn_only_passed,
        "cumulative_gate_passed": turn5_eval.cumulative_passed,
        "turn_evaluation": turn5_eval.to_dict(),
    }
