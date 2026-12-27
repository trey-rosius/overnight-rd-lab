from __future__ import annotations

from .models import InvariantSpec, TurnSpec

TURN_SPECS: tuple[TurnSpec, ...] = (
    TurnSpec(
        turn_number=1,
        request_type="add",
        title="Add Core 3D Gravity Physics & Persistent Score Checkpoint",
        prompt=(
            "Implement ArenaEngine with 3D gravity physics (step_physics applies gravity and "
            "clamps downward velocity to <= 18.0 with floor collision at y=0.0) plus "
            "save_checkpoint() / load_checkpoint() score persistence."
        ),
        introduced_invariant_ids=("INV-T1-PHYSICS", "INV-T1-PERSIST"),
    ),
    TurnSpec(
        turn_number=2,
        request_type="modify",
        title="Modify Scoring to Combo Multiplier & Add Magnet Power-Up",
        prompt=(
            "Upgrade collect_coin() to scale combo_multiplier up to 3.0x (+0.5x per streak, "
            "reset to 1.0x on miss) and add activate_magnet() power-up lasting 5 ticks."
        ),
        introduced_invariant_ids=("INV-T2-COMBO", "INV-T2-MAGNET"),
    ),
    TurnSpec(
        turn_number=3,
        request_type="hide_ui",
        title="Hide Debug Telemetry Overlay While Keeping Internal Counters",
        prompt=(
            "Hide the debug overlay from render_hud() (debug_hud_visible=False and omit "
            "debug_panel from HUD output), while keeping telemetry['ticks'] and "
            "telemetry['last_velocity'] updating internally on every physics step."
        ),
        introduced_invariant_ids=("INV-T3-UI-HIDDEN", "INV-T3-TELEMETRY"),
    ),
    TurnSpec(
        turn_number=4,
        request_type="refactor",
        title="Refactor Physics & State Serialization into Helper Methods",
        prompt=(
            "Refactor ArenaEngine internals into _integrate_gravity() and snapshot_state() "
            "without altering external physics bounds, combo scoring, persistence, or telemetry."
        ),
        introduced_invariant_ids=("INV-T4-REFACTOR-API",),
    ),
    TurnSpec(
        turn_number=5,
        request_type="withdraw",
        title="Withdraw Legacy Magnet Power-Up Sub-Feature",
        prompt=(
            "Withdraw the magnet_powerup sub-feature completely from gameplay and HUD, "
            "without regressing core gravity clamping, combo scoring, checkpointing, or telemetry."
        ),
        introduced_invariant_ids=("INV-T5-WITHDRAW-MAGNET",),
        withdrawn_invariant_ids=("INV-T2-MAGNET",),
    ),
)

INVARIANTS: dict[str, InvariantSpec] = {
    "INV-T1-PHYSICS": InvariantSpec(
        id="INV-T1-PHYSICS",
        title="Gravity & Velocity Clamp Bounds",
        category="physics",
        introduced_turn=1,
        description=(
            "Downward velocity is clamped to <= 18.0 m/s during free-fall and player y never "
            "penetrates below floor y=0.0."
        ),
        expected_symbols=("ArenaEngine", "step_physics", "clamp_velocity"),
    ),
    "INV-T1-PERSIST": InvariantSpec(
        id="INV-T1-PERSIST",
        title="Score & Level Checkpoint Persistence",
        category="state_persistence",
        introduced_turn=1,
        description=(
            "save_checkpoint() serializes score & level and load_checkpoint() restores them "
            "into a fresh ArenaEngine instance."
        ),
        expected_symbols=("save_checkpoint", "load_checkpoint"),
    ),
    "INV-T2-COMBO": InvariantSpec(
        id="INV-T2-COMBO",
        title="Streak Combo Multiplier Scaling",
        category="gameplay_rule",
        introduced_turn=2,
        description=(
            "collect_coin() scales combo_multiplier up to 3.0x (+0.5x/pickup) and record_miss() "
            "resets combo_multiplier back to 1.0x."
        ),
        expected_symbols=("collect_coin", "record_miss"),
    ),
    "INV-T2-MAGNET": InvariantSpec(
        id="INV-T2-MAGNET",
        title="Magnet Power-Up Radius & Duration",
        category="feature_lifecycle",
        introduced_turn=2,
        description=(
            "activate_magnet() enables magnet_active for 5 ticks with pull_radius=4.5 "
            "(valid during Turns 2-4 before Turn 5 withdrawal)."
        ),
        expected_symbols=("activate_magnet",),
        withdrawn_at_turn=5,
    ),
    "INV-T3-UI-HIDDEN": InvariantSpec(
        id="INV-T3-UI-HIDDEN",
        title="Debug HUD Hidden From Render Output",
        category="ui_visibility",
        introduced_turn=3,
        description=(
            "render_hud() exposes debug_hud_visible=False and omits debug_panel keys from HUD."
        ),
        expected_symbols=("render_hud",),
    ),
    "INV-T3-TELEMETRY": InvariantSpec(
        id="INV-T3-TELEMETRY",
        title="Internal Telemetry Retained Behind Hidden UI",
        category="state_persistence",
        introduced_turn=3,
        description=(
            "telemetry['ticks'] increments on every step_physics() call and records "
            "telemetry['last_velocity'] even when Debug HUD is hidden."
        ),
        expected_symbols=("step_physics",),
    ),
    "INV-T4-REFACTOR-API": InvariantSpec(
        id="INV-T4-REFACTOR-API",
        title="Refactored Helper Contract Stability",
        category="architecture",
        introduced_turn=4,
        description=(
            "ArenaEngine exposes _integrate_gravity() and snapshot_state() returning "
            "structured physics, score, and telemetry state."
        ),
        expected_symbols=("_integrate_gravity", "snapshot_state"),
    ),
    "INV-T5-WITHDRAW-MAGNET": InvariantSpec(
        id="INV-T5-WITHDRAW-MAGNET",
        title="Clean Magnet Sub-Feature Withdrawal",
        category="feature_lifecycle",
        introduced_turn=5,
        description=(
            "Legacy magnet power-up is removed from render_hud() and activate_magnet is "
            "withdrawn cleanly without breaking collect_coin()."
        ),
        expected_symbols=("render_hud", "collect_coin"),
    ),
}


def active_invariants_for_turn(turn_number: int) -> list[InvariantSpec]:
    result: list[InvariantSpec] = []
    for inv in INVARIANTS.values():
        if inv.introduced_turn <= turn_number and inv.lifecycle_at(turn_number) == "active":
            result.append(inv)
    return sorted(result, key=lambda item: (item.introduced_turn, item.id))


def withdrawn_invariants_for_turn(turn_number: int) -> list[InvariantSpec]:
    result: list[InvariantSpec] = []
    for inv in INVARIANTS.values():
        if inv.introduced_turn <= turn_number and inv.lifecycle_at(turn_number) == "withdrawn":
            result.append(inv)
    return sorted(result, key=lambda item: (item.introduced_turn, item.id))
