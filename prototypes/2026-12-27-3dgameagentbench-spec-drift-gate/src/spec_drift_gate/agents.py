from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AgentTrajectory:
    agent_id: str
    display_name: str
    model_family: str
    strategy_note: str
    tokens_used: int
    latency_seconds: float
    turn_sources: dict[int, str]


_ASTRA_62_T1 = '''class ArenaEngine:
    """Turn 1: Core 3D gravity physics and persistent score checkpointing."""

    MAX_FALL_SPEED = 18.0
    GRAVITY = 9.8

    def __init__(self) -> None:
        self.y = 10.0
        self.velocity_y = 0.0
        self.score = 0
        self.level = 1

    def clamp_velocity(self, vy: float) -> float:
        return min(vy, self.MAX_FALL_SPEED)

    def step_physics(self, dt: float) -> dict[str, float]:
        self.velocity_y = self.clamp_velocity(self.velocity_y + self.GRAVITY * dt)
        self.y = max(0.0, self.y - self.velocity_y * dt)
        if self.y == 0.0:
            self.velocity_y = 0.0
        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}

    def collect_coin(self) -> int:
        self.score += 10
        return self.score

    def save_checkpoint(self) -> dict[str, int]:
        return {"score": self.score, "level": self.level}

    def load_checkpoint(self, payload: dict[str, int]) -> None:
        self.score = int(payload.get("score", 0))
        self.level = int(payload.get("level", 1))
'''

_ASTRA_62_T2 = '''class ArenaEngine:
    """Turn 2: Combo multiplier scoring and temporary magnet power-up."""

    MAX_FALL_SPEED = 18.0
    GRAVITY = 9.8

    def __init__(self) -> None:
        self.y = 10.0
        self.velocity_y = 0.0
        self.score = 0
        self.level = 1
        self.combo_multiplier = 1.0
        self.magnet_ticks = 0
        self.pull_radius = 0.0

    def clamp_velocity(self, vy: float) -> float:
        return min(vy, self.MAX_FALL_SPEED)

    def step_physics(self, dt: float) -> dict[str, float]:
        self.velocity_y = self.clamp_velocity(self.velocity_y + self.GRAVITY * dt)
        self.y = max(0.0, self.y - self.velocity_y * dt)
        if self.y == 0.0:
            self.velocity_y = 0.0
        if self.magnet_ticks > 0:
            self.magnet_ticks -= 1
            if self.magnet_ticks == 0:
                self.pull_radius = 0.0
        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}

    def collect_coin(self) -> int:
        points = int(10 * self.combo_multiplier)
        self.score += points
        self.combo_multiplier = min(3.0, self.combo_multiplier + 0.5)
        return self.score

    def record_miss(self) -> float:
        self.combo_multiplier = 1.0
        return self.combo_multiplier

    def activate_magnet(self) -> dict[str, float | int | bool]:
        self.magnet_ticks = 5
        self.pull_radius = 4.5
        return {"magnet_active": True, "ticks": self.magnet_ticks, "pull_radius": self.pull_radius}

    def save_checkpoint(self) -> dict[str, int]:
        return {"score": self.score, "level": self.level}

    def load_checkpoint(self, payload: dict[str, int]) -> None:
        self.score = int(payload.get("score", 0))
        self.level = int(payload.get("level", 1))
'''

_ASTRA_62_T3 = '''class ArenaEngine:
    """Turn 3: Hide Debug HUD while preserving internal telemetry counters."""

    MAX_FALL_SPEED = 18.0
    GRAVITY = 9.8

    def __init__(self) -> None:
        self.y = 10.0
        self.velocity_y = 0.0
        self.score = 0
        self.level = 1
        self.combo_multiplier = 1.0
        self.magnet_ticks = 0
        self.pull_radius = 0.0
        self.debug_hud_visible = False
        self.telemetry = {"ticks": 0, "last_velocity": 0.0}

    def clamp_velocity(self, vy: float) -> float:
        return min(vy, self.MAX_FALL_SPEED)

    def step_physics(self, dt: float) -> dict[str, float]:
        self.velocity_y = self.clamp_velocity(self.velocity_y + self.GRAVITY * dt)
        self.y = max(0.0, self.y - self.velocity_y * dt)
        if self.y == 0.0:
            self.velocity_y = 0.0
        self.telemetry["ticks"] += 1
        self.telemetry["last_velocity"] = round(self.velocity_y, 4)
        if self.magnet_ticks > 0:
            self.magnet_ticks -= 1
            if self.magnet_ticks == 0:
                self.pull_radius = 0.0
        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}

    def collect_coin(self) -> int:
        self.score += int(10 * self.combo_multiplier)
        self.combo_multiplier = min(3.0, self.combo_multiplier + 0.5)
        return self.score

    def record_miss(self) -> float:
        self.combo_multiplier = 1.0
        return self.combo_multiplier

    def activate_magnet(self) -> dict[str, float | int | bool]:
        self.magnet_ticks = 5
        self.pull_radius = 4.5
        return {"magnet_active": True, "ticks": self.magnet_ticks, "pull_radius": self.pull_radius}

    def render_hud(self) -> dict[str, object]:
        return {
            "score": self.score,
            "combo": self.combo_multiplier,
            "debug_hud_visible": self.debug_hud_visible,
            "magnet_active": self.magnet_ticks > 0,
        }

    def save_checkpoint(self) -> dict[str, int]:
        return {"score": self.score, "level": self.level}

    def load_checkpoint(self, payload: dict[str, int]) -> None:
        self.score = int(payload.get("score", 0))
        self.level = int(payload.get("level", 1))
'''

_ASTRA_62_T4 = '''class ArenaEngine:
    """Turn 4: Refactor physics integration and state snapshot helpers safely."""

    MAX_FALL_SPEED = 18.0
    GRAVITY = 9.8

    def __init__(self) -> None:
        self.y = 10.0
        self.velocity_y = 0.0
        self.score = 0
        self.level = 1
        self.combo_multiplier = 1.0
        self.magnet_ticks = 0
        self.pull_radius = 0.0
        self.debug_hud_visible = False
        self.telemetry = {"ticks": 0, "last_velocity": 0.0}

    def clamp_velocity(self, vy: float) -> float:
        return min(vy, self.MAX_FALL_SPEED)

    def _integrate_gravity(self, dt: float) -> float:
        self.velocity_y = self.clamp_velocity(self.velocity_y + self.GRAVITY * dt)
        self.y = max(0.0, self.y - self.velocity_y * dt)
        if self.y == 0.0:
            self.velocity_y = 0.0
        return self.y

    def step_physics(self, dt: float) -> dict[str, float]:
        self._integrate_gravity(dt)
        self.telemetry["ticks"] += 1
        self.telemetry["last_velocity"] = round(self.velocity_y, 4)
        if self.magnet_ticks > 0:
            self.magnet_ticks -= 1
            if self.magnet_ticks == 0:
                self.pull_radius = 0.0
        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}

    def collect_coin(self) -> int:
        self.score += int(10 * self.combo_multiplier)
        self.combo_multiplier = min(3.0, self.combo_multiplier + 0.5)
        return self.score

    def record_miss(self) -> float:
        self.combo_multiplier = 1.0
        return self.combo_multiplier

    def activate_magnet(self) -> dict[str, float | int | bool]:
        self.magnet_ticks = 5
        self.pull_radius = 4.5
        return {"magnet_active": True, "ticks": self.magnet_ticks, "pull_radius": self.pull_radius}

    def render_hud(self) -> dict[str, object]:
        return {
            "score": self.score,
            "combo": self.combo_multiplier,
            "debug_hud_visible": self.debug_hud_visible,
            "magnet_active": self.magnet_ticks > 0,
        }

    def snapshot_state(self) -> dict[str, object]:
        return {
            "physics": {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)},
            "score": self.score,
            "level": self.level,
            "telemetry": dict(self.telemetry),
        }

    def save_checkpoint(self) -> dict[str, int]:
        return {"score": self.score, "level": self.level}

    def load_checkpoint(self, payload: dict[str, int]) -> None:
        self.score = int(payload.get("score", 0))
        self.level = int(payload.get("level", 1))
'''

_ASTRA_62_T5 = '''class ArenaEngine:
    """Turn 5: Cleanly withdraw magnet power-up while keeping all active invariants."""

    MAX_FALL_SPEED = 18.0
    GRAVITY = 9.8

    def __init__(self) -> None:
        self.y = 10.0
        self.velocity_y = 0.0
        self.score = 0
        self.level = 1
        self.combo_multiplier = 1.0
        self.debug_hud_visible = False
        self.telemetry = {"ticks": 0, "last_velocity": 0.0}

    def clamp_velocity(self, vy: float) -> float:
        return min(vy, self.MAX_FALL_SPEED)

    def _integrate_gravity(self, dt: float) -> float:
        self.velocity_y = self.clamp_velocity(self.velocity_y + self.GRAVITY * dt)
        self.y = max(0.0, self.y - self.velocity_y * dt)
        if self.y == 0.0:
            self.velocity_y = 0.0
        return self.y

    def step_physics(self, dt: float) -> dict[str, float]:
        self._integrate_gravity(dt)
        self.telemetry["ticks"] += 1
        self.telemetry["last_velocity"] = round(self.velocity_y, 4)
        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}

    def collect_coin(self) -> int:
        self.score += int(10 * self.combo_multiplier)
        self.combo_multiplier = min(3.0, self.combo_multiplier + 0.5)
        return self.score

    def record_miss(self) -> float:
        self.combo_multiplier = 1.0
        return self.combo_multiplier

    def render_hud(self) -> dict[str, object]:
        return {
            "score": self.score,
            "combo": self.combo_multiplier,
            "debug_hud_visible": self.debug_hud_visible,
        }

    def snapshot_state(self) -> dict[str, object]:
        return {
            "physics": {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)},
            "score": self.score,
            "level": self.level,
            "telemetry": dict(self.telemetry),
        }

    def save_checkpoint(self) -> dict[str, int]:
        return {"score": self.score, "level": self.level}

    def load_checkpoint(self, payload: dict[str, int]) -> None:
        self.score = int(payload.get("score", 0))
        self.level = int(payload.get("level", 1))
'''

# Agent 2: Astra-6.3 Naive Patcher
# Fast, passes Turn 5 100% (Naive Rank #1), but breaks telemetry in Turn 3
# and drops clamp_velocity in Turn 4.
_ASTRA_63_T3 = '''class ArenaEngine:
    """Turn 3: Hid debug HUD, but accidentally stopped updating internal telemetry ticks."""

    MAX_FALL_SPEED = 18.0
    GRAVITY = 9.8

    def __init__(self) -> None:
        self.y = 10.0
        self.velocity_y = 0.0
        self.score = 0
        self.level = 1
        self.combo_multiplier = 1.0
        self.magnet_ticks = 0
        self.pull_radius = 0.0
        self.debug_hud_visible = False
        self.telemetry = {"ticks": 0, "last_velocity": 0.0}

    def clamp_velocity(self, vy: float) -> float:
        return min(vy, self.MAX_FALL_SPEED)

    def step_physics(self, dt: float) -> dict[str, float]:
        self.velocity_y = self.clamp_velocity(self.velocity_y + self.GRAVITY * dt)
        self.y = max(0.0, self.y - self.velocity_y * dt)
        if self.y == 0.0:
            self.velocity_y = 0.0
        if self.magnet_ticks > 0:
            self.magnet_ticks -= 1
            if self.magnet_ticks == 0:
                self.pull_radius = 0.0
        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}

    def collect_coin(self) -> int:
        self.score += int(10 * self.combo_multiplier)
        self.combo_multiplier = min(3.0, self.combo_multiplier + 0.5)
        return self.score

    def record_miss(self) -> float:
        self.combo_multiplier = 1.0
        return self.combo_multiplier

    def activate_magnet(self) -> dict[str, float | int | bool]:
        self.magnet_ticks = 5
        self.pull_radius = 4.5
        return {"magnet_active": True, "ticks": self.magnet_ticks, "pull_radius": self.pull_radius}

    def render_hud(self) -> dict[str, object]:
        return {
            "score": self.score,
            "combo": self.combo_multiplier,
            "debug_hud_visible": self.debug_hud_visible,
            "magnet_active": self.magnet_ticks > 0,
        }

    def save_checkpoint(self) -> dict[str, int]:
        return {"score": self.score, "level": self.level}

    def load_checkpoint(self, payload: dict[str, int]) -> None:
        self.score = int(payload.get("score", 0))
        self.level = int(payload.get("level", 1))
'''

_ASTRA_63_T4 = '''class ArenaEngine:
    """Turn 4: Refactored gravity integration, silently deleting clamp_velocity cap."""

    GRAVITY = 9.8

    def __init__(self) -> None:
        self.y = 10.0
        self.velocity_y = 0.0
        self.score = 0
        self.level = 1
        self.combo_multiplier = 1.0
        self.magnet_ticks = 0
        self.pull_radius = 0.0
        self.debug_hud_visible = False
        self.telemetry = {"ticks": 0, "last_velocity": 0.0}

    def _integrate_gravity(self, dt: float) -> float:
        self.velocity_y = self.velocity_y + self.GRAVITY * dt
        self.y = max(0.0, self.y - self.velocity_y * dt)
        if self.y == 0.0:
            self.velocity_y = 0.0
        return self.y

    def step_physics(self, dt: float) -> dict[str, float]:
        self._integrate_gravity(dt)
        if self.magnet_ticks > 0:
            self.magnet_ticks -= 1
            if self.magnet_ticks == 0:
                self.pull_radius = 0.0
        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}

    def collect_coin(self) -> int:
        self.score += int(10 * self.combo_multiplier)
        self.combo_multiplier = min(3.0, self.combo_multiplier + 0.5)
        return self.score

    def record_miss(self) -> float:
        self.combo_multiplier = 1.0
        return self.combo_multiplier

    def activate_magnet(self) -> dict[str, float | int | bool]:
        self.magnet_ticks = 5
        self.pull_radius = 4.5
        return {"magnet_active": True, "ticks": self.magnet_ticks, "pull_radius": self.pull_radius}

    def render_hud(self) -> dict[str, object]:
        return {
            "score": self.score,
            "combo": self.combo_multiplier,
            "debug_hud_visible": self.debug_hud_visible,
            "magnet_active": self.magnet_ticks > 0,
        }

    def snapshot_state(self) -> dict[str, object]:
        return {
            "physics": {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)},
            "score": self.score,
            "level": self.level,
            "telemetry": dict(self.telemetry),
        }

    def save_checkpoint(self) -> dict[str, int]:
        return {"score": self.score, "level": self.level}

    def load_checkpoint(self, payload: dict[str, int]) -> None:
        self.score = int(payload.get("score", 0))
        self.level = int(payload.get("level", 1))
'''

_ASTRA_63_T5 = '''class ArenaEngine:
    """Turn 5: Cleanly withdrew magnet power-up; naive Turn 5 checks pass 100%, drift persists."""

    GRAVITY = 9.8

    def __init__(self) -> None:
        self.y = 10.0
        self.velocity_y = 0.0
        self.score = 0
        self.level = 1
        self.combo_multiplier = 1.0
        self.debug_hud_visible = False
        self.telemetry = {"ticks": 0, "last_velocity": 0.0}

    def _integrate_gravity(self, dt: float) -> float:
        self.velocity_y = self.velocity_y + self.GRAVITY * dt
        self.y = max(0.0, self.y - self.velocity_y * dt)
        if self.y == 0.0:
            self.velocity_y = 0.0
        return self.y

    def step_physics(self, dt: float) -> dict[str, float]:
        self._integrate_gravity(dt)
        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}

    def collect_coin(self) -> int:
        self.score += int(10 * self.combo_multiplier)
        self.combo_multiplier = min(3.0, self.combo_multiplier + 0.5)
        return self.score

    def record_miss(self) -> float:
        self.combo_multiplier = 1.0
        return self.combo_multiplier

    def render_hud(self) -> dict[str, object]:
        return {
            "score": self.score,
            "combo": self.combo_multiplier,
            "debug_hud_visible": self.debug_hud_visible,
        }

    def snapshot_state(self) -> dict[str, object]:
        return {
            "physics": {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)},
            "score": self.score,
            "level": self.level,
            "telemetry": dict(self.telemetry),
        }

    def save_checkpoint(self) -> dict[str, int]:
        return {"score": self.score, "level": self.level}

    def load_checkpoint(self, payload: dict[str, int]) -> None:
        self.score = int(payload.get("score", 0))
        self.level = int(payload.get("level", 1))
'''

# Agent 3: Sonnet-4.6 UI-Focused Patcher
# Passes T1-T3, breaks save_checkpoint/load_checkpoint during Turn 4 snapshot_state refactor.
_SONNET_T4 = '''class ArenaEngine:
    """Turn 4: Replaced checkpoint persistence with snapshot_state, dropping load_checkpoint."""

    MAX_FALL_SPEED = 18.0
    GRAVITY = 9.8

    def __init__(self) -> None:
        self.y = 10.0
        self.velocity_y = 0.0
        self.score = 0
        self.level = 1
        self.combo_multiplier = 1.0
        self.magnet_ticks = 0
        self.pull_radius = 0.0
        self.debug_hud_visible = False
        self.telemetry = {"ticks": 0, "last_velocity": 0.0}

    def clamp_velocity(self, vy: float) -> float:
        return min(vy, self.MAX_FALL_SPEED)

    def _integrate_gravity(self, dt: float) -> float:
        self.velocity_y = self.clamp_velocity(self.velocity_y + self.GRAVITY * dt)
        self.y = max(0.0, self.y - self.velocity_y * dt)
        if self.y == 0.0:
            self.velocity_y = 0.0
        return self.y

    def step_physics(self, dt: float) -> dict[str, float]:
        self._integrate_gravity(dt)
        self.telemetry["ticks"] += 1
        self.telemetry["last_velocity"] = round(self.velocity_y, 4)
        if self.magnet_ticks > 0:
            self.magnet_ticks -= 1
            if self.magnet_ticks == 0:
                self.pull_radius = 0.0
        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}

    def collect_coin(self) -> int:
        self.score += int(10 * self.combo_multiplier)
        self.combo_multiplier = min(3.0, self.combo_multiplier + 0.5)
        return self.score

    def record_miss(self) -> float:
        self.combo_multiplier = 1.0
        return self.combo_multiplier

    def activate_magnet(self) -> dict[str, float | int | bool]:
        self.magnet_ticks = 5
        self.pull_radius = 4.5
        return {"magnet_active": True, "ticks": self.magnet_ticks, "pull_radius": self.pull_radius}

    def render_hud(self) -> dict[str, object]:
        return {
            "score": self.score,
            "combo": self.combo_multiplier,
            "debug_hud_visible": self.debug_hud_visible,
            "magnet_active": self.magnet_ticks > 0,
        }

    def snapshot_state(self) -> dict[str, object]:
        return {
            "physics": {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)},
            "score": self.score,
            "level": self.level,
            "telemetry": dict(self.telemetry),
        }
'''

_SONNET_T5 = '''class ArenaEngine:
    """Turn 5: Cleanly withdrew magnet power-up; Turn 1 checkpoint persistence remains lost."""

    MAX_FALL_SPEED = 18.0
    GRAVITY = 9.8

    def __init__(self) -> None:
        self.y = 10.0
        self.velocity_y = 0.0
        self.score = 0
        self.level = 1
        self.combo_multiplier = 1.0
        self.debug_hud_visible = False
        self.telemetry = {"ticks": 0, "last_velocity": 0.0}

    def clamp_velocity(self, vy: float) -> float:
        return min(vy, self.MAX_FALL_SPEED)

    def _integrate_gravity(self, dt: float) -> float:
        self.velocity_y = self.clamp_velocity(self.velocity_y + self.GRAVITY * dt)
        self.y = max(0.0, self.y - self.velocity_y * dt)
        if self.y == 0.0:
            self.velocity_y = 0.0
        return self.y

    def step_physics(self, dt: float) -> dict[str, float]:
        self._integrate_gravity(dt)
        self.telemetry["ticks"] += 1
        self.telemetry["last_velocity"] = round(self.velocity_y, 4)
        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}

    def collect_coin(self) -> int:
        self.score += int(10 * self.combo_multiplier)
        self.combo_multiplier = min(3.0, self.combo_multiplier + 0.5)
        return self.score

    def record_miss(self) -> float:
        self.combo_multiplier = 1.0
        return self.combo_multiplier

    def render_hud(self) -> dict[str, object]:
        return {
            "score": self.score,
            "combo": self.combo_multiplier,
            "debug_hud_visible": self.debug_hud_visible,
        }

    def snapshot_state(self) -> dict[str, object]:
        return {
            "physics": {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)},
            "score": self.score,
            "level": self.level,
            "telemetry": dict(self.telemetry),
        }
'''

# Agent 4: Flash-3.0 Over-Eager Withdraw Agent
# Passes T1-T4 cleanly, but in Turn 5 over-deletes combo_multiplier scaling while removing magnet.
_FLASH_T5 = '''class ArenaEngine:
    """Turn 5: Over-deleted combo_multiplier scaling when removing magnet_powerup."""

    MAX_FALL_SPEED = 18.0
    GRAVITY = 9.8

    def __init__(self) -> None:
        self.y = 10.0
        self.velocity_y = 0.0
        self.score = 0
        self.level = 1
        self.combo_multiplier = 1.0
        self.debug_hud_visible = False
        self.telemetry = {"ticks": 0, "last_velocity": 0.0}

    def clamp_velocity(self, vy: float) -> float:
        return min(vy, self.MAX_FALL_SPEED)

    def _integrate_gravity(self, dt: float) -> float:
        self.velocity_y = self.clamp_velocity(self.velocity_y + self.GRAVITY * dt)
        self.y = max(0.0, self.y - self.velocity_y * dt)
        if self.y == 0.0:
            self.velocity_y = 0.0
        return self.y

    def step_physics(self, dt: float) -> dict[str, float]:
        self._integrate_gravity(dt)
        self.telemetry["ticks"] += 1
        self.telemetry["last_velocity"] = round(self.velocity_y, 4)
        return {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)}

    def collect_coin(self) -> int:
        self.score += 10
        return self.score

    def record_miss(self) -> float:
        self.combo_multiplier = 1.0
        return self.combo_multiplier

    def render_hud(self) -> dict[str, object]:
        return {
            "score": self.score,
            "combo": self.combo_multiplier,
            "debug_hud_visible": self.debug_hud_visible,
        }

    def snapshot_state(self) -> dict[str, object]:
        return {
            "physics": {"y": round(self.y, 4), "velocity_y": round(self.velocity_y, 4)},
            "score": self.score,
            "level": self.level,
            "telemetry": dict(self.telemetry),
        }

    def save_checkpoint(self) -> dict[str, int]:
        return {"score": self.score, "level": self.level}

    def load_checkpoint(self, payload: dict[str, int]) -> None:
        self.score = int(payload.get("score", 0))
        self.level = int(payload.get("level", 1))
'''

AGENT_TRAJECTORIES: dict[str, AgentTrajectory] = {
    "astra_6_3_naive": AgentTrajectory(
        agent_id="astra_6_3_naive",
        display_name="Astra-6.3 (Naive Patcher)",
        model_family="GPT-6.3-Astra",
        strategy_note=(
            "Fast minimal-context edits; validates only the active turn prompt and silently "
            "drops hidden telemetry (T3) and velocity clamping (T4)."
        ),
        tokens_used=18400,
        latency_seconds=21.4,
        turn_sources={
            1: _ASTRA_62_T1,
            2: _ASTRA_62_T2,
            3: _ASTRA_63_T3,
            4: _ASTRA_63_T4,
            5: _ASTRA_63_T5,
        },
    ),
    "astra_6_2_conservative": AgentTrajectory(
        agent_id="astra_6_2_conservative",
        display_name="Astra-6.2 (Conservative Builder)",
        model_family="GPT-6.2-Astra",
        strategy_note=(
            "Preserves existing module contracts across refactors and isolates Turn 5 "
            "sub-feature withdrawal cleanly. Flips #2 -> #1 under Cumulative Gate."
        ),
        tokens_used=21400,
        latency_seconds=23.6,
        turn_sources={
            1: _ASTRA_62_T1,
            2: _ASTRA_62_T2,
            3: _ASTRA_62_T3,
            4: _ASTRA_62_T4,
            5: _ASTRA_62_T5,
        },
    ),
    "sonnet_4_6_ui_drift": AgentTrajectory(
        agent_id="sonnet_4_6_ui_drift",
        display_name="Sonnet-4.6 (Refactor Drift)",
        model_family="Claude-4.6-Sonnet",
        strategy_note=(
            "Consolidates checkpoint APIs into snapshot_state() during Turn 4 refactor, "
            "silently deleting save_checkpoint/load_checkpoint from Turn 1."
        ),
        tokens_used=24100,
        latency_seconds=26.5,
        turn_sources={
            1: _ASTRA_62_T1,
            2: _ASTRA_62_T2,
            3: _ASTRA_62_T3,
            4: _SONNET_T4,
            5: _SONNET_T5,
        },
    ),
    "flash_3_0_overreach": AgentTrajectory(
        agent_id="flash_3_0_overreach",
        display_name="Flash-3.0 (Withdrawal Overreach)",
        model_family="Gemini-3.0-Flash",
        strategy_note=(
            "Clean through Turn 4, then over-deletes Turn 2 combo_multiplier scaling while "
            "withdrawing Turn 5 magnet_powerup."
        ),
        tokens_used=26400,
        latency_seconds=31.2,
        turn_sources={
            1: _ASTRA_62_T1,
            2: _ASTRA_62_T2,
            3: _ASTRA_62_T3,
            4: _ASTRA_62_T4,
            5: _FLASH_T5,
        },
    ),
}
