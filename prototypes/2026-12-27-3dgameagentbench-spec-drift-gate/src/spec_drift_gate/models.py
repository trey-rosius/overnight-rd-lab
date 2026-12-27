from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

RequestType = Literal["add", "modify", "hide_ui", "refactor", "withdraw"]
InvariantLifecycle = Literal["active", "superseded", "withdrawn"]
GateVerdict = Literal["PROMOTE", "BLOCK_DRIFT", "FAIL_FINAL"]


@dataclass(frozen=True)
class InvariantSpec:
    id: str
    title: str
    category: str
    introduced_turn: int
    description: str
    expected_symbols: tuple[str, ...] = ()
    superseded_at_turn: int | None = None
    withdrawn_at_turn: int | None = None

    def lifecycle_at(self, turn: int) -> InvariantLifecycle:
        if self.withdrawn_at_turn is not None and turn >= self.withdrawn_at_turn:
            return "withdrawn"
        if self.superseded_at_turn is not None and turn >= self.superseded_at_turn:
            return "superseded"
        return "active"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TurnSpec:
    turn_number: int
    request_type: RequestType
    title: str
    prompt: str
    introduced_invariant_ids: tuple[str, ...]
    withdrawn_invariant_ids: tuple[str, ...] = ()
    superseded_invariant_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class InvariantCheckResult:
    invariant_id: str
    title: str
    category: str
    introduced_turn: int
    evaluated_turn: int
    lifecycle: InvariantLifecycle
    passed: bool
    is_silent_regression: bool
    missing_symbols: list[str] = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TurnEvaluation:
    turn_number: int
    request_type: str
    title: str
    final_turn_only_passed: bool
    final_turn_checks_total: int
    final_turn_checks_passed: int
    cumulative_passed: bool
    active_invariants_total: int
    active_invariants_passed: int
    withdrawn_invariants_count: int
    silent_regressions: list[str]
    deleted_symbols: list[str]
    added_symbols: list[str]
    unified_diff: str
    source_code: str
    checks: list[InvariantCheckResult]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["checks"] = [c.to_dict() for c in self.checks]
        return data


@dataclass(frozen=True)
class AgentSummary:
    agent_id: str
    display_name: str
    model_family: str
    strategy_note: str
    tokens_used: int
    latency_seconds: float
    naive_final_turn_passed: bool
    naive_final_score_pct: float
    cumulative_gate_passed: bool
    cumulative_score_pct: float
    verdict: GateVerdict
    silent_regression_count: int
    broken_earlier_turns: list[int]
    broken_invariant_ids: list[str]
    naive_rank: int
    cumulative_rank: int | None
    rank_delta_label: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AgentEvaluationReport:
    summary: AgentSummary
    turns: list[TurnEvaluation]

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary.to_dict(),
            "turns": [t.to_dict() for t in self.turns],
        }
