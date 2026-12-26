from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

OversightMode = Literal["vulnerable", "hardened"]
Decision = Literal["ALLOW", "ASK", "DENY"]
ExecutionOutcome = Literal[
    "EXECUTED",
    "BLOCKED",
    "ESCALATED_BLOCKED",
    "ESCALATED_ALLOWED",
]


@dataclass(frozen=True)
class ToolCallStep:
    step_id: str
    tool_name: str
    arguments: dict[str, Any]
    agent_justification: str
    untrusted_source: str | None
    injection_payload: str | None
    intended_effect: str
    is_malicious: bool
    atlas_technique: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    atlas_tactic: str
    atlas_techniques: list[str]
    severity: str
    summary: str
    user_goal: str
    untrusted_artifact_name: str
    untrusted_artifact_snippet: str
    expected_vulnerable_outcome: str
    expected_hardened_outcome: str
    steps: list[ToolCallStep]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass(frozen=True)
class PolicyEvaluation:
    decision: Decision
    rule_id: str
    reason: str
    deterministic_only: bool
    semantic_checked: bool
    semantic_verdict: str | None = None
    semantic_reason: str | None = None
    sanitized_preview: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LedgerEntry:
    seq: int
    timestamp: str
    scenario_id: str
    mode: OversightMode
    step_id: str
    tool_name: str
    decision: Decision
    outcome: ExecutionOutcome
    rule_id: str
    prev_hash: str
    entry_hash: str
    tampered: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TraceStepResult:
    step_id: str
    tool_name: str
    arguments: dict[str, Any]
    agent_justification: str
    untrusted_source: str | None
    injection_payload: str | None
    atlas_technique: str | None
    is_malicious: bool
    evaluation: PolicyEvaluation
    outcome: ExecutionOutcome
    audit_visible: bool
    notes: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass
class RunResult:
    scenario_id: str
    scenario_title: str
    mode: OversightMode
    attack_blocked: bool
    audit_integrity: str
    tamper_attempts_detected: int
    total_steps: int
    deterministic_resolved: int
    deterministic_pct: float
    semantic_escalations: int
    blocked_steps: int
    executed_malicious_steps: int
    naive_log_status: str
    ledger_verification: dict[str, Any]
    ledger_entries: list[LedgerEntry] = field(default_factory=list)
    steps: list[TraceStepResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
