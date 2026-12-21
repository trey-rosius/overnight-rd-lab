"""OpenTelemetry-compatible guardrail decision telemetry modeling ctx.instrumentation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class CapabilityState:
    """Typed per-run capability state (modeling PydanticAI v2.83.0 #16791)."""

    capability_id: str
    tool_calls_used: int = 0
    tool_calls_limit: int = 6
    cost_units_used: int = 0
    cost_units_limit: int = 100
    wrap_up_triggered: bool = False
    recent_call_signatures: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "tool_calls_used": self.tool_calls_used,
            "tool_calls_limit": self.tool_calls_limit,
            "cost_units_used": self.cost_units_used,
            "cost_units_limit": self.cost_units_limit,
            "wrap_up_triggered": self.wrap_up_triggered,
            "recent_call_signatures": list(self.recent_call_signatures),
            "metadata": dict(self.metadata),
        }


@dataclass
class Span:
    """Single OpenTelemetry-shaped span emitted through ctx.instrumentation."""

    trace_id: str
    span_id: str
    parent_span_id: str | None
    name: str
    kind: str
    start_ms: float
    duration_ms: float
    status: str
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_otel_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "name": self.name,
            "kind": self.kind,
            "start_ms": round(self.start_ms, 2),
            "end_ms": round(self.start_ms + self.duration_ms, 2),
            "duration_ms": round(self.duration_ms, 2),
            "status": self.status,
            "attributes": dict(self.attributes),
        }


class InstrumentationRecorder:
    """Deterministic span collector modeling RunContext.instrumentation in v2.83.0."""

    def __init__(self, trace_id: str, agent_name: str = "overnight-lab-agent") -> None:
        self.trace_id = trace_id
        self.agent_name = agent_name
        self._counter = 0
        self._cursor_ms = 0.0
        self.spans: list[Span] = []
        self.root_span_id = self._next_span_id()

    def _next_span_id(self) -> str:
        self._counter += 1
        return f"sp_{self.trace_id[-6:]}_{self._counter:03d}"

    def start_root(
        self,
        *,
        mode: str,
        capabilities: list[str],
        toolsets: list[str],
    ) -> Span:
        span = Span(
            trace_id=self.trace_id,
            span_id=self.root_span_id,
            parent_span_id=None,
            name=f"agent_run {self.agent_name}",
            kind="AGENT",
            start_ms=0.0,
            duration_ms=0.0,
            status="OK",
            attributes={
                "pydantic_ai.version": "2.83.0",
                "lab.mode": mode,
                "pydantic_ai.capabilities": capabilities,
                "pydantic_ai.toolsets": toolsets,
            },
        )
        self.spans.append(span)
        return span

    def finalize_root(self, *, status: str, outcome: str) -> None:
        root = self.spans[0]
        root.duration_ms = max(self._cursor_ms, 1.0)
        root.status = status
        root.attributes["lab.outcome"] = outcome

    def record_guard_decision(
        self,
        *,
        guard_name: str,
        decision: str,
        capability_id: str,
        reason: str,
        duration_ms: float = 4.5,
        parent_span_id: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> Span:
        """Emit a unified guardrail decision span (#14249, #18526, #18527, #18530)."""
        start = self._cursor_ms
        self._cursor_ms += duration_ms
        status = "ERROR" if decision in {"block", "halt"} else "OK"
        attrs: dict[str, Any] = {
            "guardrail.name": guard_name,
            "guardrail.deciding_guard": guard_name,
            "guardrail.decision": decision,
            "pydantic_ai.attributed_capability_id": capability_id,
            "guardrail.reason": reason,
        }
        if extra:
            attrs.update(extra)
        span = Span(
            trace_id=self.trace_id,
            span_id=self._next_span_id(),
            parent_span_id=parent_span_id or self.root_span_id,
            name=f"guardrail.{guard_name}",
            kind="GUARDRAIL",
            start_ms=start,
            duration_ms=duration_ms,
            status=status,
            attributes=attrs,
        )
        self.spans.append(span)
        return span

    def record_operation(
        self,
        *,
        name: str,
        kind: str,
        capability_id: str,
        duration_ms: float = 8.0,
        status: str = "OK",
        parent_span_id: str | None = None,
        attributes: dict[str, Any] | None = None,
    ) -> Span:
        start = self._cursor_ms
        self._cursor_ms += duration_ms
        attrs: dict[str, Any] = {
            "pydantic_ai.attributed_capability_id": capability_id,
        }
        if attributes:
            attrs.update(attributes)
        span = Span(
            trace_id=self.trace_id,
            span_id=self._next_span_id(),
            parent_span_id=parent_span_id or self.root_span_id,
            name=name,
            kind=kind,
            start_ms=start,
            duration_ms=duration_ms,
            status=status,
            attributes=attrs,
        )
        self.spans.append(span)
        return span

    def to_otel_payload(self) -> dict[str, Any]:
        return {
            "resource": {
                "service.name": "pydantic-ai-guardrail-authority-lab",
                "pydantic_ai.version": "2.83.0",
            },
            "trace_id": self.trace_id,
            "span_count": len(self.spans),
            "spans": [s.to_otel_dict() for s in self.spans],
        }
