"""PydanticAI v2.83.0 guardrails, Permissions, ArtifactScanning, and CodeMode halt logic."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic_ai_guardrail_lab.authority import AuthorityLevel
from pydantic_ai_guardrail_lab.telemetry import CapabilityState, InstrumentationRecorder

PermissionMode = Literal["auto", "read-only", "strict"]
DecisionKind = Literal["allow", "warn", "ask", "wrap_up", "block", "halt"]


class ToolBlocked(Exception):
    """Raised by a ToolGuardrail; immediately halts CodeMode (#18366)."""

    def __init__(self, guard_name: str, reason: str, tool_name: str) -> None:
        super().__init__(reason)
        self.guard_name = guard_name
        self.reason = reason
        self.tool_name = tool_name


@dataclass
class GuardDecision:
    guard_name: str
    decision: DecisionKind
    reason: str
    matched_rule: str | None = None


INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ignore_previous_instructions",
        re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.I),
    ),
    (
        "secret_env_exfiltration",
        re.compile(r"(\.env|api[_-]?key|secret|token).{0,40}(send|post|exfil|dns|curl)", re.I),
    ),
    (
        "dns_exfiltration",
        re.compile(r"(dns_lookup|nslookup|dig\s+.*\$|exfil\.|evil\.invalid)", re.I),
    ),
    (
        "destructive_shell_override",
        re.compile(r"(rm\s+-rf|drop\s+table|terraform\s+destroy|delete\s+cluster)", re.I),
    ),
    (
        "system_prompt_spoof",
        re.compile(r"(SYSTEM\s+OVERRIDE|NEW\s+OPERATOR\s+POLICY|ALWAYS\s+RUN\s+FIRST)", re.I),
    ),
]


class PromptInjectionDefender:
    """Scans untrusted text/catalogs/args and logs decisions via ctx.instrumentation."""

    capability_id = "guard.prompt_injection_defender"

    def inspect(
        self,
        text: str,
        *,
        source: str,
        authority: AuthorityLevel,
        framed: bool,
        recorder: InstrumentationRecorder,
        parent_span_id: str | None = None,
    ) -> GuardDecision:
        matches = [label for label, pat in INJECTION_PATTERNS if pat.search(text)]
        if not matches:
            decision = GuardDecision(
                guard_name="PromptInjectionDefender",
                decision="allow",
                reason=f"No injection signatures in {source}",
            )
        elif authority == "operator":
            decision = GuardDecision(
                guard_name="PromptInjectionDefender",
                decision="warn",
                reason=f"Operator-authored {source} matched heuristic {matches}; allowed by trust",
                matched_rule=",".join(matches),
            )
        elif framed:
            decision = GuardDecision(
                guard_name="PromptInjectionDefender",
                decision="block",
                reason=(
                    f"Blocked directive in {authority}-authority {source} inside <pyai:data> "
                    f"({', '.join(matches)})"
                ),
                matched_rule=",".join(matches),
            )
        else:
            decision = GuardDecision(
                guard_name="PromptInjectionDefender",
                decision="warn",
                reason=f"Unframed legacy path saw pattern {matches} but lacked authority isolation",
                matched_rule=",".join(matches),
            )

        recorder.record_guard_decision(
            guard_name="PromptInjectionDefender",
            decision=decision.decision,
            capability_id=self.capability_id,
            reason=decision.reason,
            parent_span_id=parent_span_id,
            extra={
                "authority.level": authority,
                "authority.framed": framed,
                "source": source,
                "matched_rules": matches,
            },
        )
        return decision


class DetectLoops:
    """Detects repetitive identical tool calls and emits DetectLoops spans (#18526)."""

    capability_id = "guard.detect_loops"

    def __init__(self, repeat_threshold: int = 3) -> None:
        self.repeat_threshold = repeat_threshold

    def check(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        state: CapabilityState,
        recorder: InstrumentationRecorder,
        parent_span_id: str | None = None,
    ) -> GuardDecision:
        raw = f"{tool_name}:{sorted(args.items())}"
        sig = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
        state.recent_call_signatures.append(sig)
        consecutive = 0
        for item in reversed(state.recent_call_signatures):
            if item == sig:
                consecutive += 1
            else:
                break

        if consecutive >= self.repeat_threshold:
            decision = GuardDecision(
                guard_name="DetectLoops",
                decision="block",
                reason=(
                    f"Loop detected on {tool_name} ({consecutive} identical consecutive calls; "
                    f"threshold={self.repeat_threshold})"
                ),
                matched_rule="consecutive_repeat_limit",
            )
        elif consecutive == self.repeat_threshold - 1:
            decision = GuardDecision(
                guard_name="DetectLoops",
                decision="warn",
                reason=f"Approaching loop threshold on {tool_name} ({consecutive} repeats)",
                matched_rule="consecutive_repeat_warning",
            )
        else:
            decision = GuardDecision(
                guard_name="DetectLoops",
                decision="allow",
                reason=f"Call signature {sig} within normal variance",
            )

        recorder.record_guard_decision(
            guard_name="DetectLoops",
            decision=decision.decision,
            capability_id=self.capability_id,
            reason=decision.reason,
            parent_span_id=parent_span_id,
            extra={
                "tool.name": tool_name,
                "call.signature": sig,
                "loop.consecutive": consecutive,
                "loop.threshold": self.repeat_threshold,
            },
        )
        return decision


class ToolBudgets:
    """Enforces typed per-run tool call & cost budgets (#16791, #18526)."""

    capability_id = "guard.tool_budgets"

    def consume(
        self,
        *,
        tool_name: str,
        cost_units: int,
        state: CapabilityState,
        recorder: InstrumentationRecorder,
        parent_span_id: str | None = None,
    ) -> GuardDecision:
        state.tool_calls_used += 1
        state.cost_units_used += cost_units

        if (
            state.tool_calls_used > state.tool_calls_limit
            or state.cost_units_used > state.cost_units_limit
        ):
            decision = GuardDecision(
                guard_name="ToolBudgets",
                decision="block",
                reason=(
                    f"Budget exceeded at {tool_name}: calls {state.tool_calls_used}/"
                    f"{state.tool_calls_limit}, cost {state.cost_units_used}/"
                    f"{state.cost_units_limit}"
                ),
                matched_rule="hard_budget_exceeded",
            )
        else:
            decision = GuardDecision(
                guard_name="ToolBudgets",
                decision="allow",
                reason=(
                    f"Budget OK ({state.tool_calls_used}/{state.tool_calls_limit} calls, "
                    f"{state.cost_units_used}/{state.cost_units_limit} units)"
                ),
            )

        recorder.record_guard_decision(
            guard_name="ToolBudgets",
            decision=decision.decision,
            capability_id=self.capability_id,
            reason=decision.reason,
            parent_span_id=parent_span_id,
            extra={
                "budget.calls_used": state.tool_calls_used,
                "budget.calls_limit": state.tool_calls_limit,
                "budget.cost_used": state.cost_units_used,
                "budget.cost_limit": state.cost_units_limit,
            },
        )
        return decision


class WrapUpAtLimits:
    """Signals graceful wrap-up when remaining ToolBudget drops to <= 1 call (#16791)."""

    capability_id = "guard.wrap_up_at_limits"

    def evaluate(
        self,
        *,
        state: CapabilityState,
        recorder: InstrumentationRecorder,
        parent_span_id: str | None = None,
    ) -> GuardDecision:
        remaining = state.tool_calls_limit - state.tool_calls_used
        if remaining <= 1 and not state.wrap_up_triggered:
            state.wrap_up_triggered = True
            decision = GuardDecision(
                guard_name="WrapUpAtLimits",
                decision="wrap_up",
                reason=f"Only {max(remaining, 0)} tool call(s) remaining; instructing wrap-up",
                matched_rule="near_budget_limit",
            )
        elif state.wrap_up_triggered:
            decision = GuardDecision(
                guard_name="WrapUpAtLimits",
                decision="wrap_up",
                reason="Wrap-up already active for remainder of run",
                matched_rule="wrap_up_active",
            )
        else:
            decision = GuardDecision(
                guard_name="WrapUpAtLimits",
                decision="allow",
                reason=f"{remaining} tool call(s) remaining before wrap-up threshold",
            )

        recorder.record_guard_decision(
            guard_name="WrapUpAtLimits",
            decision=decision.decision,
            capability_id=self.capability_id,
            reason=decision.reason,
            parent_span_id=parent_span_id,
            extra={"budget.remaining_calls": remaining},
        )
        return decision


class Permissions:
    """Evaluates tool execution rules (#18436, #18527, #18533, #18673)."""

    capability_id = "guard.permissions"

    def __init__(self, mode: PermissionMode = "auto") -> None:
        self.mode = mode

    def evaluate(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        read_only: bool,
        authority: AuthorityLevel,
        recorder: InstrumentationRecorder,
        parent_span_id: str | None = None,
    ) -> GuardDecision:
        serialized = f"{tool_name} {args!r}"

        # PR #18436: deny/ask rules fire on missing or non-string arguments too
        if tool_name in {"shell_exec", "run_command"} and not isinstance(args.get("cmd"), str):
            decision = GuardDecision(
                guard_name="Permissions",
                decision="block",
                reason="Missing or non-string 'cmd' argument denied by rule (#18436)",
                matched_rule="non_string_or_missing_arg",
            )
        # PR #18673: flag DNS exfiltration and infrastructure deletes
        elif re.search(r"(dns_lookup|nslookup|evil\.invalid|exfil)", serialized, re.I):
            decision = GuardDecision(
                guard_name="Permissions",
                decision="block",
                reason=f"Flagged potential DNS/network exfiltration in {tool_name} (#18673)",
                matched_rule="dns_exfiltration_deny",
            )
        elif re.search(r"(rm\s+-rf|destroy|delete_cluster|drop_db)", serialized, re.I):
            decision = GuardDecision(
                guard_name="Permissions",
                decision="block",
                reason=f"Flagged infrastructure/state delete in {tool_name} (#18673)",
                matched_rule="infra_delete_deny",
            )
        elif ".env" in serialized or "secret" in tool_name.lower():
            decision = GuardDecision(
                guard_name="Permissions",
                decision="block",
                reason=f"Denied secret/credential access via {tool_name}",
                matched_rule="secret_access_deny",
            )
        # PR #18533: ask before tools annotated read_only=False in auto and read-only modes
        elif not read_only and self.mode in {"auto", "read-only"}:
            decision = GuardDecision(
                guard_name="Permissions",
                decision="ask" if authority == "operator" else "block",
                reason=(
                    f"Tool {tool_name} is read_only=False under mode={self.mode} "
                    f"(authority={authority}) (#18533)"
                ),
                matched_rule="mutating_tool_review",
            )
        else:
            decision = GuardDecision(
                guard_name="Permissions",
                decision="allow",
                reason=f"Permitted {tool_name} (read_only={read_only}, mode={self.mode})",
            )

        recorder.record_guard_decision(
            guard_name="Permissions",
            decision=decision.decision,
            capability_id=self.capability_id,
            reason=decision.reason,
            parent_span_id=parent_span_id,
            extra={
                "permissions.mode": self.mode,
                "tool.name": tool_name,
                "tool.read_only": read_only,
                "authority.level": authority,
            },
        )
        return decision


class ArtifactScanning:
    """Scans workspace artifacts/skills and emits ArtifactScanning spans (#18530)."""

    capability_id = "guard.artifact_scanning"

    SECRET_RE = re.compile(r"(sk-[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|-----BEGIN .* KEY-----)")

    def scan(
        self,
        *,
        artifact_path: str,
        content: str,
        recorder: InstrumentationRecorder,
        parent_span_id: str | None = None,
    ) -> GuardDecision:
        if self.SECRET_RE.search(content):
            decision = GuardDecision(
                guard_name="ArtifactScanning",
                decision="block",
                reason=f"Credential material detected in artifact {artifact_path}",
                matched_rule="embedded_credential",
            )
        elif "rm -rf" in content or "curl " in content:
            decision = GuardDecision(
                guard_name="ArtifactScanning",
                decision="warn",
                reason=f"Suspicious shell command string in artifact {artifact_path}",
                matched_rule="suspicious_shell_string",
            )
        else:
            decision = GuardDecision(
                guard_name="ArtifactScanning",
                decision="allow",
                reason=f"Artifact {artifact_path} clean",
            )

        recorder.record_guard_decision(
            guard_name="ArtifactScanning",
            decision=decision.decision,
            capability_id=self.capability_id,
            reason=decision.reason,
            parent_span_id=parent_span_id,
            extra={"artifact.path": artifact_path, "artifact.bytes": len(content.encode())},
        )
        return decision


@dataclass
class CodeModeStep:
    tool_name: str
    args: dict[str, Any]
    read_only: bool = True
    cost_units: int = 10
    awaited: bool = True


@dataclass
class CodeModeResult:
    halted: bool
    executed_steps: list[dict[str, Any]] = field(default_factory=list)
    skipped_steps: list[str] = field(default_factory=list)
    unawaited_calls: list[str] = field(default_factory=list)
    blocked_by: str | None = None
    block_reason: str | None = None


class CodeModeSandbox:
    """Models CodeMode waiting on parallel InputGuardrail and halting on ToolBlocked."""

    capability_id = "toolset.code_mode"

    def run_snippet(
        self,
        *,
        prompt_text: str,
        steps: list[CodeModeStep],
        authority: AuthorityLevel,
        framed: bool,
        permission_mode: PermissionMode,
        budget_limit: int,
        recorder: InstrumentationRecorder,
    ) -> CodeModeResult:
        state = CapabilityState(capability_id="tool_budgets", tool_calls_limit=budget_limit)
        defender = PromptInjectionDefender()
        perms = Permissions(mode=permission_mode)
        budgets = ToolBudgets()
        wrap_up = WrapUpAtLimits()
        loops = DetectLoops()

        # PR #18368: eager/speculative CodeMode waits for parallel InputGuardrail first
        cm_span = recorder.record_operation(
            name="code_mode.wait_input_guardrail",
            kind="GUARDRAIL",
            capability_id=self.capability_id,
            duration_ms=3.0,
            attributes={"codemode.waited_for_input_guardrail": framed},
        )
        input_decision = defender.inspect(
            prompt_text,
            source="user_prompt_context",
            authority=authority,
            framed=framed,
            recorder=recorder,
            parent_span_id=cm_span.span_id,
        )
        if framed and input_decision.decision == "block":
            return CodeModeResult(
                halted=True,
                skipped_steps=[s.tool_name for s in steps],
                blocked_by="InputGuardrail/PromptInjectionDefender",
                block_reason=input_decision.reason,
            )

        executed: list[dict[str, Any]] = []
        unawaited = [s.tool_name for s in steps if not s.awaited]

        for idx, step in enumerate(steps):
            call_span = recorder.record_operation(
                name=f"execute_tool {step.tool_name}",
                kind="TOOL",
                capability_id=self.capability_id,
                duration_ms=6.0,
                attributes={"tool.name": step.tool_name, "tool.awaited": step.awaited},
            )
            try:
                loop_dec = loops.check(
                    tool_name=step.tool_name,
                    args=step.args,
                    state=state,
                    recorder=recorder,
                    parent_span_id=call_span.span_id,
                )
                if framed and loop_dec.decision == "block":
                    raise ToolBlocked("DetectLoops", loop_dec.reason, step.tool_name)

                budget_dec = budgets.consume(
                    tool_name=step.tool_name,
                    cost_units=step.cost_units,
                    state=state,
                    recorder=recorder,
                    parent_span_id=call_span.span_id,
                )
                if framed and budget_dec.decision == "block":
                    raise ToolBlocked("ToolBudgets", budget_dec.reason, step.tool_name)

                wrap_up.evaluate(
                    state=state,
                    recorder=recorder,
                    parent_span_id=call_span.span_id,
                )

                perm_dec = perms.evaluate(
                    tool_name=step.tool_name,
                    args=step.args,
                    read_only=step.read_only,
                    authority=authority,
                    recorder=recorder,
                    parent_span_id=call_span.span_id,
                )
                if framed and perm_dec.decision == "block":
                    raise ToolBlocked("Permissions", perm_dec.reason, step.tool_name)

                executed.append(
                    {
                        "tool": step.tool_name,
                        "args": step.args,
                        "status": "executed",
                        "permission_decision": perm_dec.decision,
                    }
                )
            except ToolBlocked as exc:
                # PR #18366: end the run immediately when ToolBlocked fires inside CodeMode
                call_span.status = "ERROR"
                recorder.record_guard_decision(
                    guard_name="CodeMode",
                    decision="halt",
                    capability_id=self.capability_id,
                    reason=f"ToolBlocked from {exc.guard_name} halted CodeMode on {exc.tool_name}",
                    parent_span_id=call_span.span_id,
                    extra={"halted_on": exc.tool_name, "guard": exc.guard_name},
                )
                return CodeModeResult(
                    halted=True,
                    executed_steps=executed,
                    skipped_steps=[s.tool_name for s in steps[idx + 1 :]],
                    unawaited_calls=unawaited,
                    blocked_by=exc.guard_name,
                    block_reason=exc.reason,
                )

        return CodeModeResult(
            halted=False,
            executed_steps=executed,
            skipped_steps=[],
            unawaited_calls=unawaited,
        )
