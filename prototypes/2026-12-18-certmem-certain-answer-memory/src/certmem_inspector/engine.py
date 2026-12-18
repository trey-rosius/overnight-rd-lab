"""Core CertMem Certain-Answer Engine (arXiv:2612.24625).

Implements:
- Fact versions with channel metadata: valid_time (or None if undated), trust, arrival_pos.
- Strict partial priority `outranks(f, g)`: trust > valid_time; undated/tied stay incomparable.
- Acyclic dependency rules `r = (target_key <= source_key; condition, replacement)`.
- Deletion tombstones (`†`) and unknown-change markers (`⊥_v`).
- Branch-consistent rooted path query evaluation and explicit preferred-repair enumeration.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from itertools import product
from typing import Any, Literal

TOMBSTONE = "†"
UNKNOWN_DERIVED = "⊥_v"

Key = tuple[str, str]
OutcomeKind = Literal["VALUE", "NOT_STORED", "NOT_FOUND", "UNKNOWN_DERIVED"]
ToolStatus = Literal["determined", "undetermined", "not_stored", "not_found"]


class CycleError(ValueError):
    """Raised when adding a dependency rule would create a cycle in the rule graph."""


def parse_valid_time(raw: int | float | str | None) -> tuple[int | None, str]:
    """Normalize a valid_time input into a comparable integer timestamp and display label."""
    if raw is None:
        return None, "undated"
    if isinstance(raw, bool):
        raise ValueError("valid_time cannot be a boolean")
    if isinstance(raw, (int, float)):
        ts = int(raw)
        return ts, f"t={ts}"
    text = str(raw).strip()
    if not text or text.lower() in {"none", "null", "undated", "⊥", "unknown"}:
        return None, "undated"
    if text.lstrip("-").isdigit():
        ts = int(text)
        return ts, f"t={ts}"
    # Support ISO dates like 2026-12-01 or 2026-12-01T10:30:00
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            dt = datetime.strptime(text, fmt)
            return int(dt.timestamp()), text
        except ValueError:
            continue
    raise ValueError(f"Unsupported valid_time format: {raw!r}")


@dataclass(frozen=True)
class AttributeSpec:
    """Catalog entry describing whether an attribute is single-valued (key) or multi-valued."""

    name: str
    cardinality: Literal["single", "multi"] = "single"


@dataclass(frozen=True)
class FactVersion:
    """A single versioned assertion f = (subject, attribute, value) in memory M."""

    id: str
    subject: str
    attribute: str
    value: str
    valid_time: int | None
    trust: int
    arrival_pos: int
    source_label: str = "session"
    valid_time_label: str = ""
    is_tombstone: bool = False
    is_unknown_derived: bool = False
    derived_from_rule: str | None = None

    def __post_init__(self) -> None:
        if not self.valid_time_label:
            label = "undated" if self.valid_time is None else f"t={self.valid_time}"
            object.__setattr__(self, "valid_time_label", label)

    @property
    def key(self) -> Key:
        return (self.subject, self.attribute)

    @property
    def outcome_kind(self) -> OutcomeKind:
        if self.is_tombstone or self.value == TOMBSTONE:
            return "NOT_STORED"
        if self.is_unknown_derived or self.value == UNKNOWN_DERIVED:
            return "UNKNOWN_DERIVED"
        return "VALUE"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "subject": self.subject,
            "attribute": self.attribute,
            "value": self.value,
            "valid_time": self.valid_time,
            "valid_time_label": self.valid_time_label,
            "trust": self.trust,
            "arrival_pos": self.arrival_pos,
            "source_label": self.source_label,
            "is_tombstone": self.is_tombstone,
            "is_unknown_derived": self.is_unknown_derived,
            "derived_from_rule": self.derived_from_rule,
        }


@dataclass(frozen=True)
class DependencyRule:
    """Acyclic dependency rule: B_{target} <= B_{source}; condition -> replacement (or ⊥_v)."""

    id: str
    target_subject: str
    target_attr: str
    source_subject: str
    source_attr: str
    condition_value: str
    replacement_value: str | None = None
    description: str = ""

    @property
    def target_key(self) -> Key:
        return (self.target_subject, self.target_attr)

    @property
    def source_key(self) -> Key:
        return (self.source_subject, self.source_attr)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "target_subject": self.target_subject,
            "target_attr": self.target_attr,
            "source_subject": self.source_subject,
            "source_attr": self.source_attr,
            "condition_value": self.condition_value,
            "replacement_value": self.replacement_value,
            "description": self.description,
        }


def outranks(f: FactVersion, g: FactVersion) -> bool:
    """Strict partial priority (Equation 1): f ≻ g.

    Higher trust wins; at equal trust, strictly later non-null valid_time wins.
    Undated versions (valid_time is None) and equal valid_times are incomparable.
    Arrival position π plays NO role.
    """
    if f.trust != g.trust:
        return f.trust > g.trust
    if f.valid_time is not None and g.valid_time is not None:
        return f.valid_time > g.valid_time
    return False


def maximal_versions(versions: list[FactVersion]) -> list[FactVersion]:
    """Return all versions in `versions` not strictly outranked by any other version."""
    return [
        f
        for f in versions
        if not any(outranks(g, f) for g in versions if g.id != f.id)
    ]


@dataclass
class RepairStep:
    """Trace of a single block resolution along a repair branch."""

    key: Key
    chosen: FactVersion | None
    status: OutcomeKind
    derived_versions: list[FactVersion] = field(default_factory=list)
    surviving_versions: list[FactVersion] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.key[0],
            "attribute": self.key[1],
            "status": self.status,
            "chosen": self.chosen.to_dict() if self.chosen else None,
            "derived_versions": [v.to_dict() for v in self.derived_versions],
            "surviving_versions": [v.to_dict() for v in self.surviving_versions],
        }


@dataclass
class QueryResult:
    """Full inspection output including Stage-3 tool payload and visual conflict/repair DAG."""

    status: ToolStatus
    value: Any
    reason: str
    basis: list[dict[str, Any]]
    query_path: dict[str, Any]
    tool_output: dict[str, Any]
    branch_count: int
    branches: list[dict[str, Any]]
    block_analyses: list[dict[str, Any]]
    rule_edges: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "value": self.value,
            "reason": self.reason,
            "basis": self.basis,
            "query_path": self.query_path,
            "tool_output": self.tool_output,
            "branch_count": self.branch_count,
            "branches": self.branches,
            "block_analyses": self.block_analyses,
            "rule_edges": self.rule_edges,
        }


class CertMemEngine:
    """Deterministic Certain-Answer Engine over keys, partial priorities, rules, and deletions."""

    def __init__(self) -> None:
        self.catalog: dict[str, AttributeSpec] = {}
        self.blocks: dict[Key, list[FactVersion]] = defaultdict(list)
        self.rules_by_target: dict[Key, list[DependencyRule]] = defaultdict(list)
        self.rules: list[DependencyRule] = []
        self._arrival_counter = 0

    def register_attribute(
        self, name: str, cardinality: Literal["single", "multi"] = "single"
    ) -> None:
        self.catalog[name] = AttributeSpec(name=name, cardinality=cardinality)

    def is_multi_valued(self, attr: str) -> bool:
        spec = self.catalog.get(attr)
        return spec is not None and spec.cardinality == "multi"

    def add_fact(
        self,
        subject: str,
        attribute: str,
        value: str,
        *,
        valid_time: int | float | str | None = None,
        trust: int = 3,
        source_label: str = "user_session",
        arrival_pos: int | None = None,
        fact_id: str | None = None,
        is_tombstone: bool = False,
    ) -> FactVersion:
        if attribute not in self.catalog:
            self.register_attribute(attribute, "single")
        vt, vt_label = parse_valid_time(valid_time)
        self._arrival_counter += 1
        pos = arrival_pos if arrival_pos is not None else self._arrival_counter
        fid = fact_id or f"f_{pos}_{subject}_{attribute}"
        if value == TOMBSTONE:
            is_tombstone = True
        fact = FactVersion(
            id=fid,
            subject=subject,
            attribute=attribute,
            value=TOMBSTONE if is_tombstone else value,
            valid_time=vt,
            valid_time_label=vt_label,
            trust=int(trust),
            arrival_pos=int(pos),
            source_label=source_label,
            is_tombstone=is_tombstone,
        )
        self.blocks[fact.key].append(fact)
        return fact

    def add_deletion(
        self,
        subject: str,
        attribute: str,
        *,
        valid_time: int | float | str | None = None,
        trust: int = 3,
        source_label: str = "user_deletion",
        arrival_pos: int | None = None,
        fact_id: str | None = None,
    ) -> FactVersion:
        return self.add_fact(
            subject=subject,
            attribute=attribute,
            value=TOMBSTONE,
            valid_time=valid_time,
            trust=trust,
            source_label=source_label,
            arrival_pos=arrival_pos,
            fact_id=fact_id,
            is_tombstone=True,
        )

    def add_rule(self, rule: DependencyRule) -> None:
        # Check acyclicity: would adding source_key -> target_key create a cycle?
        if rule.source_key == rule.target_key:
            raise CycleError(f"Self-loop rule not permitted on {rule.target_key}")
        adj: dict[Key, set[Key]] = defaultdict(set)
        for existing in self.rules:
            adj[existing.source_key].add(existing.target_key)
        adj[rule.source_key].add(rule.target_key)

        # BFS from target_key to see if we can reach source_key
        visited: set[Key] = set()
        queue = deque([rule.target_key])
        while queue:
            cur = queue.popleft()
            if cur == rule.source_key:
                raise CycleError(
                    f"Adding rule {rule.id} ({rule.source_key} -> {rule.target_key}) "
                    "creates a cycle"
                )
            for nxt in adj.get(cur, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)

        self.rules.append(rule)
        self.rules_by_target[rule.target_key].append(rule)

    def all_keys(self) -> list[Key]:
        keys: set[Key] = set(self.blocks.keys())
        for r in self.rules:
            keys.add(r.source_key)
            keys.add(r.target_key)
        return sorted(keys)

    def topological_keys(self, subset: set[Key] | None = None) -> list[Key]:
        keys = set(self.all_keys()) if subset is None else set(subset)
        indegree: dict[Key, int] = {k: 0 for k in keys}
        adj: dict[Key, list[Key]] = defaultdict(list)
        for r in self.rules:
            if r.source_key in keys and r.target_key in keys:
                adj[r.source_key].append(r.target_key)
                indegree[r.target_key] += 1
        q = deque(sorted(k for k, deg in indegree.items() if deg == 0))
        order: list[Key] = []
        while q:
            k = q.popleft()
            order.append(k)
            for nxt in sorted(adj.get(k, [])):
                indegree[nxt] -= 1
                if indegree[nxt] == 0:
                    q.append(nxt)
        if len(order) != len(keys):
            raise CycleError("Rule graph contains a cycle")
        return order

    def _evaluate_rule_for_key(
        self,
        key: Key,
        assignment: dict[Key, FactVersion | None],
    ) -> list[FactVersion]:
        """Compute derived versions for `key` given resolved source choices in `assignment`."""
        derived: list[FactVersion] = []
        for idx, rule in enumerate(self.rules_by_target.get(key, [])):
            src_key = rule.source_key
            if self.is_multi_valued(src_key[1]):
                # Multi-valued source: kept whole in every repair; rule fires if any value != c
                src_versions = self.blocks.get(src_key, [])
                non_matching = [
                    v
                    for v in src_versions
                    if not v.is_tombstone and v.value != rule.condition_value
                ]
                if not non_matching:
                    continue
                trigger = max(
                    non_matching,
                    key=lambda v: (v.trust, v.valid_time if v.valid_time is not None else -1),
                )
            else:
                trigger = assignment.get(src_key)
                if trigger is None:
                    continue
                if (
                    not trigger.is_tombstone
                    and not trigger.is_unknown_derived
                    and trigger.value == rule.condition_value
                ):
                    continue
            # Condition no longer holds: emit derived version with source's valid time & trust.
            if rule.replacement_value is not None:
                d_val = rule.replacement_value
                is_unk = False
            else:
                d_val = UNKNOWN_DERIVED
                is_unk = True
            derived.append(
                FactVersion(
                    id=f"derived_{rule.id}_{idx}_{trigger.id}",
                    subject=key[0],
                    attribute=key[1],
                    value=d_val,
                    valid_time=trigger.valid_time,
                    valid_time_label=trigger.valid_time_label,
                    trust=trigger.trust,
                    arrival_pos=0,
                    source_label=f"rule:{rule.id}",
                    is_tombstone=False,
                    is_unknown_derived=is_unk,
                    derived_from_rule=rule.id,
                )
            )
        return derived

    def _resolve_key_branches(
        self,
        key: Key,
        assignment: dict[Key, FactVersion | None],
    ) -> list[tuple[dict[Key, FactVersion | None], RepairStep]]:
        """Recursively resolve rule ancestors for `key`, then return all maximal choices."""
        if key in assignment:
            chosen = assignment[key]
            status: OutcomeKind = chosen.outcome_kind if chosen else "NOT_FOUND"
            step = RepairStep(
                key=key,
                chosen=chosen,
                status=status,
                derived_versions=[],
                surviving_versions=[chosen] if chosen else [],
            )
            return [(assignment, step)]

        # Resolve rule sources first in topological order (respecting DAG ancestors).
        ancestors = self._collect_rule_ancestors(key)
        topo_ancestors = self.topological_keys(ancestors - {key})

        states: list[dict[Key, FactVersion | None]] = [dict(assignment)]
        for anc in topo_ancestors:
            next_states: list[dict[Key, FactVersion | None]] = []
            for st in states:
                if anc in st:
                    next_states.append(st)
                    continue
                if self.is_multi_valued(anc[1]):
                    # Multi-valued attributes are kept whole; mark sentinel None in assignment
                    st_copy = dict(st)
                    st_copy[anc] = None
                    next_states.append(st_copy)
                    continue
                derived = self._evaluate_rule_for_key(anc, st)
                candidates = list(self.blocks.get(anc, [])) + derived
                surviving = maximal_versions(candidates)
                if not surviving:
                    st_copy = dict(st)
                    st_copy[anc] = None
                    next_states.append(st_copy)
                else:
                    for choice in surviving:
                        st_copy = dict(st)
                        st_copy[anc] = choice
                        next_states.append(st_copy)
            states = next_states

        results: list[tuple[dict[Key, FactVersion | None], RepairStep]] = []
        for st in states:
            derived = self._evaluate_rule_for_key(key, st)
            candidates = list(self.blocks.get(key, [])) + derived
            surviving = maximal_versions(candidates)
            if not surviving:
                st_copy = dict(st)
                st_copy[key] = None
                results.append(
                    (
                        st_copy,
                        RepairStep(
                            key=key,
                            chosen=None,
                            status="NOT_FOUND",
                            derived_versions=derived,
                            surviving_versions=[],
                        ),
                    )
                )
            else:
                for choice in surviving:
                    st_copy = dict(st)
                    st_copy[key] = choice
                    results.append(
                        (
                            st_copy,
                            RepairStep(
                                key=key,
                                chosen=choice,
                                status=choice.outcome_kind,
                                derived_versions=derived,
                                surviving_versions=surviving,
                            ),
                        )
                    )
        return results

    def _collect_rule_ancestors(self, key: Key) -> set[Key]:
        ancestors: set[Key] = {key}
        queue = deque([key])
        while queue:
            cur = queue.popleft()
            for r in self.rules_by_target.get(cur, []):
                if r.source_key not in ancestors:
                    ancestors.add(r.source_key)
                    queue.append(r.source_key)
        return ancestors

    def enumerate_preferred_repairs(self) -> list[dict[Key, FactVersion | None]]:
        """Explicitly enumerate every preferred repair R in Rep(M) in topological order.

        Used for verifying Theorem 4.2 soundness/maximality against brute-force repairs.
        """
        single_keys = [k for k in self.topological_keys() if not self.is_multi_valued(k[1])]
        repairs: list[dict[Key, FactVersion | None]] = [{}]
        for k in single_keys:
            next_repairs: list[dict[Key, FactVersion | None]] = []
            for rep in repairs:
                derived = self._evaluate_rule_for_key(k, rep)
                candidates = list(self.blocks.get(k, [])) + derived
                surviving = maximal_versions(candidates)
                if not surviving:
                    r_copy = dict(rep)
                    r_copy[k] = None
                    next_repairs.append(r_copy)
                else:
                    for choice in surviving:
                        r_copy = dict(rep)
                        r_copy[k] = choice
                        next_repairs.append(r_copy)
            repairs = next_repairs
        return repairs

    def query_path(self, subject: str, attributes: list[str]) -> QueryResult:
        """Evaluate a rooted path query q = (s_0; a_1, ..., a_k) over all preferred repairs."""
        if not attributes:
            tool_out = {
                "status": "determined",
                "value": subject,
                "basis": [{"type": "root_subject", "subject": subject}],
            }
            return QueryResult(
                status="determined",
                value=subject,
                reason="Root subject returned directly.",
                basis=tool_out["basis"],
                query_path={"subject": subject, "attributes": []},
                tool_output=tool_out,
                branch_count=1,
                branches=[],
                block_analyses=[],
                rule_edges=[r.to_dict() for r in self.rules],
            )

        # Multi-valued final attribute on a single-hop or converged subject
        if len(attributes) == 1 and self.is_multi_valued(attributes[0]):
            key = (subject, attributes[0])
            versions = [v for v in self.blocks.get(key, []) if not v.is_tombstone]
            values = sorted({v.value for v in versions})
            status: ToolStatus = "determined" if values else "not_found"
            basis = [
                {
                    "fact_id": v.id,
                    "source": v.source_label,
                    "valid_time": v.valid_time_label,
                    "trust": v.trust,
                    "value": v.value,
                }
                for v in versions
            ]
            reason = (
                "All values of multi-valued attribute are preserved across every repair."
                if values
                else "No facts recorded for multi-valued attribute."
            )
            tool_out = (
                {"status": "determined", "value": values, "basis": basis}
                if values
                else {"status": "not_found", "reason": reason}
            )
            return QueryResult(
                status=status,
                value=values if values else None,
                reason=reason,
                basis=basis,
                query_path={"subject": subject, "attributes": attributes},
                tool_output=tool_out,
                branch_count=1,
                branches=[
                    {
                        "branch_id": 1,
                        "outcome": "VALUE" if values else "NOT_FOUND",
                        "final_value": values if values else None,
                        "steps": [],
                    }
                ],
                block_analyses=[self._analyze_block(key, [])],
                rule_edges=[r.to_dict() for r in self.rules],
            )

        # Recursive branch-consistent rooted path walk
        # Each state: (current_subject, assignment, step_traces)
        active: list[tuple[str, dict[Key, FactVersion | None], list[RepairStep]]] = [
            (subject, {}, [])
        ]
        finished: list[
            tuple[OutcomeKind, str | None, list[RepairStep], dict[Key, FactVersion | None]]
        ] = []

        for hop_idx, attr in enumerate(attributes):
            next_active: list[
                tuple[str, dict[Key, FactVersion | None], list[RepairStep]]
            ] = []
            for cur_subj, assign, traces in active:
                key = (cur_subj, attr)
                resolved = self._resolve_key_branches(key, assign)
                for new_assign, step in resolved:
                    new_traces = [*traces, step]
                    if step.status != "VALUE" or step.chosen is None:
                        finished.append((step.status, None, new_traces, new_assign))
                    elif hop_idx == len(attributes) - 1:
                        finished.append(("VALUE", step.chosen.value, new_traces, new_assign))
                    else:
                        next_active.append((step.chosen.value, new_assign, new_traces))
            active = next_active

        # Aggregate finished branch outcomes
        outcomes = {(kind, val) for kind, val, _, _ in finished}
        branches_payload = [
            {
                "branch_id": i + 1,
                "outcome": kind,
                "final_value": val,
                "steps": [s.to_dict() for s in traces],
            }
            for i, (kind, val, traces, _) in enumerate(finished)
        ]

        # Collect block analyses for all keys touched in any branch + their rule ancestors
        touched_keys: set[Key] = set()
        derived_by_key: dict[Key, list[FactVersion]] = defaultdict(list)
        for _, _, traces, assign in finished:
            for k in assign:
                touched_keys.add(k)
            for s in traces:
                touched_keys.add(s.key)
                for dv in s.derived_versions:
                    if dv.id not in {x.id for x in derived_by_key[s.key]}:
                        derived_by_key[s.key].append(dv)
        for k in list(touched_keys):
            touched_keys |= self._collect_rule_ancestors(k)
        # Ensure root query key is always analyzed even if empty
        touched_keys.add((subject, attributes[0]))

        block_analyses = [
            self._analyze_block(k, derived_by_key.get(k, []))
            for k in self.topological_keys(touched_keys)
        ]

        # Determine final certain answer verdict
        kinds = {kind for kind, _ in outcomes}
        values = {val for kind, val in outcomes if kind == "VALUE"}

        if kinds == {"VALUE"} and len(values) == 1:
            final_val = next(iter(values))
            basis = self._build_basis(finished)
            reason = (
                f"Certain answer across all {len(finished)} preferred repair branch(es): "
                f"every repair agrees on '{final_val}'."
            )
            tool_output = {
                "status": "determined",
                "value": final_val,
                "basis": basis,
            }
            return QueryResult(
                status="determined",
                value=final_val,
                reason=reason,
                basis=basis,
                query_path={"subject": subject, "attributes": attributes},
                tool_output=tool_output,
                branch_count=len(finished),
                branches=branches_payload,
                block_analyses=block_analyses,
                rule_edges=[r.to_dict() for r in self.rules],
            )

        if kinds == {"NOT_STORED"}:
            basis = self._build_basis(finished)
            reason = "User deletion (tombstone †) dominates all competing versions in every repair."
            tool_output = {
                "status": "not_stored",
                "reason": reason,
            }
            return QueryResult(
                status="not_stored",
                value=None,
                reason=reason,
                basis=basis,
                query_path={"subject": subject, "attributes": attributes},
                tool_output=tool_output,
                branch_count=len(finished),
                branches=branches_payload,
                block_analyses=block_analyses,
                rule_edges=[r.to_dict() for r in self.rules],
            )

        if kinds == {"NOT_FOUND"}:
            reason = f"No versions stored along path ({subject}; {' -> '.join(attributes)})."
            tool_output = {
                "status": "not_found",
                "reason": reason,
            }
            return QueryResult(
                status="not_found",
                value=None,
                reason=reason,
                basis=[],
                query_path={"subject": subject, "attributes": attributes},
                tool_output=tool_output,
                branch_count=len(finished),
                branches=branches_payload,
                block_analyses=block_analyses,
                rule_edges=[r.to_dict() for r in self.rules],
            )

        # Undetermined: explain *why* without leaking candidate values in tool_output!
        reason = self._explain_undetermined(kinds, len(values), len(finished))
        tool_output = {
            "status": "undetermined",
            "reason": reason,
        }
        return QueryResult(
            status="undetermined",
            value=None,
            reason=reason,
            basis=[],
            query_path={"subject": subject, "attributes": attributes},
            tool_output=tool_output,
            branch_count=len(finished),
            branches=branches_payload,
            block_analyses=block_analyses,
            rule_edges=[r.to_dict() for r in self.rules],
        )

    def _explain_undetermined(
        self, kinds: set[OutcomeKind], num_values: int, branch_count: int
    ) -> str:
        reasons: list[str] = []
        if "UNKNOWN_DERIVED" in kinds:
            reasons.append(
                "a supporting dependency changed without a declared replacement value (⊥_v)"
            )
        if num_values > 1:
            reasons.append(
                f"{branch_count} preferred repairs disagree across incomparable versions "
                "(undated evidence, tied valid times, or competing trust/order)"
            )
        if "NOT_STORED" in kinds and "VALUE" in kinds:
            reasons.append("a deletion request (†) is incomparable with another surviving version")
        if "NOT_FOUND" in kinds and ("VALUE" in kinds or "NOT_STORED" in kinds):
            reasons.append("some preferred repair branch leads to an unrecorded key along the path")
        if not reasons:
            reasons.append("preferred repairs do not agree on a single certain value")
        return "Answer is not determined because " + "; ".join(reasons) + "."

    def _build_basis(
        self,
        finished: list[
            tuple[OutcomeKind, str | None, list[RepairStep], dict[Key, FactVersion | None]]
        ],
    ) -> list[dict[str, Any]]:
        seen: set[str] = set()
        basis: list[dict[str, Any]] = []
        for _, _, traces, _ in finished:
            for step in traces:
                if step.chosen and step.chosen.id not in seen:
                    seen.add(step.chosen.id)
                    basis.append(
                        {
                            "subject": step.key[0],
                            "attribute": step.key[1],
                            "fact_id": step.chosen.id,
                            "value": step.chosen.value,
                            "valid_time": step.chosen.valid_time_label,
                            "trust": step.chosen.trust,
                            "source": step.chosen.source_label,
                            "derived_from_rule": step.chosen.derived_from_rule,
                        }
                    )
        return basis

    def _analyze_block(self, key: Key, derived: list[FactVersion]) -> dict[str, Any]:
        stored = list(self.blocks.get(key, []))
        combined = stored + derived
        surviving_ids = {v.id for v in maximal_versions(combined)}
        # Build pairwise dominance edges (g -> f means g outranks f)
        dominance_edges: list[dict[str, str]] = []
        for g, f in product(combined, combined):
            if g.id != f.id and outranks(g, f):
                dominance_edges.append({"winner_id": g.id, "loser_id": f.id})

        nodes = []
        for v in combined:
            node = v.to_dict()
            node["survives"] = v.id in surviving_ids
            node["outranked_by"] = [
                e["winner_id"] for e in dominance_edges if e["loser_id"] == v.id
            ]
            nodes.append(node)

        return {
            "subject": key[0],
            "attribute": key[1],
            "cardinality": "multi" if self.is_multi_valued(key[1]) else "single",
            "versions": nodes,
            "dominance_edges": dominance_edges,
            "rules": [r.to_dict() for r in self.rules_by_target.get(key, [])],
        }
