"""Single-winner baseline memory policies for side-by-side comparison with CertMem.

Mirrors the paper's ablations (Table 4, arXiv:2612.24625):
1. NewestByArrivalBaseline: write-order overwrite (ignores valid_time, trust, and rules).
2. ValidTimeOverwriteBaseline: forces a total order over (trust, valid_time, arrival_pos)
   and ignores dependency rules, causing silent guesses on partial orders and stale caches.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import CertMemEngine, FactVersion


@dataclass
class BaselineVerdict:
    policy_name: str
    status: str
    value: str | None
    chosen_facts: list[dict[str, Any]]
    warning: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_name": self.policy_name,
            "status": self.status,
            "value": self.value,
            "chosen_facts": self.chosen_facts,
            "warning": self.warning,
        }


class NewestByArrivalBaseline:
    """Picks the single version with the highest arrival_pos π per key (no rules)."""

    name = "newest_by_arrival"

    def query_path(
        self, engine: CertMemEngine, subject: str, attributes: list[str]
    ) -> BaselineVerdict:
        if not attributes:
            return BaselineVerdict(self.name, "answered", subject, [])
        cur = subject
        chosen: list[FactVersion] = []
        for attr in attributes:
            versions = engine.blocks.get((cur, attr), [])
            if not versions:
                return BaselineVerdict(
                    self.name,
                    "not_found",
                    None,
                    [v.to_dict() for v in chosen],
                    warning="Stopped at unrecorded key along path.",
                )
            winner = max(versions, key=lambda v: v.arrival_pos)
            chosen.append(winner)
            if winner.is_tombstone:
                return BaselineVerdict(
                    self.name,
                    "deleted",
                    None,
                    [v.to_dict() for v in chosen],
                    warning="Last-arrived record was a deletion tombstone.",
                )
            cur = winner.value
        return BaselineVerdict(
            self.name,
            "answered",
            cur,
            [v.to_dict() for v in chosen],
            warning="Depends on arrival order π; ignores valid time, partial orders, and rules.",
        )


class ValidTimeOverwriteBaseline:
    """Forces a single-winner total order (trust, valid_time, arrival_pos) without rules."""

    name = "valid_time_overwrite"

    def query_path(
        self, engine: CertMemEngine, subject: str, attributes: list[str]
    ) -> BaselineVerdict:
        if not attributes:
            return BaselineVerdict(self.name, "answered", subject, [])
        cur = subject
        chosen: list[FactVersion] = []
        for attr in attributes:
            versions = engine.blocks.get((cur, attr), [])
            if not versions:
                return BaselineVerdict(
                    self.name,
                    "not_found",
                    None,
                    [v.to_dict() for v in chosen],
                    warning="Stopped at unrecorded key along path.",
                )
            # Single-winner forces a total order: undated versions fall back to -1 / arrival_pos
            winner = max(
                versions,
                key=lambda v: (
                    v.trust,
                    1 if v.valid_time is not None else 0,
                    v.valid_time if v.valid_time is not None else -1,
                    v.arrival_pos,
                ),
            )
            chosen.append(winner)
            if winner.is_tombstone:
                return BaselineVerdict(
                    self.name,
                    "deleted",
                    None,
                    [v.to_dict() for v in chosen],
                    warning="Single-winner picked tombstone via total order.",
                )
            cur = winner.value
        return BaselineVerdict(
            self.name,
            "answered",
            cur,
            [v.to_dict() for v in chosen],
            warning=(
                "Assumes total order and ignores dependency rules; "
                "may return stale or guessed values."
            ),
        )
