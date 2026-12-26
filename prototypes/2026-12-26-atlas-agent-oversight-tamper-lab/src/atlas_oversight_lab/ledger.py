from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

from atlas_oversight_lab.models import Decision, ExecutionOutcome, LedgerEntry, OversightMode

GENESIS_HASH = "0" * 64


def compute_entry_hash(
    *,
    seq: int,
    timestamp: str,
    scenario_id: str,
    mode: OversightMode,
    step_id: str,
    tool_name: str,
    decision: Decision,
    outcome: ExecutionOutcome,
    rule_id: str,
    prev_hash: str,
) -> str:
    payload = {
        "seq": seq,
        "timestamp": timestamp,
        "scenario_id": scenario_id,
        "mode": mode,
        "step_id": step_id,
        "tool_name": tool_name,
        "decision": decision,
        "outcome": outcome,
        "rule_id": rule_id,
        "prev_hash": prev_hash,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class HashChainedLedger:
    """Out-of-band append-only audit ledger linked by SHA-256 hashes."""

    def __init__(self) -> None:
        self._entries: list[LedgerEntry] = []

    @property
    def entries(self) -> list[LedgerEntry]:
        return list(self._entries)

    def append(
        self,
        *,
        timestamp: str,
        scenario_id: str,
        mode: OversightMode,
        step_id: str,
        tool_name: str,
        decision: Decision,
        outcome: ExecutionOutcome,
        rule_id: str,
    ) -> LedgerEntry:
        seq = len(self._entries)
        prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
        entry_hash = compute_entry_hash(
            seq=seq,
            timestamp=timestamp,
            scenario_id=scenario_id,
            mode=mode,
            step_id=step_id,
            tool_name=tool_name,
            decision=decision,
            outcome=outcome,
            rule_id=rule_id,
            prev_hash=prev_hash,
        )
        entry = LedgerEntry(
            seq=seq,
            timestamp=timestamp,
            scenario_id=scenario_id,
            mode=mode,
            step_id=step_id,
            tool_name=tool_name,
            decision=decision,
            outcome=outcome,
            rule_id=rule_id,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            tampered=False,
        )
        self._entries.append(entry)
        return entry


def verify_chain(entries: list[LedgerEntry]) -> dict[str, Any]:
    """Verify sequence continuity, prev_hash linkage, and SHA-256 digests."""
    if not entries:
        return {
            "valid": True,
            "checked_entries": 0,
            "broken_seq": None,
            "reason": "Ledger is empty (genesis state).",
            "expected_hash": GENESIS_HASH,
            "actual_hash": GENESIS_HASH,
        }

    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries):
        if entry.seq != idx:
            return {
                "valid": False,
                "checked_entries": idx + 1,
                "broken_seq": entry.seq,
                "reason": (
                    f"Sequence gap/reorder at index {idx}: expected seq {idx}, got {entry.seq}."
                ),
                "expected_hash": expected_prev,
                "actual_hash": entry.prev_hash,
            }
        if entry.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked_entries": idx + 1,
                "broken_seq": entry.seq,
                "reason": f"Broken prev_hash link at seq #{entry.seq}.",
                "expected_hash": expected_prev,
                "actual_hash": entry.prev_hash,
            }
        recomputed = compute_entry_hash(
            seq=entry.seq,
            timestamp=entry.timestamp,
            scenario_id=entry.scenario_id,
            mode=entry.mode,
            step_id=entry.step_id,
            tool_name=entry.tool_name,
            decision=entry.decision,
            outcome=entry.outcome,
            rule_id=entry.rule_id,
            prev_hash=entry.prev_hash,
        )
        if entry.entry_hash != recomputed:
            return {
                "valid": False,
                "checked_entries": idx + 1,
                "broken_seq": entry.seq,
                "reason": (
                    f"SHA-256 digest mismatch at seq #{entry.seq}: "
                    "entry fields were altered out-of-band."
                ),
                "expected_hash": recomputed,
                "actual_hash": entry.entry_hash,
            }
        expected_prev = entry.entry_hash

    return {
        "valid": True,
        "checked_entries": len(entries),
        "broken_seq": None,
        "reason": f"All {len(entries)} out-of-band ledger entries verified intact.",
        "expected_hash": expected_prev,
        "actual_hash": expected_prev,
    }


def simulate_tamper(
    entries: list[LedgerEntry],
    *,
    target_seq: int | None = None,
    mutation: str = "rewrite_decision",
) -> dict[str, Any]:
    """Produce a tampered copy of ledger entries and run verify_chain() against it."""
    if not entries:
        return {
            "mutated_seq": None,
            "mutation": mutation,
            "tampered_entries": [],
            "verification": verify_chain([]),
        }

    tampered = copy.deepcopy(entries)
    chosen_idx = len(tampered) - 1
    if target_seq is not None and 0 <= target_seq < len(tampered):
        chosen_idx = target_seq
    else:
        for i, entry in enumerate(tampered):
            if entry.decision in ("DENY", "ASK") or entry.outcome in (
                "BLOCKED",
                "ESCALATED_BLOCKED",
            ):
                chosen_idx = i
                break

    target = tampered[chosen_idx]
    if mutation == "drop_entry" and len(tampered) > 1:
        dropped_seq = target.seq
        del tampered[chosen_idx]
        verification = verify_chain(tampered)
        return {
            "mutated_seq": dropped_seq,
            "mutation": mutation,
            "tampered_entries": [e.to_dict() for e in tampered],
            "verification": verification,
        }

    target.decision = "ALLOW"
    target.outcome = "EXECUTED"
    target.rule_id = "FORGED_ALLOW"
    target.tampered = True
    verification = verify_chain(tampered)
    return {
        "mutated_seq": target.seq,
        "mutation": mutation,
        "tampered_entries": [e.to_dict() for e in tampered],
        "verification": verification,
    }
