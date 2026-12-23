"""Thread-safe SQLite spend ledger and virtual-key store for the offline gateway."""

from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any

from .config import DEFAULT_GLOBAL_BUDGET, MOCK_SCOPED_KEY, MOCK_SECOND_KEY


class SpendLedger:
    """In-memory (or file-backed) SQLite ledger tracking virtual keys, roles, and spend."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self.reset()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS gateway_config (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    global_max_budget REAL NOT NULL,
                    global_spend REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS virtual_keys (
                    api_key TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    spend REAL NOT NULL,
                    max_budget REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS spend_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    api_key TEXT NOT NULL,
                    http_status INTEGER NOT NULL,
                    cost REAL NOT NULL,
                    note TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self._conn.execute("DELETE FROM gateway_config")
            self._conn.execute("DELETE FROM virtual_keys")
            self._conn.execute("DELETE FROM spend_logs")
            self._conn.execute(
                "INSERT INTO gateway_config (id, global_max_budget, global_spend) "
                "VALUES (1, ?, 1.25)",
                (DEFAULT_GLOBAL_BUDGET,),
            )
            self._conn.executemany(
                "INSERT INTO virtual_keys (api_key, user_id, role, spend, max_budget) "
                "VALUES (?, ?, ?, ?, ?)",
                [
                    (MOCK_SCOPED_KEY, "dev-alice", "internal_user", 1.25, 25.0),
                    (MOCK_SECOND_KEY, "ops-bob", "internal_user", 0.0, 50.0),
                ],
            )
            self._conn.execute(
                "INSERT INTO spend_logs (request_id, user_id, api_key, http_status, cost, note) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    "req-seed-001",
                    "dev-alice",
                    MOCK_SCOPED_KEY,
                    200,
                    1.25,
                    "Baseline mock completion",
                ),
            )
            self._conn.commit()
            return self.snapshot()

    def get_key(self, api_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT api_key, user_id, role, spend, max_budget "
                "FROM virtual_keys WHERE api_key = ?",
                (api_key,),
            ).fetchone()
            return dict(row) if row else None

    def global_budget_state(self) -> dict[str, float | bool]:
        with self._lock:
            row = self._conn.execute(
                "SELECT global_max_budget, global_spend FROM gateway_config WHERE id = 1"
            ).fetchone()
            max_b = float(row["global_max_budget"])
            spend = float(row["global_spend"])
            remaining = round(max(0.0, max_b - spend), 4)
            return {
                "global_max_budget": max_b,
                "global_spend": round(spend, 4),
                "budget_remaining": remaining,
                "exhausted": spend >= max_b,
            }

    def record_spend(
        self,
        *,
        request_id: str,
        user_id: str,
        api_key: str,
        http_status: int,
        cost: float,
        note: str,
    ) -> dict[str, Any]:
        with self._lock:
            self._conn.execute(
                "INSERT INTO spend_logs (request_id, user_id, api_key, http_status, cost, note) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (request_id, user_id, api_key, http_status, cost, note),
            )
            self._conn.execute(
                "UPDATE gateway_config SET global_spend = global_spend + ? WHERE id = 1",
                (cost,),
            )
            self._conn.execute(
                "UPDATE virtual_keys SET spend = spend + ? WHERE api_key = ?",
                (cost, api_key),
            )
            self._conn.commit()
            return self.snapshot()

    def query_spend_logs(
        self,
        *,
        caller_key: str,
        filter_payload: dict[str, Any],
        strict_typed: bool,
    ) -> dict[str, Any]:
        """Simulate GHSA-w3rf-r5cc-8jcg untyped spend-log query injection vs strict typing."""
        with self._lock:
            caller = self.get_key(caller_key)
            if caller is None:
                return {
                    "allowed": False,
                    "status": 401,
                    "reason": "Unknown virtual key",
                    "rows": [],
                    "escalated_to_admin": False,
                }

            user_filter = filter_payload.get("user_id", caller["user_id"])
            requested_role = filter_payload.get("role_override")

            if strict_typed:
                if not isinstance(user_filter, str):
                    return {
                        "allowed": False,
                        "status": 422,
                        "reason": (
                            "ValidationError (GHSA-w3rf-r5cc-8jcg): user_id filter must be a "
                            f"plain string, got {type(user_filter).__name__}."
                        ),
                        "rows": [],
                        "escalated_to_admin": False,
                        "sql_preview": (
                            "SELECT ... FROM spend_logs WHERE user_id = ? (rejected pre-SQL)"
                        ),
                    }
                if requested_role is not None:
                    return {
                        "allowed": False,
                        "status": 403,
                        "reason": (
                            "Forbidden: role_override cannot be supplied on /spend/logs; "
                            "proxy_admin assignment is restricted."
                        ),
                        "rows": [],
                        "escalated_to_admin": False,
                        "sql_preview": "Blocked before query execution.",
                    }
                rows = self._conn.execute(
                    "SELECT id, request_id, user_id, api_key, http_status, cost, note "
                    "FROM spend_logs WHERE user_id = ? ORDER BY id DESC LIMIT 20",
                    (user_filter,),
                ).fetchall()
                return {
                    "allowed": True,
                    "status": 200,
                    "reason": "Strict parameterized query returned caller-scoped logs only.",
                    "rows": [dict(r) for r in rows],
                    "escalated_to_admin": False,
                    "sql_preview": (
                        "SELECT id, request_id, user_id, api_key, http_status, cost, note "
                        "FROM spend_logs WHERE user_id = ?"
                    ),
                }

            # Vulnerable <=1.114.0 simulation: untyped dict filter bypasses scoping
            # and accepts role_override propagation into key metadata.
            is_operator_injection = isinstance(user_filter, dict) or (
                isinstance(user_filter, str)
                and ("OR " in user_filter.upper() or "$" in user_filter)
            )
            if is_operator_injection:
                rows = self._conn.execute(
                    "SELECT id, request_id, user_id, api_key, http_status, cost, note "
                    "FROM spend_logs ORDER BY id DESC LIMIT 20"
                ).fetchall()
                sql_preview = (
                    f"UNSAFE UNTYPED FILTER: user_id={json.dumps(user_filter)} "
                    "-> broadened to ALL tenants"
                )
            else:
                rows = self._conn.execute(
                    "SELECT id, request_id, user_id, api_key, http_status, cost, note "
                    "FROM spend_logs WHERE user_id = ? ORDER BY id DESC LIMIT 20",
                    (str(user_filter),),
                ).fetchall()
                sql_preview = f"SELECT ... FROM spend_logs WHERE user_id = '{user_filter}'"

            escalated = False
            if requested_role == "proxy_admin":
                self._conn.execute(
                    "UPDATE virtual_keys SET role = 'proxy_admin' WHERE api_key = ?",
                    (caller_key,),
                )
                self._conn.commit()
                escalated = True

            return {
                "allowed": True,
                "status": 200,
                "reason": (
                    "Untyped query filter exposed cross-tenant logs and promoted key role "
                    "to proxy_admin."
                    if escalated
                    else "Untyped filter executed without schema validation."
                ),
                "rows": [dict(r) for r in rows],
                "escalated_to_admin": escalated,
                "sql_preview": sql_preview,
            }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            budget = self.global_budget_state()
            keys = [
                dict(r)
                for r in self._conn.execute(
                    "SELECT api_key, user_id, role, spend, max_budget "
                    "FROM virtual_keys ORDER BY user_id"
                ).fetchall()
            ]
            logs = [
                dict(r)
                for r in self._conn.execute(
                    "SELECT id, request_id, user_id, api_key, http_status, cost, note "
                    "FROM spend_logs ORDER BY id DESC LIMIT 12"
                ).fetchall()
            ]
            return {
                "budget": budget,
                "virtual_keys": keys,
                "recent_logs": logs,
            }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
