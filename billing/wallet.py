"""SQLite per-minute credit wallet, plan limits, and call metering for Live Call."""

from __future__ import annotations

import math
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class PlanSpec:
    plan_id: str
    name: str
    monthly_price_cents: int
    included_credits_cents: int
    rate_per_minute_cents: int
    max_concurrent_calls: int


PLANS: dict[str, PlanSpec] = {
    "free": PlanSpec(
        plan_id="free",
        name="Free Trial",
        monthly_price_cents=0,
        included_credits_cents=100,
        rate_per_minute_cents=20,
        max_concurrent_calls=1,
    ),
    "starter": PlanSpec(
        plan_id="starter",
        name="Starter",
        monthly_price_cents=4900,
        included_credits_cents=5000,
        rate_per_minute_cents=15,
        max_concurrent_calls=5,
    ),
    "growth": PlanSpec(
        plan_id="growth",
        name="Growth",
        monthly_price_cents=14900,
        included_credits_cents=18000,
        rate_per_minute_cents=12,
        max_concurrent_calls=20,
    ),
    "agency": PlanSpec(
        plan_id="agency",
        name="Agency",
        monthly_price_cents=39900,
        included_credits_cents=55000,
        rate_per_minute_cents=9,
        max_concurrent_calls=100,
    ),
}


class CreditWallet:
    """Thread-safe SQLite credit ledger and real-time call metering store."""

    def __init__(self, db_path: str | Path = "live_call_billing.db") -> None:
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL DEFAULT '',
                    plan_id TEXT NOT NULL DEFAULT 'free',
                    balance_cents INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ledger_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_id TEXT NOT NULL,
                    delta_cents INTEGER NOT NULL,
                    balance_after_cents INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    idempotency_key TEXT UNIQUE,
                    created_at REAL NOT NULL,
                    FOREIGN KEY (account_id) REFERENCES accounts(account_id)
                );

                CREATE TABLE IF NOT EXISTS call_sessions (
                    call_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    room_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    rate_per_minute_cents INTEGER NOT NULL,
                    started_at REAL NOT NULL,
                    ended_at REAL,
                    duration_seconds INTEGER NOT NULL DEFAULT 0,
                    billed_cents INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (account_id) REFERENCES accounts(account_id)
                );

                CREATE TABLE IF NOT EXISTS webhook_events (
                    event_id TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    processed_at REAL NOT NULL
                );
                """
            )

    def get_or_create_account(
        self,
        account_id: str,
        email: str = "",
        plan_id: str = "free",
        initial_credits_cents: int | None = None,
    ) -> dict[str, Any]:
        if plan_id not in PLANS:
            raise ValueError(f"Unknown plan_id: {plan_id!r}")
        now = time.time()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM accounts WHERE account_id = ?", (account_id,)
            ).fetchone()
            if row is not None:
                return dict(row)
            starting = (
                PLANS[plan_id].included_credits_cents
                if initial_credits_cents is None
                else int(initial_credits_cents)
            )
            conn.execute(
                """
                INSERT INTO accounts (account_id, email, plan_id, balance_cents, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'active', ?, ?)
                """,
                (account_id, email, plan_id, starting, now, now),
            )
            if starting != 0:
                conn.execute(
                    """
                    INSERT INTO ledger_entries (account_id, delta_cents, balance_after_cents, reason, idempotency_key, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        account_id,
                        starting,
                        starting,
                        f"initial_{plan_id}_grant",
                        f"init:{account_id}",
                        now,
                    ),
                )
            row = conn.execute(
                "SELECT * FROM accounts WHERE account_id = ?", (account_id,)
            ).fetchone()
            return dict(row)

    def get_account(self, account_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM accounts WHERE account_id = ?", (account_id,)
            ).fetchone()
            return dict(row) if row else None

    def set_plan(
        self,
        account_id: str,
        plan_id: str,
        grant_included_credits: bool = True,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if plan_id not in PLANS:
            raise ValueError(f"Unknown plan_id: {plan_id!r}")
        self.get_or_create_account(account_id, plan_id=plan_id, initial_credits_cents=0)
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                "UPDATE accounts SET plan_id = ?, updated_at = ? WHERE account_id = ?",
                (plan_id, now, account_id),
            )
        if grant_included_credits and PLANS[plan_id].included_credits_cents > 0:
            self.credit_account(
                account_id=account_id,
                amount_cents=PLANS[plan_id].included_credits_cents,
                reason=f"plan_grant:{plan_id}",
                idempotency_key=idempotency_key,
            )
        return self.get_account(account_id) or {}

    def credit_account(
        self,
        account_id: str,
        amount_cents: int,
        reason: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if amount_cents <= 0:
            raise ValueError("amount_cents must be positive")
        self.get_or_create_account(account_id, initial_credits_cents=0)
        now = time.time()
        with self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    "SELECT balance_after_cents FROM ledger_entries WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                if existing is not None:
                    acct = conn.execute(
                        "SELECT * FROM accounts WHERE account_id = ?", (account_id,)
                    ).fetchone()
                    return {
                        "duplicate": True,
                        "account": dict(acct),
                    }
            acct = conn.execute(
                "SELECT balance_cents FROM accounts WHERE account_id = ?", (account_id,)
            ).fetchone()
            new_balance = int(acct["balance_cents"]) + int(amount_cents)
            conn.execute(
                "UPDATE accounts SET balance_cents = ?, updated_at = ? WHERE account_id = ?",
                (new_balance, now, account_id),
            )
            conn.execute(
                """
                INSERT INTO ledger_entries (account_id, delta_cents, balance_after_cents, reason, idempotency_key, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (account_id, int(amount_cents), new_balance, reason, idempotency_key, now),
            )
            updated = conn.execute(
                "SELECT * FROM accounts WHERE account_id = ?", (account_id,)
            ).fetchone()
            return {"duplicate": False, "account": dict(updated)}

    def calculate_call_cost_cents(
        self, duration_seconds: int, rate_per_minute_cents: int
    ) -> int:
        if duration_seconds <= 0:
            return 0
        billable_minutes = math.ceil(duration_seconds / 60)
        return int(billable_minutes * rate_per_minute_cents)

    def authorize_call(self, account_id: str) -> dict[str, Any]:
        acct = self.get_account(account_id)
        if acct is None:
            return {"allowed": False, "reason": "account_not_found", "balance_cents": 0}
        if acct["status"] != "active":
            return {
                "allowed": False,
                "reason": "account_inactive",
                "balance_cents": acct["balance_cents"],
            }
        plan = PLANS.get(acct["plan_id"], PLANS["free"])
        if acct["balance_cents"] < plan.rate_per_minute_cents:
            return {
                "allowed": False,
                "reason": "insufficient_credits",
                "balance_cents": acct["balance_cents"],
                "min_required_cents": plan.rate_per_minute_cents,
            }
        with self._connect() as conn:
            active_calls = conn.execute(
                "SELECT COUNT(*) AS cnt FROM call_sessions WHERE account_id = ? AND status = 'active'",
                (account_id,),
            ).fetchone()["cnt"]
        if active_calls >= plan.max_concurrent_calls:
            return {
                "allowed": False,
                "reason": "concurrency_limit_reached",
                "active_calls": active_calls,
                "max_concurrent_calls": plan.max_concurrent_calls,
                "balance_cents": acct["balance_cents"],
            }
        max_minutes = acct["balance_cents"] // plan.rate_per_minute_cents
        return {
            "allowed": True,
            "reason": "ok",
            "plan_id": plan.plan_id,
            "rate_per_minute_cents": plan.rate_per_minute_cents,
            "balance_cents": acct["balance_cents"],
            "max_minutes": max_minutes,
        }

    def start_call(
        self, call_id: str, account_id: str, room_name: str
    ) -> dict[str, Any]:
        auth = self.authorize_call(account_id)
        if not auth["allowed"]:
            return {"started": False, **auth}
        now = time.time()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM call_sessions WHERE call_id = ?", (call_id,)
            ).fetchone()
            if existing is not None:
                return {"started": True, "duplicate": True, "call": dict(existing)}
            conn.execute(
                """
                INSERT INTO call_sessions (call_id, account_id, room_name, status, rate_per_minute_cents, started_at)
                VALUES (?, ?, ?, 'active', ?, ?)
                """,
                (call_id, account_id, room_name, auth["rate_per_minute_cents"], now),
            )
            row = conn.execute(
                "SELECT * FROM call_sessions WHERE call_id = ?", (call_id,)
            ).fetchone()
            return {"started": True, "duplicate": False, "call": dict(row)}

    def heartbeat_call(self, call_id: str, elapsed_seconds: int) -> dict[str, Any]:
        with self._connect() as conn:
            call = conn.execute(
                "SELECT * FROM call_sessions WHERE call_id = ?", (call_id,)
            ).fetchone()
            if call is None:
                return {"found": False, "should_terminate": True, "reason": "call_not_found"}
            acct = conn.execute(
                "SELECT balance_cents FROM accounts WHERE account_id = ?",
                (call["account_id"],),
            ).fetchone()
            estimated_cost = self.calculate_call_cost_cents(
                elapsed_seconds, call["rate_per_minute_cents"]
            )
            remaining = int(acct["balance_cents"]) - estimated_cost
            should_terminate = remaining <= 0
            return {
                "found": True,
                "call_id": call_id,
                "elapsed_seconds": elapsed_seconds,
                "estimated_cost_cents": estimated_cost,
                "remaining_cents": max(0, remaining),
                "should_terminate": should_terminate,
                "reason": "zero_balance" if should_terminate else "ok",
            }

    def end_call(self, call_id: str, duration_seconds: int) -> dict[str, Any]:
        now = time.time()
        with self._connect() as conn:
            call = conn.execute(
                "SELECT * FROM call_sessions WHERE call_id = ?", (call_id,)
            ).fetchone()
            if call is None:
                raise KeyError(f"Unknown call_id: {call_id!r}")
            if call["status"] == "completed":
                acct = conn.execute(
                    "SELECT balance_cents FROM accounts WHERE account_id = ?",
                    (call["account_id"],),
                ).fetchone()
                return {
                    "duplicate": True,
                    "call": dict(call),
                    "balance_cents": int(acct["balance_cents"]),
                }
            billed_cents = self.calculate_call_cost_cents(
                duration_seconds, call["rate_per_minute_cents"]
            )
            acct = conn.execute(
                "SELECT balance_cents FROM accounts WHERE account_id = ?",
                (call["account_id"],),
            ).fetchone()
            new_balance = max(0, int(acct["balance_cents"]) - billed_cents)
            actual_deduction = int(acct["balance_cents"]) - new_balance
            conn.execute(
                "UPDATE accounts SET balance_cents = ?, updated_at = ? WHERE account_id = ?",
                (new_balance, now, call["account_id"]),
            )
            conn.execute(
                """
                UPDATE call_sessions
                SET status = 'completed', ended_at = ?, duration_seconds = ?, billed_cents = ?
                WHERE call_id = ?
                """,
                (now, int(duration_seconds), actual_deduction, call_id),
            )
            if actual_deduction > 0:
                conn.execute(
                    """
                    INSERT INTO ledger_entries (account_id, delta_cents, balance_after_cents, reason, idempotency_key, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        call["account_id"],
                        -actual_deduction,
                        new_balance,
                        f"call:{call_id}:{duration_seconds}s",
                        f"call_end:{call_id}",
                        now,
                    ),
                )
            updated_call = conn.execute(
                "SELECT * FROM call_sessions WHERE call_id = ?", (call_id,)
            ).fetchone()
            return {
                "duplicate": False,
                "call": dict(updated_call),
                "billed_cents": actual_deduction,
                "balance_cents": new_balance,
            }

    def record_webhook_event(
        self, event_id: str, provider: str, event_type: str
    ) -> bool:
        """Returns True if newly recorded, False if already processed."""
        now = time.time()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT event_id FROM webhook_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            if existing is not None:
                return False
            conn.execute(
                """
                INSERT INTO webhook_events (event_id, provider, event_type, processed_at)
                VALUES (?, ?, ?, ?)
                """,
                (event_id, provider, event_type, now),
            )
            return True

    def list_ledger(self, account_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, account_id, delta_cents, balance_after_cents, reason, idempotency_key, created_at
                FROM ledger_entries
                WHERE account_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (account_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]
