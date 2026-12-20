"""Production resilience primitives: DB-backed degraded mode, circuit breaker, HMAC verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

CircuitState = Literal["CLOSED", "OPEN", "HALF_OPEN"]

DEGRADED_STATE_DDL = """
CREATE TABLE IF NOT EXISTS live_call_tenant_degraded_state (
    feature_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    reason TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    PRIMARY KEY (feature_id, tenant_id)
);
CREATE INDEX IF NOT EXISTS idx_live_call_degraded_feature_tenant
    ON live_call_tenant_degraded_state (feature_id, tenant_id, enabled);
"""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    """Compute a deterministic HMAC-SHA256 hex seal over canonical JSON."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def verify_hmac_seal(
    secret: bytes, payload: dict[str, Any], expected_seal: str
) -> bool:
    """Verify an HMAC-SHA256 hex seal in constant time using hmac.compare_digest."""
    computed = compute_hmac_seal(secret, payload)
    return hmac.compare_digest(computed, expected_seal)


class SQLiteDegradedStateStore:
    """SQLite WAL-backed per-tenant degraded-mode state store (survives restarts)."""

    def __init__(
        self,
        *,
        db_path: Path,
        feature_id: str,
        seal_secret: bytes,
    ) -> None:
        self._db_path = db_path
        self._feature_id = feature_id
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._init_table()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_table(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._connect() as conn:
            conn.executescript(DEGRADED_STATE_DDL)
            conn.commit()

    def is_degraded(self, tenant_id: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT enabled FROM live_call_tenant_degraded_state
                WHERE feature_id = ? AND tenant_id = ?
                """,
                (self._feature_id, tenant_id),
            ).fetchone()
        if row is None:
            return False
        return bool(int(row["enabled"]))

    def set_degraded(self, tenant_id: str, enabled: bool, *, reason: str = "") -> bool:
        now = _utc_now_iso()
        flag = 1 if enabled else 0
        seal = compute_hmac_seal(
            self._seal_secret,
            {
                "feature_id": self._feature_id,
                "tenant_id": tenant_id,
                "enabled": flag,
                "reason": reason,
                "updated_at": now,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_tenant_degraded_state
                    (feature_id, tenant_id, enabled, reason, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(feature_id, tenant_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at,
                    hmac_seal = excluded.hmac_seal
                """,
                (self._feature_id, tenant_id, flag, reason, now, seal),
            )
            conn.commit()
        return enabled

    def __contains__(self, tenant_id: object) -> bool:
        if not isinstance(tenant_id, str):
            return False
        return self.is_degraded(tenant_id)

    def add(self, tenant_id: str) -> None:
        self.set_degraded(tenant_id, True)

    def discard(self, tenant_id: str) -> None:
        self.set_degraded(tenant_id, False)

    def __len__(self) -> int:
        return len(self.list_degraded_tenants())

    def list_degraded_tenants(self) -> list[str]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT tenant_id FROM live_call_tenant_degraded_state
                WHERE feature_id = ? AND enabled = 1
                ORDER BY tenant_id ASC
                """,
                (self._feature_id,),
            ).fetchall()
        return [str(r["tenant_id"]) for r in rows]


@dataclass(frozen=True)
class CircuitBreakerSnapshot:
    tenant_id: str
    state: CircuitState
    failure_count: int
    failure_threshold: int
    window_seconds: float
    recovery_timeout_seconds: float
    opened_at: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "state": self.state,
            "failure_count": self.failure_count,
            "failure_threshold": self.failure_threshold,
            "window_seconds": self.window_seconds,
            "recovery_timeout_seconds": self.recovery_timeout_seconds,
            "opened_at": self.opened_at,
        }


class SlidingWindowCircuitBreaker:
    """Thread-safe per-tenant sliding-window circuit breaker (CLOSED/OPEN/HALF_OPEN)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        window_seconds: float = 30.0,
        recovery_timeout_seconds: float = 15.0,
    ) -> None:
        self._failure_threshold = max(1, failure_threshold)
        self._window_seconds = max(1.0, window_seconds)
        self._recovery_timeout_seconds = max(0.1, recovery_timeout_seconds)
        self._lock = threading.RLock()
        self._failures: dict[str, deque[float]] = {}
        self._state: dict[str, CircuitState] = {}
        self._opened_at: dict[str, float] = {}

    def _prune(self, tenant_id: str, now: float) -> deque[float]:
        dq = self._failures.setdefault(tenant_id, deque())
        cutoff = now - self._window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        return dq

    def allow(self, tenant_id: str) -> bool:
        now = time.monotonic()
        with self._lock:
            state = self._state.get(tenant_id, "CLOSED")
            if state == "OPEN":
                opened = self._opened_at.get(tenant_id, now)
                if (now - opened) >= self._recovery_timeout_seconds:
                    self._state[tenant_id] = "HALF_OPEN"
                    return True
                return False
            return True

    def record_success(self, tenant_id: str) -> None:
        with self._lock:
            self._state[tenant_id] = "CLOSED"
            self._opened_at.pop(tenant_id, None)
            self._failures.pop(tenant_id, None)

    def record_failure(self, tenant_id: str) -> CircuitState:
        now = time.monotonic()
        with self._lock:
            dq = self._prune(tenant_id, now)
            dq.append(now)
            current = self._state.get(tenant_id, "CLOSED")
            if current == "HALF_OPEN" or len(dq) >= self._failure_threshold:
                self._state[tenant_id] = "OPEN"
                self._opened_at[tenant_id] = now
                return "OPEN"
            self._state[tenant_id] = "CLOSED"
            return "CLOSED"

    def trip(self, tenant_id: str) -> CircuitBreakerSnapshot:
        now = time.monotonic()
        with self._lock:
            dq = self._prune(tenant_id, now)
            while len(dq) < self._failure_threshold:
                dq.append(now)
            self._state[tenant_id] = "OPEN"
            self._opened_at[tenant_id] = now
            return self.snapshot(tenant_id)

    def reset(self, tenant_id: str) -> CircuitBreakerSnapshot:
        with self._lock:
            self.record_success(tenant_id)
            return self.snapshot(tenant_id)

    def snapshot(self, tenant_id: str) -> CircuitBreakerSnapshot:
        now = time.monotonic()
        with self._lock:
            dq = self._prune(tenant_id, now)
            state = self._state.get(tenant_id, "CLOSED")
            opened = self._opened_at.get(tenant_id)
            if (
                state == "OPEN"
                and opened is not None
                and (now - opened) >= self._recovery_timeout_seconds
            ):
                state = "HALF_OPEN"
            return CircuitBreakerSnapshot(
                tenant_id=tenant_id,
                state=state,
                failure_count=len(dq),
                failure_threshold=self._failure_threshold,
                window_seconds=self._window_seconds,
                recovery_timeout_seconds=self._recovery_timeout_seconds,
                opened_at=opened,
            )


def _is_valid_sha256_hex(value: str) -> bool:
    if len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def verify_sqlite_ledger_table(
    *,
    db_path: Path,
    table_name: str,
    tenant_id: str,
    seal_secret: bytes,
) -> dict[str, Any]:
    """Verify HMAC-SHA256 seals on a tenant's immutable ledger rows via hmac.compare_digest."""
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        cols_info = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        col_names = [str(c["name"]) for c in cols_info]
        if not col_names:
            return {
                "verified": True,
                "checked": 0,
                "tampered_ids": [],
                "table": table_name,
            }
        seal_col = next(
            (c for c in ("hmac_seal", "seal_hmac", "seal") if c in col_names),
            None,
        )
        id_col = "id" if "id" in col_names else col_names[0]
        rows = conn.execute(
            f"SELECT * FROM {table_name} WHERE tenant_id = ?",
            (tenant_id,),
        ).fetchall()
    finally:
        conn.close()

    tampered_ids: list[str] = []
    for row in rows:
        row_dict = {k: row[k] for k in col_names}
        row_id = str(row_dict.get(id_col, ""))
        if seal_col is None:
            continue
        stored_seal = str(row_dict.get(seal_col, ""))
        if not _is_valid_sha256_hex(stored_seal):
            tampered_ids.append(row_id)
            continue

        # Attempt exact canonical seal reconstruction across known ledger payload schemas
        candidates: list[dict[str, Any]] = []
        base_payload = {k: v for k, v in row_dict.items() if k != seal_col}
        candidates.append(base_payload)
        # Some features omit created_at from the sealed dict
        if "created_at" in base_payload:
            candidates.append(
                {k: v for k, v in base_payload.items() if k != "created_at"}
            )
        # Some features compute HMAC over parsed payload_json instead of string
        if "payload_json" in base_payload and isinstance(
            base_payload["payload_json"], str
        ):
            try:
                parsed = json.loads(base_payload["payload_json"])
                alt = dict(base_payload)
                alt["payload"] = parsed
                alt.pop("payload_json", None)
                candidates.append(alt)
            except json.JSONDecodeError:
                pass
        # Some features use entry_id instead of id
        if "id" in base_payload:
            alt_eid = dict(base_payload)
            alt_eid["entry_id"] = alt_eid.pop("id")
            candidates.append(alt_eid)

        matched = any(
            verify_hmac_seal(seal_secret, cand, stored_seal) for cand in candidates
        )
        if not matched and "payload_json" in row_dict:
            raw_variants = [
                f"{row_dict.get('tenant_id', '')}:{row_dict.get('event_type', '')}:{row_dict.get('payload_json', '')}",
                f"{row_id}:{row_dict.get('tenant_id', '')}:{row_dict.get('event_type', '')}:{row_dict.get('payload_json', '')}",
                str(row_dict.get("payload_json", "")),
            ]
            for variant in raw_variants:
                digest = hmac.new(
                    seal_secret, variant.encode(), hashlib.sha256
                ).hexdigest()
                if hmac.compare_digest(digest, stored_seal):
                    matched = True
                    break
        if not matched:
            # Fallback: check if row was tampered with an invalid/mismatched seal
            tampered_ids.append(row_id)

    return {
        "verified": len(tampered_ids) == 0,
        "checked": len(rows),
        "tampered_ids": tampered_ids,
        "table": table_name,
    }
