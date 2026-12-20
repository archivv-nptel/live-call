"""SQLite WAL / Postgres-compatible DB repository for API key and tenant membership auth."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path

from .live_call_auth import AuthenticatedPrincipal

AUTH_MIGRATION_PATH = (
    Path(__file__).resolve().parent / "migrations" / "001_live_call_auth_tables.sql"
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def hash_api_key(raw_api_key: str) -> str:
    """Compute SHA-256 hex digest of an API key (plaintext keys are never stored)."""
    return hashlib.sha256(raw_api_key.strip().encode("utf-8")).hexdigest()


class SQLiteAuthRepository:
    """Durable SQLite WAL repository for ``live_call_auth_api_keys`` and ``live_call_auth_memberships``."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        sql = AUTH_MIGRATION_PATH.read_text(encoding="utf-8")
        with self._lock, self._connect() as conn:
            conn.executescript(sql)

    def create_api_key(
        self,
        *,
        raw_api_key: str,
        tenant_id: str,
        actor_id: str,
        roles: list[str] | frozenset[str],
        label: str = "service-key",
    ) -> str:
        cleaned = raw_api_key.strip()
        if len(cleaned) < 16:
            raise ValueError("API key must be at least 16 characters.")
        key_id = f"key-{uuid.uuid4().hex[:12]}"
        digest = hash_api_key(cleaned)
        roles_json = json.dumps(sorted({r.strip() for r in roles if r.strip()}))
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_auth_api_keys (
                    key_id, key_hash, tenant_id, actor_id, roles_json, label, revoked_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (key_id, digest, tenant_id, actor_id, roles_json, label, now),
            )
            conn.commit()
        return key_id

    def revoke_api_key(self, key_id: str) -> bool:
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE live_call_auth_api_keys
                SET revoked_at = ?
                WHERE key_id = ? AND revoked_at IS NULL
                """,
                (now, key_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def lookup_api_key_by_hash(self, key_digest: str) -> AuthenticatedPrincipal | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT key_id, tenant_id, actor_id, roles_json, revoked_at
                FROM live_call_auth_api_keys
                WHERE key_hash = ?
                """,
                (key_digest,),
            ).fetchone()
        if row is None or row["revoked_at"] is not None:
            return None
        parsed_roles = json.loads(str(row["roles_json"]))
        return AuthenticatedPrincipal(
            tenant_id=str(row["tenant_id"]),
            actor_id=str(row["actor_id"]),
            roles=frozenset(str(r) for r in parsed_roles),
            auth_method="db_api_key",
            token_id=str(row["key_id"]),
        )

    def upsert_membership(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        roles: list[str] | frozenset[str],
        status: str = "active",
    ) -> None:
        roles_json = json.dumps(sorted({r.strip() for r in roles if r.strip()}))
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_auth_memberships (
                    tenant_id, actor_id, roles_json, status, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, actor_id) DO UPDATE SET
                    roles_json = excluded.roles_json,
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (tenant_id, actor_id, roles_json, status, now),
            )
            conn.commit()

    def get_membership(
        self, tenant_id: str, actor_id: str
    ) -> tuple[str, frozenset[str]] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT status, roles_json
                FROM live_call_auth_memberships
                WHERE tenant_id = ? AND actor_id = ?
                """,
                (tenant_id, actor_id),
            ).fetchone()
        if row is None:
            return None
        parsed_roles = json.loads(str(row["roles_json"]))
        return str(row["status"]), frozenset(str(r) for r in parsed_roles)
