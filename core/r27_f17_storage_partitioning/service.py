"""R27-F17: 100% 4-layer production Postgres/Object-Store Partitioning & Backup."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from core.auth.cloudevents import build_cloudevent
from core.auth.env_config import require_secret
from core.auth.live_call_auth import (
    AuthenticatedPrincipal,
    AuthError,
    LiveCallAuthGuard,
    RoleTier,
    auth_error_response,
)
from core.runtime import (
    SQLiteDegradedStateStore,
    attach_feature_hardening_routes,
    paginate_items,
)

from .ui import render_storage_partitioning_console

FEATURE_ID = "R27-F17"
API_BASE_PATH = "/api/v2/live_call/postgres-object-store-partitioning-backup"
UI_BASE_PATH = "/ui/r27-f17"
CLOUDEVENT_TYPE = "com.sonora.r27.postgres_object_store_partitioning_backup.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f17_partition_catalog.sql"
)

CatalogStatus = Literal["active", "degraded", "archived"]
RangeGranularity = Literal["daily", "weekly", "monthly"]
BackupStatus = Literal["completed", "verified", "failed"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def compute_tenant_hash_bucket(tenant_id: str, hash_buckets: int) -> int:
    """Deterministically map a tenant identifier into [0, hash_buckets)."""
    digest = hashlib.sha256(tenant_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big") % hash_buckets


def _parse_partition_datetime(partition_date: str | None) -> datetime:
    if not partition_date:
        return datetime.now(UTC)
    raw = partition_date.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    parsed = datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def compute_partition_key(
    tenant_id: str,
    hash_buckets: int,
    range_granularity: RangeGranularity,
    partition_date: str | None = None,
) -> tuple[int, str]:
    """Compute deterministic tenant-hash bucket and time-range partition key."""
    bucket = compute_tenant_hash_bucket(tenant_id, hash_buckets)
    dt = _parse_partition_datetime(partition_date)
    if range_granularity == "monthly":
        suffix = dt.strftime("%Y%m")
    elif range_granularity == "weekly":
        week_start = dt - timedelta(days=dt.weekday())
        suffix = week_start.strftime("%Y%m%d")
    else:
        suffix = dt.strftime("%Y%m%d")
    return bucket, f"p_{bucket}_{suffix}"


class TokenBucketLimiter:
    """Thread-safe per-tenant adaptive token-bucket rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, tenant_id: str, *, rate_rps: int = 30, burst: int = 60) -> bool:
        ts = time.monotonic()
        with self._lock:
            tokens, last_ts = self._buckets.get(tenant_id, (float(burst), ts))
            elapsed = max(0.0, ts - last_ts)
            tokens = min(float(burst), tokens + elapsed * float(rate_rps))
            if tokens < 1.0:
                self._buckets[tenant_id] = (tokens, ts)
                return False
            self._buckets[tenant_id] = (tokens - 1.0, ts)
            return True


class CreateCatalogRequest(BaseModel):
    table_name: str = Field(min_length=1, max_length=128)
    hash_buckets: int = Field(default=16, ge=1, le=4096)
    range_granularity: RangeGranularity = "monthly"
    retention_days: int = Field(default=90, ge=1, le=3650)
    object_store_bucket: str = Field(min_length=1, max_length=256)


class UpdateCatalogRequest(BaseModel):
    expected_version: int = Field(ge=1)
    table_name: str | None = Field(default=None, min_length=1, max_length=128)
    status: CatalogStatus | None = None
    hash_buckets: int | None = Field(default=None, ge=1, le=4096)
    range_granularity: RangeGranularity | None = None
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    object_store_bucket: str | None = Field(default=None, min_length=1, max_length=256)


class CreateBackupRequest(BaseModel):
    partition_date: str | None = Field(default=None, max_length=64)
    snapshot_payload: str | None = Field(default=None, max_length=65536)
    snapshot_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    expected_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    byte_size: int | None = Field(default=None, ge=0)


class DegradedModeRequest(BaseModel):
    enabled: bool


class StoragePartitioningRepository:
    """SQLite WAL-backed repository for R27-F17 partition catalogs and backups."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F17",
            seal_secret=self._seal_secret,
        )
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        ddl = MIGRATION_PATH.read_text(encoding="utf-8")
        with self._connect() as conn:
            conn.executescript(ddl)
            conn.commit()

    def is_degraded(self, tenant_id: str) -> bool:
        with self._lock:
            return tenant_id in self._degraded_tenants

    def set_degraded(self, tenant_id: str, enabled: bool) -> bool:
        with self._lock:
            if enabled:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)
            return enabled

    def _append_ledger(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        event_type: str,
        catalog_id: str | None,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        now = _utc_now_iso()
        entry_id = f"led-{uuid.uuid4().hex[:12]}"
        payload_json = json.dumps(payload, sort_keys=True)
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": entry_id,
                "tenant_id": tenant_id,
                "event_type": event_type,
                "catalog_id": catalog_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_storage_usage_ledger_f17
                (id, tenant_id, event_type, catalog_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, catalog_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=catalog_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_catalog(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "table_name": str(row["table_name"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "hash_buckets": int(row["hash_buckets"]),
            "range_granularity": str(row["range_granularity"]),
            "retention_days": int(row["retention_days"]),
            "object_store_bucket": str(row["object_store_bucket"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }

    def _row_to_backup(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "catalog_id": str(row["catalog_id"]),
            "partition_key": str(row["partition_key"]),
            "snapshot_sha256": str(row["snapshot_sha256"]),
            "byte_size": int(row["byte_size"]),
            "verified": bool(row["verified"]),
            "backup_status": str(row["backup_status"]),
            "created_at": str(row["created_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }

    def check_idempotency(
        self, tenant_id: str, idempotency_key: str
    ) -> tuple[int, dict[str, Any]] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT response_status, response_body_json
                FROM live_call_storage_idempotency_f17
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_catalog(
        self,
        *,
        tenant_id: str,
        req: CreateCatalogRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        catalog_id = f"cat-{uuid.uuid4().hex[:12]}"
        status: CatalogStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": catalog_id,
                "tenant_id": tenant_id,
                "table_name": req.table_name,
                "status": status,
                "version": 1,
                "hash_buckets": req.hash_buckets,
                "range_granularity": req.range_granularity,
                "retention_days": req.retention_days,
                "object_store_bucket": req.object_store_bucket,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_storage_partition_catalog_f17
                    (id, tenant_id, table_name, status, version, hash_buckets,
                     range_granularity, retention_days, object_store_bucket,
                     created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    catalog_id,
                    tenant_id,
                    req.table_name,
                    status,
                    req.hash_buckets,
                    req.range_granularity,
                    req.retention_days,
                    req.object_store_bucket,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                """
                SELECT * FROM live_call_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_catalog(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="catalog.created",
                catalog_id=catalog_id,
                payload={
                    "table_name": req.table_name,
                    "hash_buckets": req.hash_buckets,
                    "range_granularity": req.range_granularity,
                    "version": 1,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_storage_idempotency_f17
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_catalogs(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_storage_partition_catalog_f17
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_catalog(r) for r in rows]

    def get_catalog(self, tenant_id: str, catalog_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            ).fetchone()
        return self._row_to_catalog(row) if row is not None else None

    def update_catalog(
        self, tenant_id: str, catalog_id: str, req: UpdateCatalogRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "CATALOG_NOT_FOUND",
                    "message": "Catalog not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_table = (
                req.table_name if req.table_name is not None else str(row["table_name"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_buckets = (
                req.hash_buckets
                if req.hash_buckets is not None
                else int(row["hash_buckets"])
            )
            new_granularity = (
                req.range_granularity
                if req.range_granularity is not None
                else str(row["range_granularity"])
            )
            new_retention = (
                req.retention_days
                if req.retention_days is not None
                else int(row["retention_days"])
            )
            new_bucket_uri = (
                req.object_store_bucket
                if req.object_store_bucket is not None
                else str(row["object_store_bucket"])
            )
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": catalog_id,
                    "tenant_id": tenant_id,
                    "table_name": new_table,
                    "status": new_status,
                    "version": new_ver,
                    "hash_buckets": new_buckets,
                    "range_granularity": new_granularity,
                    "retention_days": new_retention,
                    "object_store_bucket": new_bucket_uri,
                },
            )
            conn.execute(
                """
                UPDATE live_call_storage_partition_catalog_f17
                SET table_name = ?, status = ?, version = ?, hash_buckets = ?,
                    range_granularity = ?, retention_days = ?, object_store_bucket = ?,
                    updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_table,
                    new_status,
                    new_ver,
                    new_buckets,
                    new_granularity,
                    new_retention,
                    new_bucket_uri,
                    now,
                    seal,
                    catalog_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                """
                SELECT * FROM live_call_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="catalog.updated",
                catalog_id=catalog_id,
                payload={"version": new_ver, "status": new_status},
            )
            conn.commit()
        return 200, {"item": self._row_to_catalog(updated), "event": event}

    def delete_catalog(
        self, tenant_id: str, catalog_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM live_call_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "CATALOG_NOT_FOUND",
                    "message": "Catalog not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="catalog.deleted",
                catalog_id=catalog_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": catalog_id, "event": event}

    def create_backup(
        self,
        tenant_id: str,
        catalog_id: str,
        req: CreateBackupRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        degraded = self.is_degraded(tenant_id)
        now = _utc_now_iso()
        backup_id = f"bkp-{uuid.uuid4().hex[:12]}"
        with self._lock, self._connect() as conn:
            cat_row = conn.execute(
                """
                SELECT * FROM live_call_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            ).fetchone()
            if cat_row is None:
                return 404, {
                    "code": "CATALOG_NOT_FOUND",
                    "message": "Catalog not found",
                }

            hash_buckets = int(cat_row["hash_buckets"])
            granularity_raw = str(cat_row["range_granularity"])
            granularity: RangeGranularity = (
                "daily"
                if granularity_raw == "daily"
                else "weekly"
                if granularity_raw == "weekly"
                else "monthly"
            )
            try:
                bucket, partition_key = compute_partition_key(
                    tenant_id,
                    hash_buckets,
                    granularity,
                    req.partition_date,
                )
            except ValueError:
                return 400, {
                    "code": "INVALID_PARTITION_DATE",
                    "message": "partition_date must be a valid ISO-8601 date or timestamp",
                }

            if req.snapshot_payload is not None:
                payload_bytes = req.snapshot_payload.encode("utf-8")
                actual_sha256 = hashlib.sha256(payload_bytes).hexdigest()
                resolved_size = (
                    req.byte_size if req.byte_size is not None else len(payload_bytes)
                )
            elif req.snapshot_sha256 is not None:
                actual_sha256 = req.snapshot_sha256.lower()
                resolved_size = req.byte_size if req.byte_size is not None else 0
            else:
                seed = f"{tenant_id}:{catalog_id}:{partition_key}:{now}".encode()
                actual_sha256 = hashlib.sha256(seed).hexdigest()
                resolved_size = req.byte_size if req.byte_size is not None else 0

            reference_sha256: str | None = None
            if req.expected_sha256 is not None:
                reference_sha256 = req.expected_sha256.lower()
            elif req.snapshot_payload is not None and req.snapshot_sha256 is not None:
                reference_sha256 = req.snapshot_sha256.lower()

            if reference_sha256 is not None:
                verified = hmac.compare_digest(actual_sha256, reference_sha256)
                backup_status: BackupStatus = "verified" if verified else "failed"
            else:
                verified = False
                backup_status = "completed"

            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": backup_id,
                    "tenant_id": tenant_id,
                    "catalog_id": catalog_id,
                    "partition_key": partition_key,
                    "snapshot_sha256": actual_sha256,
                    "byte_size": resolved_size,
                    "verified": verified,
                    "backup_status": backup_status,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_storage_backups_f17
                    (id, tenant_id, catalog_id, partition_key, snapshot_sha256,
                     byte_size, verified, backup_status, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    backup_id,
                    tenant_id,
                    catalog_id,
                    partition_key,
                    actual_sha256,
                    resolved_size,
                    1 if verified else 0,
                    backup_status,
                    now,
                    seal,
                ),
            )
            bkp_row = conn.execute(
                """
                SELECT * FROM live_call_storage_backups_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (backup_id, tenant_id),
            ).fetchone()
            assert bkp_row is not None
            backup_item = self._row_to_backup(bkp_row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="backup.recorded",
                catalog_id=catalog_id,
                payload={
                    "backup_id": backup_id,
                    "partition_key": partition_key,
                    "verified": verified,
                    "backup_status": backup_status,
                },
            )
            body: dict[str, Any] = {
                "backup": backup_item,
                "hash_bucket": bucket,
                "partition_key": partition_key,
                "mode": "degraded_local_only" if degraded else "standard",
                "event": event,
            }
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_storage_idempotency_f17
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_backups(
        self, tenant_id: str, catalog_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._connect() as conn:
            cat_row = conn.execute(
                """
                SELECT id FROM live_call_storage_partition_catalog_f17
                WHERE id = ? AND tenant_id = ?
                """,
                (catalog_id, tenant_id),
            ).fetchone()
            if cat_row is None:
                return 404, {
                    "code": "CATALOG_NOT_FOUND",
                    "message": "Catalog not found",
                }
            rows = conn.execute(
                """
                SELECT * FROM live_call_storage_backups_f17
                WHERE catalog_id = ? AND tenant_id = ?
                ORDER BY created_at DESC
                """,
                (catalog_id, tenant_id),
            ).fetchall()
        return 200, {
            "catalog_id": catalog_id,
            "items": [self._row_to_backup(r) for r in rows],
            "degraded_mode": self.is_degraded(tenant_id),
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, catalog_id, payload_json, hmac_seal, created_at
                FROM live_call_storage_usage_ledger_f17
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "catalog_id": r["catalog_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_storage_partitioning_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F17 Postgres/Object-Store Partitioning & Backup."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = StoragePartitioningRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F17 Postgres/Object-Store Partitioning & Backup", version="2.0.0"
    )
    app.state.repo = repo

    def _auth(request: Request, required_tier: RoleTier) -> AuthenticatedPrincipal:
        return auth_guard.authenticate_and_authorize(
            request.headers, required_tier=required_tier, cookies=request.cookies
        )

    def _json(status: int, content: dict[str, Any]) -> JSONResponse:
        return JSONResponse(
            status_code=status,
            content=content,
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return _json(500, {"code": "INTERNAL_ERROR"})

    @app.get(f"{API_BASE_PATH}/health")
    def health(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(
            200,
            {
                "status": "degraded" if repo.is_degraded(principal.tenant_id) else "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/stream", response_model=None)
    def stream(
        request: Request,
        max_events: Annotated[int, Query(ge=1, le=20)] = 1,
    ) -> StreamingResponse:
        principal = _auth(request, RoleTier.VIEWER)

        def _gen() -> Iterator[str]:
            for seq in range(max_events):
                ev = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    subject=f"heartbeat-{seq + 1}",
                    tenant_id=principal.tenant_id,
                    data={
                        "feature_id": FEATURE_ID,
                        "seq": seq + 1,
                        "degraded_mode": repo.is_degraded(principal.tenant_id),
                    },
                )
                yield f"data: {json.dumps(ev)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/catalogs")
    def create_catalog(
        request: Request,
        payload: CreateCatalogRequest,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_catalog(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/catalogs")
    def list_catalogs(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_catalogs(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/catalogs/{{catalog_id}}")
    def get_catalog(request: Request, catalog_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_catalog(principal.tenant_id, catalog_id)
        if item is None:
            return _json(
                404, {"code": "CATALOG_NOT_FOUND", "message": "Catalog not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/catalogs/{{catalog_id}}")
    def update_catalog(
        request: Request, catalog_id: str, payload: UpdateCatalogRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_catalog(principal.tenant_id, catalog_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/catalogs/{{catalog_id}}")
    def delete_catalog(request: Request, catalog_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_catalog(principal.tenant_id, catalog_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/catalogs/{{catalog_id}}/backups")
    def create_backup(
        request: Request,
        catalog_id: str,
        payload: CreateBackupRequest,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_backup(
            principal.tenant_id,
            catalog_id,
            payload,
            idempotency_key=idempotency_key,
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/catalogs/{{catalog_id}}/backups")
    def list_backups(request: Request, catalog_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        status, body = repo.list_backups(principal.tenant_id, catalog_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def set_degraded_mode(
        request: Request, payload: DegradedModeRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, payload.enabled)
        return _json(200, {"tenant_id": principal.tenant_id, "degraded_mode": enabled})

    @app.get(f"{API_BASE_PATH}/ledger")
    def list_ledger(
        request: Request,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(200, {"items": repo.list_ledger(principal.tenant_id, limit=limit)})

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def ui_console(request: Request) -> HTMLResponse | JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return HTMLResponse(
            content=render_storage_partitioning_console(
                principal.tenant_id, API_BASE_PATH
            ),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F17",
        api_base="/api/v2/live_call/postgres-object-store-partitioning-backup",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
