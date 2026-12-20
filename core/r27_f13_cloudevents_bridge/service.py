"""R27-F13: 100% 4-layer production R03 CloudEvents & Durable Workflow Bridge service."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import Body, FastAPI, Header, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from core.auth.cloudevents import TenantTokenBucketLimiter, build_cloudevent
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

from .ui import ALLOWED_UI_STATES, render_cloudevents_bridge_console

FEATURE_ID = "R27-F13"
API_BASE_PATH = "/api/v2/live_call/r03-cloudevents-durable-workflow-bridge"
UI_BASE_PATH = "/ui/r27-f13"
CLOUDEVENT_TYPE = "com.sonora.r27.r03_cloudevents_durable_workflow_bridge.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f13_cloudevents_outbox.sql"
)

WorkflowStatus = Literal["active", "degraded", "archived"]
DeliveryStatus = Literal["pending", "dispatched", "dead_letter"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def validate_webhook_url(url: str) -> str:
    """Validate that a workflow webhook URL uses strict HTTPS with a valid hostname."""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        raise ValueError(
            "INVALID_WEBHOOK_URL: target_webhook_url must start with https:// and include a valid hostname"
        )
    return cleaned


def sign_webhook_payload(secret: bytes, payload_json: str, timestamp: str) -> str:
    """Generate an HMAC-SHA256 webhook signature header value."""
    signed_content = f"{timestamp}.{payload_json}".encode()
    digest = hmac.new(secret, signed_content, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def verify_webhook_signature(
    secret: bytes, payload_json: str, timestamp: str, signature_header: str
) -> bool:
    """Verify an HMAC-SHA256 webhook signature header using constant-time comparison."""
    expected = sign_webhook_payload(secret, payload_json, timestamp)
    return hmac.compare_digest(expected, signature_header)


class WorkflowCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    target_webhook_url: str = Field(min_length=8, max_length=2048)
    retry_limit: int = Field(default=3, ge=1, le=20)
    backoff_ms: int = Field(default=250, ge=0, le=60000)


class WorkflowUpdateRequest(BaseModel):
    expected_version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=2, max_length=160)
    target_webhook_url: str | None = Field(default=None, min_length=8, max_length=2048)
    retry_limit: int | None = Field(default=None, ge=1, le=20)
    backoff_ms: int | None = Field(default=None, ge=0, le=60000)
    status: WorkflowStatus | None = None


class OutboxEventCreateRequest(BaseModel):
    event_type: str = Field(default=CLOUDEVENT_TYPE, min_length=3, max_length=160)
    source: str = Field(default="/live-call/r27-f13", min_length=1, max_length=256)
    subject: str | None = Field(default=None, min_length=1, max_length=160)
    data: dict[str, Any] = Field(default_factory=dict)


class OutboxDispatchRequest(BaseModel):
    max_batch: int = Field(default=50, ge=1, le=200)
    simulate_failure: bool = False
    failure_reason: str = Field(default="", max_length=256)


class DegradedModeRequest(BaseModel):
    enabled: bool | None = None
    degraded: bool | None = None

    def resolved_enabled(self) -> bool | None:
        if self.enabled is not None:
            return self.enabled
        return self.degraded


class CloudEventsBridgeRepository:
    """SQLite WAL-backed durable repository for R27-F13."""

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
        sql = MIGRATION_PATH.read_text(encoding="utf-8")
        with self._lock, self._connect() as conn:
            conn.executescript(sql)

    def get_idempotency(
        self, tenant_id: str, idempotency_key: str
    ) -> tuple[int, dict[str, Any]] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT response_status, response_body_json
                FROM live_call_cloudevents_idempotency_f13
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_workflow(
        self,
        *,
        record: dict[str, Any],
        ledger_entry: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        hydrated = self._hydrate_workflow(record)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_cloudevents_workflows_f13 (
                    id, tenant_id, name, status, version,
                    target_webhook_url, retry_limit, backoff_ms,
                    created_at, updated_at, hmac_seal
                ) VALUES (
                    :id, :tenant_id, :name, :status, :version,
                    :target_webhook_url, :retry_limit, :backoff_ms,
                    :created_at, :updated_at, :hmac_seal
                )
                """,
                record,
            )
            self._insert_ledger(conn, ledger_entry)
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_cloudevents_idempotency_f13 (
                        tenant_id, idempotency_key, response_status,
                        response_body_json, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        record["tenant_id"],
                        idempotency_key,
                        201,
                        json.dumps(hydrated, sort_keys=True, separators=(",", ":")),
                        record["created_at"],
                    ),
                )
            conn.commit()
        return hydrated

    def get_workflow(self, tenant_id: str, workflow_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_cloudevents_workflows_f13
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, workflow_id),
            ).fetchone()
        if row is None:
            return None
        return self._hydrate_workflow(dict(row))

    def list_workflows(
        self, tenant_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_cloudevents_workflows_f13
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, id ASC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, limit, offset),
            ).fetchall()
        return [self._hydrate_workflow(dict(r)) for r in rows]

    def update_workflow(
        self,
        *,
        tenant_id: str,
        workflow_id: str,
        expected_version: int,
        updated_fields: dict[str, Any],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE live_call_cloudevents_workflows_f13
                SET name = :name,
                    status = :status,
                    version = :version,
                    target_webhook_url = :target_webhook_url,
                    retry_limit = :retry_limit,
                    backoff_ms = :backoff_ms,
                    updated_at = :updated_at,
                    hmac_seal = :hmac_seal
                WHERE tenant_id = :tenant_id
                  AND id = :id
                  AND version = :expected_version
                """,
                {
                    **updated_fields,
                    "tenant_id": tenant_id,
                    "id": workflow_id,
                    "expected_version": expected_version,
                },
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return None
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self.get_workflow(tenant_id, workflow_id)

    def delete_workflow(
        self,
        *,
        tenant_id: str,
        workflow_id: str,
        ledger_entry: dict[str, Any],
    ) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM live_call_cloudevents_workflows_f13
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, workflow_id),
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return False
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
            return True

    def enqueue_outbox_event(
        self,
        *,
        outbox_record: dict[str, Any],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_cloudevents_outbox_f13 (
                    id, tenant_id, workflow_id, cloudevent_id, event_type,
                    source, payload_json, delivery_status, attempts,
                    last_error, created_at, updated_at, hmac_seal
                ) VALUES (
                    :id, :tenant_id, :workflow_id, :cloudevent_id, :event_type,
                    :source, :payload_json, :delivery_status, :attempts,
                    :last_error, :created_at, :updated_at, :hmac_seal
                )
                """,
                outbox_record,
            )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self._hydrate_outbox(outbox_record)

    def list_outbox(
        self,
        tenant_id: str,
        *,
        delivery_status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if delivery_status is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM live_call_cloudevents_outbox_f13
                    WHERE tenant_id = ? AND delivery_status = ?
                    ORDER BY created_at ASC, id ASC
                    LIMIT ?
                    """,
                    (tenant_id, delivery_status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM live_call_cloudevents_outbox_f13
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC, id ASC
                    LIMIT ?
                    """,
                    (tenant_id, limit),
                ).fetchall()
        return [self._hydrate_outbox(dict(r)) for r in rows]

    def list_pending_outbox_with_workflow(
        self, tenant_id: str, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    o.*,
                    w.target_webhook_url AS workflow_target_webhook_url,
                    w.retry_limit AS workflow_retry_limit,
                    w.backoff_ms AS workflow_backoff_ms,
                    w.status AS workflow_status
                FROM live_call_cloudevents_outbox_f13 AS o
                INNER JOIN live_call_cloudevents_workflows_f13 AS w
                    ON o.tenant_id = w.tenant_id AND o.workflow_id = w.id
                WHERE o.tenant_id = ? AND o.delivery_status = 'pending'
                ORDER BY o.created_at ASC, o.id ASC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def update_outbox_delivery(
        self,
        *,
        tenant_id: str,
        outbox_id: str,
        delivery_status: DeliveryStatus,
        attempts: int,
        last_error: str,
        updated_at: str,
        hmac_seal: str,
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE live_call_cloudevents_outbox_f13
                SET delivery_status = ?,
                    attempts = ?,
                    last_error = ?,
                    updated_at = ?,
                    hmac_seal = ?
                WHERE tenant_id = ? AND id = ?
                """,
                (
                    delivery_status,
                    attempts,
                    last_error,
                    updated_at,
                    hmac_seal,
                    tenant_id,
                    outbox_id,
                ),
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return None
            self._insert_ledger(conn, ledger_entry)
            row = conn.execute(
                """
                SELECT * FROM live_call_cloudevents_outbox_f13
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, outbox_id),
            ).fetchone()
            conn.commit()
        return self._hydrate_outbox(dict(row)) if row is not None else None

    def count_outbox_for_workflow(self, tenant_id: str, workflow_id: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM live_call_cloudevents_outbox_f13
                WHERE tenant_id = ? AND workflow_id = ?
                """,
                (tenant_id, workflow_id),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def list_ledger(self, tenant_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_cloudevents_ledger_f13
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            rd = dict(row)
            out.append(
                {
                    "id": rd["id"],
                    "tenant_id": rd["tenant_id"],
                    "event_type": rd["event_type"],
                    "workflow_id": rd["workflow_id"],
                    "payload": json.loads(str(rd["payload_json"])),
                    "hmac_seal": rd["hmac_seal"],
                    "created_at": rd["created_at"],
                }
            )
        return out

    def _insert_ledger(self, conn: sqlite3.Connection, entry: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO live_call_cloudevents_ledger_f13 (
                id, tenant_id, event_type, workflow_id,
                payload_json, hmac_seal, created_at
            ) VALUES (
                :id, :tenant_id, :event_type, :workflow_id,
                :payload_json, :hmac_seal, :created_at
            )
            """,
            entry,
        )

    @staticmethod
    def _hydrate_workflow(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "target_webhook_url": str(row["target_webhook_url"]),
            "retry_limit": int(row["retry_limit"]),
            "backoff_ms": int(row["backoff_ms"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }

    @staticmethod
    def _hydrate_outbox(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "workflow_id": str(row["workflow_id"]),
            "cloudevent_id": str(row["cloudevent_id"]),
            "event_type": str(row["event_type"]),
            "source": str(row["source"]),
            "payload": json.loads(str(row["payload_json"])),
            "delivery_status": str(row["delivery_status"]),
            "attempts": int(row["attempts"]),
            "last_error": str(row["last_error"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }


class CloudEventsBridgeService:
    """Domain orchestrator for R27-F13 transactional outbox & durable workflow bridge."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        seal_secret: str | bytes | None = None,
    ) -> None:
        self.repo = CloudEventsBridgeRepository(db_path)
        self._seal_secret: bytes = require_secret(
            "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
        )
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(db_path),
            feature_id="R27-F13",
            seal_secret=self._seal_secret,
        )
        self._state_lock = threading.Lock()
        self.limiter = TenantTokenBucketLimiter(rate_rps=50.0, burst=100.0)

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> bool:
        with self._state_lock:
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)
            return tenant_id in self._degraded_tenants

    def is_tenant_degraded(self, tenant_id: str) -> bool:
        with self._state_lock:
            return tenant_id in self._degraded_tenants

    def sign_webhook(self, payload_json: str, timestamp: str) -> str:
        return sign_webhook_payload(self._seal_secret, payload_json, timestamp)

    def verify_webhook(
        self, payload_json: str, timestamp: str, signature_header: str
    ) -> bool:
        return verify_webhook_signature(
            self._seal_secret, payload_json, timestamp, signature_header
        )

    def verify_workflow_seal(self, workflow: dict[str, Any]) -> bool:
        expected = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": workflow["id"],
                "tenant_id": workflow["tenant_id"],
                "name": workflow["name"],
                "status": workflow["status"],
                "version": workflow["version"],
                "target_webhook_url": workflow["target_webhook_url"],
                "retry_limit": workflow["retry_limit"],
                "backoff_ms": workflow["backoff_ms"],
            },
        )
        return hmac.compare_digest(expected, str(workflow["hmac_seal"]))

    def create_workflow(
        self,
        principal: AuthenticatedPrincipal,
        req: WorkflowCreateRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any], bool]:
        clean_key = idempotency_key.strip() if idempotency_key else None
        if clean_key:
            cached = self.repo.get_idempotency(principal.tenant_id, clean_key)
            if cached is not None:
                status_code, body = cached
                return status_code, body, True

        validated_url = validate_webhook_url(req.target_webhook_url)
        workflow_id = f"wf-{uuid.uuid4().hex[:12]}"
        degraded = self.is_tenant_degraded(principal.tenant_id)
        status: WorkflowStatus = "degraded" if degraded else "active"
        now = _utc_now_iso()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": workflow_id,
                "tenant_id": principal.tenant_id,
                "name": req.name,
                "status": status,
                "version": 1,
                "target_webhook_url": validated_url,
                "retry_limit": req.retry_limit,
                "backoff_ms": req.backoff_ms,
            },
        )
        record = {
            "id": workflow_id,
            "tenant_id": principal.tenant_id,
            "name": req.name,
            "status": status,
            "version": 1,
            "target_webhook_url": validated_url,
            "retry_limit": req.retry_limit,
            "backoff_ms": req.backoff_ms,
            "created_at": now,
            "updated_at": now,
            "hmac_seal": seal,
        }
        ledger_payload = {
            "actor_id": principal.actor_id,
            "name": req.name,
            "target_webhook_url": validated_url,
            "status": status,
            "version": 1,
        }
        ledger_entry = {
            "id": f"led-{uuid.uuid4().hex[:12]}",
            "tenant_id": principal.tenant_id,
            "event_type": "WORKFLOW_CREATED",
            "workflow_id": workflow_id,
            "payload_json": json.dumps(
                ledger_payload, sort_keys=True, separators=(",", ":")
            ),
            "hmac_seal": _compute_hmac_seal(
                self._seal_secret,
                {
                    "event_type": "WORKFLOW_CREATED",
                    "tenant_id": principal.tenant_id,
                    "workflow_id": workflow_id,
                    "payload": ledger_payload,
                },
            ),
            "created_at": now,
        }
        created = self.repo.create_workflow(
            record=record,
            ledger_entry=ledger_entry,
            idempotency_key=clean_key,
        )
        return 201, created, False

    def update_workflow(
        self,
        principal: AuthenticatedPrincipal,
        workflow_id: str,
        req: WorkflowUpdateRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        existing = self.repo.get_workflow(principal.tenant_id, workflow_id)
        if existing is None:
            return None, "NOT_FOUND"
        if int(existing["version"]) != req.expected_version:
            return None, "VERSION_CONFLICT"

        name = req.name if req.name is not None else str(existing["name"])
        target_url = (
            validate_webhook_url(req.target_webhook_url)
            if req.target_webhook_url is not None
            else str(existing["target_webhook_url"])
        )
        retry_limit = (
            req.retry_limit
            if req.retry_limit is not None
            else int(existing["retry_limit"])
        )
        backoff_ms = (
            req.backoff_ms
            if req.backoff_ms is not None
            else int(existing["backoff_ms"])
        )
        degraded = self.is_tenant_degraded(principal.tenant_id)
        status: str = (
            req.status
            if req.status is not None
            else ("degraded" if degraded else str(existing["status"]))
        )
        next_version = int(existing["version"]) + 1
        now = _utc_now_iso()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": workflow_id,
                "tenant_id": principal.tenant_id,
                "name": name,
                "status": status,
                "version": next_version,
                "target_webhook_url": target_url,
                "retry_limit": retry_limit,
                "backoff_ms": backoff_ms,
            },
        )
        ledger_payload = {
            "actor_id": principal.actor_id,
            "name": name,
            "target_webhook_url": target_url,
            "status": status,
            "version": next_version,
        }
        updated = self.repo.update_workflow(
            tenant_id=principal.tenant_id,
            workflow_id=workflow_id,
            expected_version=req.expected_version,
            updated_fields={
                "name": name,
                "status": status,
                "version": next_version,
                "target_webhook_url": target_url,
                "retry_limit": retry_limit,
                "backoff_ms": backoff_ms,
                "updated_at": now,
                "hmac_seal": seal,
            },
            ledger_entry={
                "id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "event_type": "WORKFLOW_UPDATED",
                "workflow_id": workflow_id,
                "payload_json": json.dumps(
                    ledger_payload, sort_keys=True, separators=(",", ":")
                ),
                "hmac_seal": _compute_hmac_seal(
                    self._seal_secret,
                    {
                        "event_type": "WORKFLOW_UPDATED",
                        "tenant_id": principal.tenant_id,
                        "workflow_id": workflow_id,
                        "payload": ledger_payload,
                    },
                ),
                "created_at": now,
            },
        )
        if updated is None:
            return None, "VERSION_CONFLICT"
        return updated, None

    def delete_workflow(
        self, principal: AuthenticatedPrincipal, workflow_id: str
    ) -> bool:
        existing = self.repo.get_workflow(principal.tenant_id, workflow_id)
        if existing is None:
            return False
        now = _utc_now_iso()
        ledger_payload = {
            "actor_id": principal.actor_id,
            "workflow_id": workflow_id,
            "deleted_version": existing["version"],
        }
        return self.repo.delete_workflow(
            tenant_id=principal.tenant_id,
            workflow_id=workflow_id,
            ledger_entry={
                "id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "event_type": "WORKFLOW_DELETED",
                "workflow_id": workflow_id,
                "payload_json": json.dumps(
                    ledger_payload, sort_keys=True, separators=(",", ":")
                ),
                "hmac_seal": _compute_hmac_seal(
                    self._seal_secret,
                    {
                        "event_type": "WORKFLOW_DELETED",
                        "tenant_id": principal.tenant_id,
                        "workflow_id": workflow_id,
                        "payload": ledger_payload,
                    },
                ),
                "created_at": now,
            },
        )

    def enqueue_event(
        self,
        principal: AuthenticatedPrincipal,
        workflow_id: str,
        req: OutboxEventCreateRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        if not self.limiter.allow(principal.tenant_id):
            return None, "RATE_LIMITED"
        workflow = self.repo.get_workflow(principal.tenant_id, workflow_id)
        if workflow is None:
            return None, "NOT_FOUND"

        now = _utc_now_iso()
        cloudevent = build_cloudevent(
            event_type=req.event_type,
            source=req.source,
            subject=req.subject or workflow_id,
            tenant_id=principal.tenant_id,
            data={
                "feature_id": FEATURE_ID,
                "workflow_id": workflow_id,
                "actor_id": principal.actor_id,
                **req.data,
            },
        )
        outbox_id = f"out-{uuid.uuid4().hex[:12]}"
        payload_json = json.dumps(cloudevent, sort_keys=True, separators=(",", ":"))
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": outbox_id,
                "tenant_id": principal.tenant_id,
                "workflow_id": workflow_id,
                "cloudevent_id": cloudevent["id"],
                "delivery_status": "pending",
                "attempts": 0,
            },
        )
        outbox_record = {
            "id": outbox_id,
            "tenant_id": principal.tenant_id,
            "workflow_id": workflow_id,
            "cloudevent_id": str(cloudevent["id"]),
            "event_type": str(cloudevent["type"]),
            "source": str(cloudevent["source"]),
            "payload_json": payload_json,
            "delivery_status": "pending",
            "attempts": 0,
            "last_error": "",
            "created_at": now,
            "updated_at": now,
            "hmac_seal": seal,
        }
        ledger_payload = {
            "actor_id": principal.actor_id,
            "outbox_id": outbox_id,
            "cloudevent_id": cloudevent["id"],
            "event_type": cloudevent["type"],
        }
        ledger_entry = {
            "id": f"led-{uuid.uuid4().hex[:12]}",
            "tenant_id": principal.tenant_id,
            "event_type": "OUTBOX_ENQUEUED",
            "workflow_id": workflow_id,
            "payload_json": json.dumps(
                ledger_payload, sort_keys=True, separators=(",", ":")
            ),
            "hmac_seal": _compute_hmac_seal(
                self._seal_secret,
                {
                    "event_type": "OUTBOX_ENQUEUED",
                    "tenant_id": principal.tenant_id,
                    "workflow_id": workflow_id,
                    "payload": ledger_payload,
                },
            ),
            "created_at": now,
        }
        created = self.repo.enqueue_outbox_event(
            outbox_record=outbox_record,
            ledger_entry=ledger_entry,
        )
        signature = self.sign_webhook(payload_json, now)
        return {
            **created,
            "signature_header": signature,
            "signature_timestamp": now,
            "degraded_fallback_used": self.is_tenant_degraded(principal.tenant_id),
        }, None

    def dispatch_outbox(
        self,
        principal: AuthenticatedPrincipal,
        req: OutboxDispatchRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        if not self.limiter.allow(principal.tenant_id):
            return None, "RATE_LIMITED"
        degraded = self.is_tenant_degraded(principal.tenant_id)
        pending_rows = self.repo.list_pending_outbox_with_workflow(
            principal.tenant_id, limit=req.max_batch
        )

        dispatched_count = 0
        dead_letter_count = 0
        pending_retry_count = 0
        results: list[dict[str, Any]] = []

        for row in pending_rows:
            outbox_id = str(row["id"])
            workflow_id = str(row["workflow_id"])
            cloudevent_id = str(row["cloudevent_id"])
            payload_json = str(row["payload_json"])
            retry_limit = int(row["workflow_retry_limit"])
            backoff_ms = int(row["workflow_backoff_ms"])
            wf_status = str(row["workflow_status"])
            next_attempts = int(row["attempts"]) + 1
            now = _utc_now_iso()

            should_fail = (
                req.simulate_failure
                or degraded
                or wf_status in {"degraded", "archived"}
            )
            if should_fail:
                reason = req.failure_reason.strip() or (
                    "TENANT_DEGRADED_MODE"
                    if degraded
                    else f"WORKFLOW_STATUS_{wf_status.upper()}"
                    if wf_status != "active"
                    else "WEBHOOK_DELIVERY_FAILED"
                )
                if next_attempts >= retry_limit:
                    next_status: DeliveryStatus = "dead_letter"
                    ledger_ev = "OUTBOX_DEAD_LETTER"
                    dead_letter_count += 1
                else:
                    next_status = "pending"
                    ledger_ev = "OUTBOX_RETRY_SCHEDULED"
                    pending_retry_count += 1
                last_error = reason
                signature_header = ""
                next_backoff_ms = backoff_ms * (2 ** max(0, next_attempts - 1))
            else:
                next_status = "dispatched"
                ledger_ev = "OUTBOX_DISPATCHED"
                dispatched_count += 1
                last_error = ""
                signature_header = self.sign_webhook(payload_json, now)
                next_backoff_ms = 0

            new_seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": outbox_id,
                    "tenant_id": principal.tenant_id,
                    "workflow_id": workflow_id,
                    "cloudevent_id": cloudevent_id,
                    "delivery_status": next_status,
                    "attempts": next_attempts,
                },
            )
            ledger_payload = {
                "actor_id": principal.actor_id,
                "outbox_id": outbox_id,
                "cloudevent_id": cloudevent_id,
                "delivery_status": next_status,
                "attempts": next_attempts,
                "last_error": last_error,
            }
            updated = self.repo.update_outbox_delivery(
                tenant_id=principal.tenant_id,
                outbox_id=outbox_id,
                delivery_status=next_status,
                attempts=next_attempts,
                last_error=last_error,
                updated_at=now,
                hmac_seal=new_seal,
                ledger_entry={
                    "id": f"led-{uuid.uuid4().hex[:12]}",
                    "tenant_id": principal.tenant_id,
                    "event_type": ledger_ev,
                    "workflow_id": workflow_id,
                    "payload_json": json.dumps(
                        ledger_payload, sort_keys=True, separators=(",", ":")
                    ),
                    "hmac_seal": _compute_hmac_seal(
                        self._seal_secret,
                        {
                            "event_type": ledger_ev,
                            "tenant_id": principal.tenant_id,
                            "workflow_id": workflow_id,
                            "payload": ledger_payload,
                        },
                    ),
                    "created_at": now,
                },
            )
            if updated is not None:
                results.append(
                    {
                        "id": updated["id"],
                        "workflow_id": updated["workflow_id"],
                        "cloudevent_id": updated["cloudevent_id"],
                        "target_webhook_url": str(row["workflow_target_webhook_url"]),
                        "delivery_status": updated["delivery_status"],
                        "attempts": updated["attempts"],
                        "last_error": updated["last_error"],
                        "signature_header": signature_header,
                        "signature_timestamp": now,
                        "next_backoff_ms": next_backoff_ms,
                    }
                )

        return {
            "feature_id": FEATURE_ID,
            "tenant_id": principal.tenant_id,
            "processed_count": len(results),
            "dispatched_count": dispatched_count,
            "dead_letter_count": dead_letter_count,
            "pending_retry_count": pending_retry_count,
            "degraded_fallback_used": degraded,
            "results": results,
        }, None


def create_cloudevents_bridge_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Build the FastAPI v2 application for R27-F13 wired through LiveCallAuthGuard."""
    service = CloudEventsBridgeService(db_path=db_path, seal_secret=seal_secret)
    app = FastAPI(
        title="Live Call R27-F13 R03 CloudEvents & Durable Workflow Bridge",
        version="2.0.0",
    )
    app.state.service = service
    app.state.auth_guard = auth_guard

    def _authenticate(request: Request, tier: RoleTier) -> AuthenticatedPrincipal:
        return auth_guard.authenticate_and_authorize(
            request.headers, required_tier=tier, cookies=request.cookies
        )

    def _err(
        status_code: int, code: str, message: str, correlation_id: str = ""
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content={
                "code": code,
                "message": message,
                "retryable": status_code == 429,
                "degraded_fallback_used": False,
                "correlation_id": correlation_id,
                "details": {},
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/health")
    def health(
        request: Request, x_correlation_id: str = Header(default="")
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        degraded = service.is_tenant_degraded(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "status": "degraded" if degraded else "healthy",
                "degraded_fallback_used": degraded,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/stream", response_model=None)
    def stream_cloudevents(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> StreamingResponse | JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)

        def _gen() -> Iterator[str]:
            evt = build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=f"{API_BASE_PATH}/stream",
                subject=principal.tenant_id,
                tenant_id=principal.tenant_id,
                data={
                    "feature_id": FEATURE_ID,
                    "degraded_mode": service.is_tenant_degraded(principal.tenant_id),
                    "status": "connected",
                },
            )
            yield f"event: {CLOUDEVENT_TYPE}\ndata: {json.dumps(evt)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/workflows", status_code=201)
    def create_workflow(
        payload: WorkflowCreateRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        if not service.limiter.allow(principal.tenant_id):
            return _err(
                429,
                "RATE_LIMIT_EXCEEDED",
                "Tenant workflow creation rate limit exceeded",
                x_correlation_id,
            )
        try:
            status_code, created, replayed = service.create_workflow(
                principal, payload, idempotency_key=idempotency_key
            )
        except ValueError as exc:
            return _err(400, "INVALID_WEBHOOK_URL", str(exc), x_correlation_id)
        headers = {"Cache-Control": "no-store"}
        if replayed:
            headers["X-Idempotency-Replayed"] = "true"
        return JSONResponse(status_code=status_code, content=created, headers=headers)

    @app.get(f"{API_BASE_PATH}/workflows")
    def list_workflows(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = service.repo.list_workflows(
            principal.tenant_id, limit=limit, offset=offset
        )
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "count": len(items),
                "degraded_fallback_used": service.is_tenant_degraded(
                    principal.tenant_id
                ),
                "items": items,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/workflows/{{workflow_id}}")
    def get_workflow(
        workflow_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        item = service.repo.get_workflow(principal.tenant_id, workflow_id)
        if item is None:
            return _err(
                404, "WORKFLOW_NOT_FOUND", "Workflow bridge not found", x_correlation_id
            )
        return JSONResponse(
            status_code=200,
            content={**item, "seal_verified": service.verify_workflow_seal(item)},
            headers={"Cache-Control": "no-store"},
        )

    @app.patch(f"{API_BASE_PATH}/workflows/{{workflow_id}}")
    def update_workflow(
        workflow_id: str,
        payload: WorkflowUpdateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        try:
            updated, err_code = service.update_workflow(principal, workflow_id, payload)
        except ValueError as exc:
            return _err(400, "INVALID_WEBHOOK_URL", str(exc), x_correlation_id)
        if err_code == "NOT_FOUND":
            return _err(
                404, "WORKFLOW_NOT_FOUND", "Workflow bridge not found", x_correlation_id
            )
        if err_code == "VERSION_CONFLICT" or updated is None:
            return _err(
                409,
                "OPTIMISTIC_LOCK_CONFLICT",
                "Workflow bridge version mismatch",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200, content=updated, headers={"Cache-Control": "no-store"}
        )

    @app.delete(f"{API_BASE_PATH}/workflows/{{workflow_id}}")
    def delete_workflow(
        workflow_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        deleted = service.delete_workflow(principal, workflow_id)
        if not deleted:
            return _err(
                404, "WORKFLOW_NOT_FOUND", "Workflow bridge not found", x_correlation_id
            )
        return JSONResponse(
            status_code=200,
            content={
                "deleted": True,
                "id": workflow_id,
                "tenant_id": principal.tenant_id,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/workflows/{{workflow_id}}/events", status_code=201)
    def enqueue_workflow_event(
        workflow_id: str,
        payload: OutboxEventCreateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        enqueued, err_code = service.enqueue_event(principal, workflow_id, payload)
        if err_code == "RATE_LIMITED":
            return _err(
                429,
                "RATE_LIMIT_EXCEEDED",
                "Tenant outbox enqueue rate limit exceeded",
                x_correlation_id,
            )
        if err_code == "NOT_FOUND" or enqueued is None:
            return _err(
                404, "WORKFLOW_NOT_FOUND", "Workflow bridge not found", x_correlation_id
            )
        return JSONResponse(
            status_code=201,
            content=enqueued,
            headers={
                "Cache-Control": "no-store",
                "X-LiveCall-Signature": str(enqueued["signature_header"]),
            },
        )

    @app.post(f"{API_BASE_PATH}/outbox/dispatch")
    def dispatch_outbox(
        request: Request,
        payload: OutboxDispatchRequest | None = Body(default=None),  # noqa: B008
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        dispatch_req = payload if payload is not None else OutboxDispatchRequest()
        result, err_code = service.dispatch_outbox(principal, dispatch_req)
        if err_code == "RATE_LIMITED" or result is None:
            return _err(
                429,
                "RATE_LIMIT_EXCEEDED",
                "Tenant outbox dispatch rate limit exceeded",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200, content=result, headers={"Cache-Control": "no-store"}
        )

    @app.get(f"{API_BASE_PATH}/outbox")
    def list_outbox(
        request: Request,
        delivery_status: DeliveryStatus | None = Query(default=None),  # noqa: B008
        limit: int = Query(default=100, ge=1, le=500),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = service.repo.list_outbox(
            principal.tenant_id, delivery_status=delivery_status, limit=limit
        )
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "count": len(items),
                "items": items,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded(
        request: Request,
        enabled: bool | None = Query(default=None),
        payload: DegradedModeRequest | None = Body(default=None),  # noqa: B008
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        resolved = enabled
        if resolved is None and payload is not None:
            resolved = payload.resolved_enabled()
        if resolved is None:
            return _err(
                400,
                "MISSING_DEGRADED_FLAG",
                "Provide enabled query parameter or JSON body {enabled: bool}",
                x_correlation_id,
            )
        active = service.set_tenant_degraded(principal.tenant_id, resolved)
        return JSONResponse(
            status_code=200,
            content={"tenant_id": principal.tenant_id, "degraded_mode": active},
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/ledger")
    def list_ledger(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        entries = service.repo.list_ledger(principal.tenant_id, limit=limit)
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "entries": paginate_items(entries, limit=limit, offset=offset)["items"],
                "limit": limit,
                "offset": offset,
                "total": len(entries),
                "has_more": (offset + limit) < len(entries),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def render_ui(
        request: Request,
        state_override: str | None = Query(default=None),
        x_correlation_id: str = Header(default=""),
    ) -> HTMLResponse | JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        workflows = service.repo.list_workflows(principal.tenant_id, limit=50, offset=0)
        outbox_entries = service.repo.list_outbox(principal.tenant_id, limit=50)
        if state_override in ALLOWED_UI_STATES:
            ui_state = state_override
        elif service.is_tenant_degraded(principal.tenant_id):
            ui_state = "degraded"
        elif not workflows:
            ui_state = "empty"
        else:
            ui_state = "active"
        html_doc = render_cloudevents_bridge_console(
            tenant_id=principal.tenant_id,
            api_base=API_BASE_PATH,
            state=ui_state,
            workflows=workflows,
            outbox_entries=outbox_entries,
            error_message="Simulated CloudEvents bridge fault"
            if ui_state == "error"
            else "",
        )
        return HTMLResponse(
            content=html_doc, status_code=200, headers={"Cache-Control": "no-store"}
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F13",
        api_base="/api/v2/live_call/r03-cloudevents-durable-workflow-bridge",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=service._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
