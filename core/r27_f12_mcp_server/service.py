"""R27-F12: 100% 4-layer production Typed MCP Server & Tool-Schema Contract service."""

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

from fastapi import Body, FastAPI, Header, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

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

from .ui import render_mcp_server_console

FEATURE_ID = "R27-F12"
API_BASE_PATH = "/api/v2/live_call/typed-mcp-server-tool-schema-contract"
UI_BASE_PATH = "/ui/r27-f12"
CLOUDEVENT_TYPE = "com.sonora.r27.typed_mcp_server_tool_schema_contract.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f12_mcp_tools.sql"
)

ToolStatus = Literal["active", "degraded", "archived"]
ApprovalStatus = Literal["pending", "approved", "rejected", "executed"]
DecisionAction = Literal["approve", "reject", "approved", "rejected", "execute"]

SUPPORTED_JSON_TYPES: frozenset[str] = frozenset(
    {"string", "integer", "number", "boolean", "object", "array"}
)


class SchemaValidationError(ValueError):
    """Raised when an MCP tool schema definition or invocation payload fails validation."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def hash_capability_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of a raw capability token (never store raw tokens)."""
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def _matches_json_type(value: Any, expected_type: str) -> bool:
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "object":
        return isinstance(value, dict)
    if expected_type == "array":
        return isinstance(value, list)
    return False


def validate_tool_schema_definition(schema: dict[str, Any]) -> None:
    """Validate that a registered MCP tool contract is a well-formed JSON-Schema object."""
    if not isinstance(schema, dict):
        raise SchemaValidationError("Tool schema must be a JSON object.")
    if schema.get("type") != "object":
        raise SchemaValidationError("Tool schema root 'type' must be 'object'.")

    properties = schema.get("properties", {})
    if not isinstance(properties, dict):
        raise SchemaValidationError("Tool schema 'properties' must be a JSON object.")

    for prop_name, prop_spec in properties.items():
        if not isinstance(prop_name, str) or not prop_name.strip():
            raise SchemaValidationError("Property names must be non-empty strings.")
        if not isinstance(prop_spec, dict):
            raise SchemaValidationError(
                f"Property '{prop_name}' schema definition must be a JSON object."
            )
        prop_type = prop_spec.get("type")
        if prop_type is not None and (
            not isinstance(prop_type, str) or prop_type not in SUPPORTED_JSON_TYPES
        ):
            raise SchemaValidationError(
                f"Property '{prop_name}' has unsupported JSON-Schema type '{prop_type}'."
            )

    required = schema.get("required", [])
    if not isinstance(required, list) or any(
        not isinstance(item, str) or not item.strip() for item in required
    ):
        raise SchemaValidationError(
            "Tool schema 'required' must be a list of non-empty field names."
        )

    if "additionalProperties" in schema and not isinstance(
        schema["additionalProperties"], bool
    ):
        raise SchemaValidationError(
            "Tool schema 'additionalProperties' must be a boolean."
        )


def validate_arguments_against_schema(
    schema: dict[str, Any],
    arguments: dict[str, Any],
    *,
    path: str = "$",
) -> None:
    """Strictly validate invocation arguments against an MCP tool JSON-Schema contract."""
    if not isinstance(arguments, dict):
        raise SchemaValidationError(f"Value at '{path}' must be a JSON object.")

    properties_raw = schema.get("properties", {})
    properties: dict[str, Any] = (
        properties_raw if isinstance(properties_raw, dict) else {}
    )
    required_raw = schema.get("required", [])
    required: list[str] = (
        [str(r) for r in required_raw] if isinstance(required_raw, list) else []
    )

    for req_field in required:
        if req_field not in arguments:
            raise SchemaValidationError(
                f"Missing required argument '{path}.{req_field}'."
            )

    if schema.get("additionalProperties") is False:
        extra_keys = sorted(k for k in arguments if k not in properties)
        if extra_keys:
            raise SchemaValidationError(
                f"Additional properties not allowed at '{path}': {', '.join(extra_keys)}."
            )

    for key, val in arguments.items():
        prop_spec = properties.get(key)
        if not isinstance(prop_spec, dict):
            continue
        expected_type = prop_spec.get("type")
        if isinstance(expected_type, str) and not _matches_json_type(
            val, expected_type
        ):
            raise SchemaValidationError(
                f"Argument '{path}.{key}' expected type '{expected_type}', "
                f"got '{type(val).__name__}'."
            )
        enum_values = prop_spec.get("enum")
        if isinstance(enum_values, list) and val not in enum_values:
            raise SchemaValidationError(
                f"Argument '{path}.{key}' value is not in allowed enum."
            )
        if (
            expected_type == "object"
            and isinstance(val, dict)
            and (
                "properties" in prop_spec
                or "required" in prop_spec
                or "additionalProperties" in prop_spec
            )
        ):
            validate_arguments_against_schema(prop_spec, val, path=f"{path}.{key}")
        if expected_type == "array" and isinstance(val, list):
            item_spec = prop_spec.get("items")
            if isinstance(item_spec, dict):
                item_type = item_spec.get("type")
                if isinstance(item_type, str):
                    for idx, elem in enumerate(val):
                        if not _matches_json_type(elem, item_type):
                            raise SchemaValidationError(
                                f"Array element '{path}.{key}[{idx}]' expected type '{item_type}'."
                            )


class MCPToolCreateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    tool_name: str = Field(min_length=2, max_length=160)
    tool_schema: dict[str, Any] = Field(alias="schema")
    required_capability: str = Field(default="", max_length=128)
    requires_approval: bool = Field(default=False)


class MCPToolUpdateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    expected_version: int = Field(ge=1)
    tool_name: str | None = Field(default=None, min_length=2, max_length=160)
    tool_schema: dict[str, Any] | None = Field(default=None, alias="schema")
    required_capability: str | None = Field(default=None, max_length=128)
    requires_approval: bool | None = Field(default=None)
    status: ToolStatus | None = None


class MCPToolInvokeRequest(BaseModel):
    arguments: dict[str, Any] = Field(default_factory=dict)
    capability_token: str | None = Field(default=None, max_length=512)


class MCPDecisionRequest(BaseModel):
    decision: DecisionAction
    auto_execute: bool = Field(default=True)


class DegradedModeRequest(BaseModel):
    enabled: bool | None = None
    degraded: bool | None = None


class MCPServerRepository:
    """SQLite WAL-backed durable repository for R27-F12."""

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
                FROM live_call_mcp_idempotency_f12
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_tool(
        self,
        *,
        record: dict[str, Any],
        ledger_entry: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        hydrated = self._hydrate_tool(record)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_mcp_tool_invocations_f12 (
                    id, tenant_id, tool_name, version, status,
                    schema_json, required_capability, requires_approval,
                    created_at, updated_at, hmac_seal
                ) VALUES (
                    :id, :tenant_id, :tool_name, :version, :status,
                    :schema_json, :required_capability, :requires_approval,
                    :created_at, :updated_at, :hmac_seal
                )
                """,
                record,
            )
            self._insert_ledger(conn, ledger_entry)
            if idempotency_key:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO live_call_mcp_idempotency_f12 (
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

    def get_tool(self, tenant_id: str, tool_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_mcp_tool_invocations_f12
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, tool_id),
            ).fetchone()
        if row is None:
            return None
        return self._hydrate_tool(dict(row))

    def list_tools(
        self, tenant_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_mcp_tool_invocations_f12
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, id ASC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, limit, offset),
            ).fetchall()
        return [self._hydrate_tool(dict(r)) for r in rows]

    def update_tool(
        self,
        *,
        tenant_id: str,
        tool_id: str,
        expected_version: int,
        updated_fields: dict[str, Any],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE live_call_mcp_tool_invocations_f12
                SET tool_name = :tool_name,
                    version = :version,
                    status = :status,
                    schema_json = :schema_json,
                    required_capability = :required_capability,
                    requires_approval = :requires_approval,
                    updated_at = :updated_at,
                    hmac_seal = :hmac_seal
                WHERE tenant_id = :tenant_id
                  AND id = :id
                  AND version = :expected_version
                """,
                {
                    **updated_fields,
                    "tenant_id": tenant_id,
                    "id": tool_id,
                    "expected_version": expected_version,
                },
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return None
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self.get_tool(tenant_id, tool_id)

    def delete_tool(
        self,
        *,
        tenant_id: str,
        tool_id: str,
        ledger_entry: dict[str, Any],
    ) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM live_call_mcp_tool_invocations_f12
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, tool_id),
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return False
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
            return True

    def create_execution(
        self,
        *,
        record: dict[str, Any],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_mcp_executions_f12 (
                    id, tenant_id, tool_id, arguments_json, approval_status,
                    capability_token_hash, approved_by, result_json,
                    created_at, updated_at, hmac_seal
                ) VALUES (
                    :id, :tenant_id, :tool_id, :arguments_json, :approval_status,
                    :capability_token_hash, :approved_by, :result_json,
                    :created_at, :updated_at, :hmac_seal
                )
                """,
                record,
            )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self._hydrate_execution(record)

    def get_execution(self, tenant_id: str, exec_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_mcp_executions_f12
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, exec_id),
            ).fetchone()
        if row is None:
            return None
        return self._hydrate_execution(dict(row))

    def list_executions(
        self, tenant_id: str, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_mcp_executions_f12
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, id ASC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [self._hydrate_execution(dict(r)) for r in rows]

    def count_executions_for_tool(self, tenant_id: str, tool_id: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM live_call_mcp_executions_f12
                WHERE tenant_id = ? AND tool_id = ?
                """,
                (tenant_id, tool_id),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def update_execution_status(
        self,
        *,
        tenant_id: str,
        exec_id: str,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        approved_by: str,
        result_json: str,
        updated_at: str,
        hmac_seal: str,
        ledger_entries: list[dict[str, Any]],
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE live_call_mcp_executions_f12
                SET approval_status = ?,
                    approved_by = ?,
                    result_json = ?,
                    updated_at = ?,
                    hmac_seal = ?
                WHERE tenant_id = ?
                  AND id = ?
                  AND approval_status = ?
                """,
                (
                    new_status,
                    approved_by,
                    result_json,
                    updated_at,
                    hmac_seal,
                    tenant_id,
                    exec_id,
                    expected_status,
                ),
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return None
            for entry in ledger_entries:
                self._insert_ledger(conn, entry)
            conn.commit()
        return self.get_execution(tenant_id, exec_id)

    def list_ledger(self, tenant_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_mcp_usage_ledger_f12
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "tenant_id": r["tenant_id"],
                "event_type": r["event_type"],
                "tool_id": r["tool_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": r["hmac_seal"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    @staticmethod
    def _insert_ledger(conn: sqlite3.Connection, entry: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO live_call_mcp_usage_ledger_f12 (
                id, tenant_id, event_type, tool_id,
                payload_json, hmac_seal, created_at
            ) VALUES (
                :id, :tenant_id, :event_type, :tool_id,
                :payload_json, :hmac_seal, :created_at
            )
            """,
            entry,
        )

    @staticmethod
    def _hydrate_tool(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "tool_name": row["tool_name"],
            "version": int(row["version"]),
            "status": row["status"],
            "schema": json.loads(str(row["schema_json"])),
            "required_capability": row["required_capability"],
            "requires_approval": bool(row["requires_approval"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "hmac_seal": row["hmac_seal"],
        }

    @staticmethod
    def _hydrate_execution(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "tool_id": row["tool_id"],
            "arguments": json.loads(str(row["arguments_json"])),
            "approval_status": row["approval_status"],
            "capability_token_hash": row["capability_token_hash"],
            "approved_by": row["approved_by"],
            "result": json.loads(str(row["result_json"])),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "hmac_seal": row["hmac_seal"],
        }


class MCPServerService:
    """Domain orchestrator for R27-F12 Typed MCP Server & Tool-Schema Contract."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        seal_secret: str | bytes | None = None,
        rate_limit_rps: float = 50.0,
        rate_limit_burst: float = 100.0,
    ) -> None:
        self.repo = MCPServerRepository(db_path)
        self._seal_secret: bytes = require_secret(
            "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
        )
        self._state_lock = threading.Lock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(db_path),
            feature_id="R27-F12",
            seal_secret=self._seal_secret,
        )
        self._capability_hashes: dict[tuple[str, str], set[str]] = {}
        self.limiter = TenantTokenBucketLimiter(
            rate_rps=rate_limit_rps, burst=rate_limit_burst
        )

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

    def register_capability_token(
        self, tenant_id: str, capability: str, raw_token: str
    ) -> str:
        """Register a capability token strictly as its SHA-256 digest (zero raw secret storage)."""
        cleaned_cap = capability.strip()
        cleaned_tok = raw_token.strip()
        if not cleaned_cap or not cleaned_tok:
            raise ValueError("Capability name and token must be non-empty.")
        digest = hash_capability_token(cleaned_tok)
        with self._state_lock:
            self._capability_hashes.setdefault((tenant_id, cleaned_cap), set()).add(
                digest
            )
        return digest

    def issue_capability_token(self, tenant_id: str, capability: str) -> str:
        """Derive a tenant-scoped capability token and register only its SHA-256 digest."""
        cleaned_cap = capability.strip()
        if not cleaned_cap:
            raise ValueError("Capability name must be non-empty.")
        raw_token = hmac.new(
            self._seal_secret,
            f"cap:{tenant_id}:{cleaned_cap}".encode(),
            hashlib.sha256,
        ).hexdigest()
        self.register_capability_token(tenant_id, cleaned_cap, raw_token)
        return raw_token

    def verify_capability_token(
        self, tenant_id: str, required_capability: str, raw_token: str | None
    ) -> tuple[bool, str]:
        """Verify capability token using SHA-256 + hmac.compare_digest."""
        cleaned_cap = required_capability.strip()
        if not cleaned_cap:
            return True, ""
        if raw_token is None or not raw_token.strip():
            return False, ""

        provided_hash = hash_capability_token(raw_token)
        derived_token = hmac.new(
            self._seal_secret,
            f"cap:{tenant_id}:{cleaned_cap}".encode(),
            hashlib.sha256,
        ).hexdigest()
        derived_hash = hash_capability_token(derived_token)
        if hmac.compare_digest(derived_hash, provided_hash):
            return True, provided_hash

        with self._state_lock:
            registered = tuple(
                self._capability_hashes.get((tenant_id, cleaned_cap), set())
            )
        for expected_hash in registered:
            if hmac.compare_digest(expected_hash, provided_hash):
                return True, provided_hash
        return False, provided_hash

    def verify_tool_seal(self, tool: dict[str, Any]) -> bool:
        expected = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": tool["id"],
                "tenant_id": tool["tenant_id"],
                "tool_name": tool["tool_name"],
                "version": tool["version"],
                "status": tool["status"],
                "schema": tool["schema"],
                "required_capability": tool["required_capability"],
                "requires_approval": bool(tool["requires_approval"]),
            },
        )
        return hmac.compare_digest(expected, str(tool["hmac_seal"]))

    def verify_execution_seal(self, execution: dict[str, Any]) -> bool:
        expected = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": execution["id"],
                "tenant_id": execution["tenant_id"],
                "tool_id": execution["tool_id"],
                "arguments": execution["arguments"],
                "approval_status": execution["approval_status"],
                "capability_token_hash": execution["capability_token_hash"],
                "approved_by": execution["approved_by"],
                "result": execution["result"],
            },
        )
        return hmac.compare_digest(expected, str(execution["hmac_seal"]))

    def _build_ledger_entry(
        self,
        *,
        tenant_id: str,
        event_type: str,
        tool_id: str,
        payload: dict[str, Any],
        created_at: str,
    ) -> dict[str, Any]:
        ledger_id = f"led-{uuid.uuid4().hex[:12]}"
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": ledger_id,
                "tenant_id": tenant_id,
                "event_type": event_type,
                "tool_id": tool_id,
                "payload": payload,
                "created_at": created_at,
            },
        )
        return {
            "id": ledger_id,
            "tenant_id": tenant_id,
            "event_type": event_type,
            "tool_id": tool_id,
            "payload_json": payload_json,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def create_tool(
        self,
        principal: AuthenticatedPrincipal,
        req: MCPToolCreateRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        if idempotency_key:
            cached = self.repo.get_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return cached[1], True

        validate_tool_schema_definition(req.tool_schema)
        tool_id = f"mcp-{uuid.uuid4().hex[:12]}"
        degraded = self.is_tenant_degraded(principal.tenant_id)
        status: ToolStatus = "degraded" if degraded else "active"
        now = _utc_now_iso()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": tool_id,
                "tenant_id": principal.tenant_id,
                "tool_name": req.tool_name,
                "version": 1,
                "status": status,
                "schema": req.tool_schema,
                "required_capability": req.required_capability.strip(),
                "requires_approval": req.requires_approval,
            },
        )
        record = {
            "id": tool_id,
            "tenant_id": principal.tenant_id,
            "tool_name": req.tool_name,
            "version": 1,
            "status": status,
            "schema_json": json.dumps(
                req.tool_schema, sort_keys=True, separators=(",", ":")
            ),
            "required_capability": req.required_capability.strip(),
            "requires_approval": int(req.requires_approval),
            "created_at": now,
            "updated_at": now,
            "hmac_seal": seal,
        }
        ledger = self._build_ledger_entry(
            tenant_id=principal.tenant_id,
            event_type="MCP_TOOL_REGISTERED",
            tool_id=tool_id,
            payload={
                "actor_id": principal.actor_id,
                "tool_name": req.tool_name,
                "version": 1,
                "status": status,
            },
            created_at=now,
        )
        created = self.repo.create_tool(
            record=record, ledger_entry=ledger, idempotency_key=idempotency_key
        )
        return created, False

    def update_tool(
        self,
        principal: AuthenticatedPrincipal,
        tool_id: str,
        req: MCPToolUpdateRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        existing = self.repo.get_tool(principal.tenant_id, tool_id)
        if existing is None:
            return None, "NOT_FOUND"
        if int(existing["version"]) != req.expected_version:
            return None, "VERSION_CONFLICT"

        new_schema = (
            req.tool_schema if req.tool_schema is not None else existing["schema"]
        )
        validate_tool_schema_definition(new_schema)

        new_name = (
            req.tool_name if req.tool_name is not None else str(existing["tool_name"])
        )
        new_cap = (
            req.required_capability.strip()
            if req.required_capability is not None
            else str(existing["required_capability"])
        )
        new_requires_approval = (
            req.requires_approval
            if req.requires_approval is not None
            else bool(existing["requires_approval"])
        )
        degraded = self.is_tenant_degraded(principal.tenant_id)
        new_status: ToolStatus = (
            req.status
            if req.status is not None
            else ("degraded" if degraded else "active")
        )
        next_version = int(existing["version"]) + 1
        now = _utc_now_iso()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": tool_id,
                "tenant_id": principal.tenant_id,
                "tool_name": new_name,
                "version": next_version,
                "status": new_status,
                "schema": new_schema,
                "required_capability": new_cap,
                "requires_approval": new_requires_approval,
            },
        )
        ledger = self._build_ledger_entry(
            tenant_id=principal.tenant_id,
            event_type="MCP_TOOL_UPDATED",
            tool_id=tool_id,
            payload={
                "actor_id": principal.actor_id,
                "tool_name": new_name,
                "version": next_version,
                "status": new_status,
            },
            created_at=now,
        )
        updated = self.repo.update_tool(
            tenant_id=principal.tenant_id,
            tool_id=tool_id,
            expected_version=req.expected_version,
            updated_fields={
                "tool_name": new_name,
                "version": next_version,
                "status": new_status,
                "schema_json": json.dumps(
                    new_schema, sort_keys=True, separators=(",", ":")
                ),
                "required_capability": new_cap,
                "requires_approval": int(new_requires_approval),
                "updated_at": now,
                "hmac_seal": seal,
            },
            ledger_entry=ledger,
        )
        if updated is None:
            return None, "VERSION_CONFLICT"
        return updated, None

    def delete_tool(self, principal: AuthenticatedPrincipal, tool_id: str) -> bool:
        existing = self.repo.get_tool(principal.tenant_id, tool_id)
        if existing is None:
            return False
        now = _utc_now_iso()
        ledger = self._build_ledger_entry(
            tenant_id=principal.tenant_id,
            event_type="MCP_TOOL_DELETED",
            tool_id=tool_id,
            payload={
                "actor_id": principal.actor_id,
                "tool_name": existing["tool_name"],
                "deleted_version": existing["version"],
            },
            created_at=now,
        )
        return self.repo.delete_tool(
            tenant_id=principal.tenant_id,
            tool_id=tool_id,
            ledger_entry=ledger,
        )

    def _execute_tool_payload(
        self,
        *,
        tenant_id: str,
        tool: dict[str, Any],
        arguments: dict[str, Any],
        executed_by: str,
        degraded: bool,
    ) -> dict[str, Any]:
        return {
            "status": "degraded_executed" if degraded else "executed",
            "tool_id": tool["id"],
            "tool_name": tool["tool_name"],
            "tenant_id": tenant_id,
            "executed_by": executed_by,
            "degraded_fallback_used": degraded,
            "echo_arguments": arguments,
            "executed_at": _utc_now_iso(),
        }

    def invoke_tool(
        self,
        principal: AuthenticatedPrincipal,
        tool_id: str,
        req: MCPToolInvokeRequest,
        *,
        header_capability_token: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None, str]:
        if not self.limiter.allow(principal.tenant_id):
            return None, "RATE_LIMITED", "Tenant MCP invocation rate limit exceeded."

        tool = self.repo.get_tool(principal.tenant_id, tool_id)
        if tool is None:
            return None, "NOT_FOUND", "MCP tool not found."
        if tool["status"] == "archived":
            return None, "TOOL_ARCHIVED", "Archived MCP tool cannot be invoked."

        try:
            validate_arguments_against_schema(tool["schema"], req.arguments)
        except SchemaValidationError as exc:
            return None, "SCHEMA_VALIDATION_ERROR", str(exc)

        raw_cap = (
            req.capability_token
            if req.capability_token is not None
            else header_capability_token
        )
        cap_ok, cap_hash = self.verify_capability_token(
            principal.tenant_id, str(tool["required_capability"]), raw_cap
        )
        if not cap_ok:
            return (
                None,
                "CAPABILITY_DENIED",
                f"Valid capability token required for '{tool['required_capability']}'.",
            )

        degraded = self.is_tenant_degraded(principal.tenant_id)
        exec_id = f"exec-{uuid.uuid4().hex[:12]}"
        now = _utc_now_iso()

        if bool(tool["requires_approval"]):
            approval_status: ApprovalStatus = "pending"
            approved_by = ""
            result_obj: dict[str, Any] = {
                "status": "awaiting_hitl_approval",
                "degraded_fallback_used": degraded,
            }
            event_type = "MCP_EXECUTION_PENDING_APPROVAL"
        else:
            approval_status = "executed"
            approved_by = "auto"
            result_obj = self._execute_tool_payload(
                tenant_id=principal.tenant_id,
                tool=tool,
                arguments=req.arguments,
                executed_by=principal.actor_id,
                degraded=degraded,
            )
            event_type = "MCP_EXECUTION_COMPLETED"

        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": exec_id,
                "tenant_id": principal.tenant_id,
                "tool_id": tool_id,
                "arguments": req.arguments,
                "approval_status": approval_status,
                "capability_token_hash": cap_hash,
                "approved_by": approved_by,
                "result": result_obj,
            },
        )
        record = {
            "id": exec_id,
            "tenant_id": principal.tenant_id,
            "tool_id": tool_id,
            "arguments_json": json.dumps(
                req.arguments, sort_keys=True, separators=(",", ":")
            ),
            "approval_status": approval_status,
            "capability_token_hash": cap_hash,
            "approved_by": approved_by,
            "result_json": json.dumps(
                result_obj, sort_keys=True, separators=(",", ":")
            ),
            "created_at": now,
            "updated_at": now,
            "hmac_seal": seal,
        }
        ledger = self._build_ledger_entry(
            tenant_id=principal.tenant_id,
            event_type=event_type,
            tool_id=tool_id,
            payload={
                "execution_id": exec_id,
                "actor_id": principal.actor_id,
                "approval_status": approval_status,
                "degraded_fallback_used": degraded,
            },
            created_at=now,
        )
        created = self.repo.create_execution(record=record, ledger_entry=ledger)
        return created, None, ""

    def decide_execution(
        self,
        principal: AuthenticatedPrincipal,
        exec_id: str,
        req: MCPDecisionRequest,
    ) -> tuple[dict[str, Any] | None, str | None, str]:
        existing = self.repo.get_execution(principal.tenant_id, exec_id)
        if existing is None:
            return None, "NOT_FOUND", "MCP execution not found."

        current_status: ApprovalStatus = existing["approval_status"]
        action = req.decision
        now = _utc_now_iso()
        degraded = self.is_tenant_degraded(principal.tenant_id)

        if action in {"approve", "approved"}:
            if current_status != "pending":
                return (
                    None,
                    "INVALID_STATE_TRANSITION",
                    f"Cannot approve execution from state '{current_status}'.",
                )
            tool = self.repo.get_tool(principal.tenant_id, str(existing["tool_id"]))
            if tool is None:
                return None, "NOT_FOUND", "Associated MCP tool not found."
            approved_by = principal.actor_id
            ledger_entries: list[dict[str, Any]] = [
                self._build_ledger_entry(
                    tenant_id=principal.tenant_id,
                    event_type="MCP_EXECUTION_APPROVED",
                    tool_id=str(existing["tool_id"]),
                    payload={
                        "execution_id": exec_id,
                        "approved_by": approved_by,
                        "from_status": "pending",
                        "to_status": "approved",
                    },
                    created_at=now,
                )
            ]
            if req.auto_execute:
                target_status: ApprovalStatus = "executed"
                result_obj = self._execute_tool_payload(
                    tenant_id=principal.tenant_id,
                    tool=tool,
                    arguments=existing["arguments"],
                    executed_by=approved_by,
                    degraded=degraded,
                )
                ledger_entries.append(
                    self._build_ledger_entry(
                        tenant_id=principal.tenant_id,
                        event_type="MCP_EXECUTION_COMPLETED",
                        tool_id=str(existing["tool_id"]),
                        payload={
                            "execution_id": exec_id,
                            "approved_by": approved_by,
                            "from_status": "approved",
                            "to_status": "executed",
                        },
                        created_at=now,
                    )
                )
            else:
                target_status = "approved"
                result_obj = {
                    "status": "approved_ready_to_execute",
                    "approved_by": approved_by,
                    "degraded_fallback_used": degraded,
                }
        elif action in {"reject", "rejected"}:
            if current_status != "pending":
                return (
                    None,
                    "INVALID_STATE_TRANSITION",
                    f"Cannot reject execution from state '{current_status}'.",
                )
            target_status = "rejected"
            approved_by = principal.actor_id
            result_obj = {
                "status": "rejected",
                "rejected_by": approved_by,
                "degraded_fallback_used": degraded,
            }
            ledger_entries = [
                self._build_ledger_entry(
                    tenant_id=principal.tenant_id,
                    event_type="MCP_EXECUTION_REJECTED",
                    tool_id=str(existing["tool_id"]),
                    payload={
                        "execution_id": exec_id,
                        "rejected_by": approved_by,
                        "from_status": "pending",
                        "to_status": "rejected",
                    },
                    created_at=now,
                )
            ]
        elif action == "execute":
            if current_status != "approved":
                return (
                    None,
                    "INVALID_STATE_TRANSITION",
                    f"Cannot execute from state '{current_status}'; must be 'approved'.",
                )
            tool = self.repo.get_tool(principal.tenant_id, str(existing["tool_id"]))
            if tool is None:
                return None, "NOT_FOUND", "Associated MCP tool not found."
            target_status = "executed"
            approved_by = str(existing["approved_by"]) or principal.actor_id
            result_obj = self._execute_tool_payload(
                tenant_id=principal.tenant_id,
                tool=tool,
                arguments=existing["arguments"],
                executed_by=principal.actor_id,
                degraded=degraded,
            )
            ledger_entries = [
                self._build_ledger_entry(
                    tenant_id=principal.tenant_id,
                    event_type="MCP_EXECUTION_COMPLETED",
                    tool_id=str(existing["tool_id"]),
                    payload={
                        "execution_id": exec_id,
                        "executed_by": principal.actor_id,
                        "from_status": "approved",
                        "to_status": "executed",
                    },
                    created_at=now,
                )
            ]
        else:
            return (
                None,
                "INVALID_STATE_TRANSITION",
                f"Unsupported decision action '{action}'.",
            )

        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": exec_id,
                "tenant_id": principal.tenant_id,
                "tool_id": existing["tool_id"],
                "arguments": existing["arguments"],
                "approval_status": target_status,
                "capability_token_hash": existing["capability_token_hash"],
                "approved_by": approved_by,
                "result": result_obj,
            },
        )
        updated = self.repo.update_execution_status(
            tenant_id=principal.tenant_id,
            exec_id=exec_id,
            expected_status=current_status,
            new_status=target_status,
            approved_by=approved_by,
            result_json=json.dumps(result_obj, sort_keys=True, separators=(",", ":")),
            updated_at=now,
            hmac_seal=seal,
            ledger_entries=ledger_entries,
        )
        if updated is None:
            return (
                None,
                "INVALID_STATE_TRANSITION",
                "Execution state changed concurrently.",
            )
        return updated, None, ""


def create_mcp_server_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Build the FastAPI v2 application for R27-F12 wired through LiveCallAuthGuard."""
    service = MCPServerService(db_path=db_path, seal_secret=seal_secret)
    app = FastAPI(
        title="Live Call R27-F12 Typed MCP Server & Tool-Schema Contract",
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
    def stream_mcp_events(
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

    @app.post(f"{API_BASE_PATH}/tools", status_code=201)
    def create_tool(
        payload: MCPToolCreateRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        try:
            created, replayed = service.create_tool(
                principal,
                payload,
                idempotency_key=idempotency_key.strip() if idempotency_key else None,
            )
        except SchemaValidationError as exc:
            return _err(400, "SCHEMA_VALIDATION_ERROR", str(exc), x_correlation_id)
        headers = {"Cache-Control": "no-store"}
        if replayed:
            headers["X-Idempotent-Replay"] = "true"
        return JSONResponse(status_code=201, content=created, headers=headers)

    @app.get(f"{API_BASE_PATH}/tools")
    def list_tools(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = service.repo.list_tools(principal.tenant_id, limit=limit, offset=offset)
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

    @app.get(f"{API_BASE_PATH}/tools/{{tool_id}}")
    def get_tool(
        tool_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        item = service.repo.get_tool(principal.tenant_id, tool_id)
        if item is None:
            return _err(404, "TOOL_NOT_FOUND", "MCP tool not found.", x_correlation_id)
        return JSONResponse(
            status_code=200,
            content={**item, "seal_verified": service.verify_tool_seal(item)},
            headers={"Cache-Control": "no-store"},
        )

    @app.patch(f"{API_BASE_PATH}/tools/{{tool_id}}")
    def update_tool(
        tool_id: str,
        payload: MCPToolUpdateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        try:
            updated, err_code = service.update_tool(principal, tool_id, payload)
        except SchemaValidationError as exc:
            return _err(400, "SCHEMA_VALIDATION_ERROR", str(exc), x_correlation_id)
        if err_code == "NOT_FOUND":
            return _err(404, "TOOL_NOT_FOUND", "MCP tool not found.", x_correlation_id)
        if err_code == "VERSION_CONFLICT" or updated is None:
            return _err(
                409,
                "OPTIMISTIC_LOCK_CONFLICT",
                "MCP tool version mismatch.",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200, content=updated, headers={"Cache-Control": "no-store"}
        )

    @app.delete(f"{API_BASE_PATH}/tools/{{tool_id}}")
    def delete_tool(
        tool_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        deleted = service.delete_tool(principal, tool_id)
        if not deleted:
            return _err(404, "TOOL_NOT_FOUND", "MCP tool not found.", x_correlation_id)
        return JSONResponse(
            status_code=200,
            content={
                "deleted": True,
                "id": tool_id,
                "tenant_id": principal.tenant_id,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/tools/{{tool_id}}/invoke", status_code=201)
    def invoke_tool(
        tool_id: str,
        payload: MCPToolInvokeRequest,
        request: Request,
        x_mcp_capability_token: str | None = Header(
            default=None, alias="X-MCP-Capability-Token"
        ),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        result, err_code, err_msg = service.invoke_tool(
            principal,
            tool_id,
            payload,
            header_capability_token=x_mcp_capability_token,
        )
        if err_code == "RATE_LIMITED":
            return _err(429, "RATE_LIMIT_EXCEEDED", err_msg, x_correlation_id)
        if err_code == "NOT_FOUND":
            return _err(404, "TOOL_NOT_FOUND", err_msg, x_correlation_id)
        if err_code == "TOOL_ARCHIVED":
            return _err(409, "TOOL_ARCHIVED", err_msg, x_correlation_id)
        if err_code == "SCHEMA_VALIDATION_ERROR":
            return _err(400, "SCHEMA_VALIDATION_ERROR", err_msg, x_correlation_id)
        if err_code == "CAPABILITY_DENIED" or result is None:
            return _err(403, "CAPABILITY_DENIED", err_msg, x_correlation_id)
        return JSONResponse(
            status_code=201, content=result, headers={"Cache-Control": "no-store"}
        )

    @app.post(f"{API_BASE_PATH}/executions/{{exec_id}}/decision")
    def decide_execution(
        exec_id: str,
        payload: MCPDecisionRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        updated, err_code, err_msg = service.decide_execution(
            principal, exec_id, payload
        )
        if err_code == "NOT_FOUND":
            return _err(404, "EXECUTION_NOT_FOUND", err_msg, x_correlation_id)
        if err_code == "INVALID_STATE_TRANSITION" or updated is None:
            return _err(409, "INVALID_STATE_TRANSITION", err_msg, x_correlation_id)
        return JSONResponse(
            status_code=200,
            content={
                **updated,
                "seal_verified": service.verify_execution_seal(updated),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/executions/{{exec_id}}")
    def get_execution(
        exec_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        item = service.repo.get_execution(principal.tenant_id, exec_id)
        if item is None:
            return _err(
                404, "EXECUTION_NOT_FOUND", "MCP execution not found.", x_correlation_id
            )
        return JSONResponse(
            status_code=200,
            content={**item, "seal_verified": service.verify_execution_seal(item)},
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
        if enabled is not None:
            target_enabled = enabled
        elif payload is not None and payload.enabled is not None:
            target_enabled = payload.enabled
        elif payload is not None and payload.degraded is not None:
            target_enabled = payload.degraded
        else:
            return _err(
                400,
                "MISSING_ENABLED_FLAG",
                "Provide 'enabled' query parameter or JSON body.",
                x_correlation_id,
            )
        active = service.set_tenant_degraded(principal.tenant_id, target_enabled)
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
        tools = service.repo.list_tools(principal.tenant_id, limit=50, offset=0)
        executions = service.repo.list_executions(principal.tenant_id, limit=50)
        if state_override in {"loading", "empty", "error", "active", "degraded"}:
            ui_state = state_override
        elif service.is_tenant_degraded(principal.tenant_id):
            ui_state = "degraded"
        elif not tools:
            ui_state = "empty"
        else:
            ui_state = "active"
        html_doc = render_mcp_server_console(
            principal.tenant_id,
            API_BASE_PATH,
            state=ui_state,
            tools=tools,
            executions=executions,
            error_message="Simulated MCP contract engine fault"
            if ui_state == "error"
            else "",
        )
        return HTMLResponse(
            content=html_doc, status_code=200, headers={"Cache-Control": "no-store"}
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F12",
        api_base="/api/v2/live_call/typed-mcp-server-tool-schema-contract",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=service._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
