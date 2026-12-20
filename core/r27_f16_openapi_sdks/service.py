"""R27-F16: 100% 4-layer production Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Query, Request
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

from .ui import render_openapi_sdks_console

FEATURE_ID = "R27-F16"
API_BASE_PATH = "/api/v2/live_call/frozen-v1-0-openapi-grpc-typed-client-sdks"
UI_BASE_PATH = "/ui/r27-f16"
CLOUDEVENT_TYPE = "com.sonora.r27.frozen_v1_0_openapi_grpc_typed_client_sdks.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f16_api_key_grants.sql"
)

ContractStatus = Literal["active", "degraded", "archived"]
TargetLang = Literal["python", "typescript", "go"]

_IDENT_RE = re.compile(r"[^a-zA-Z0-9]+")


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _compute_frozen_sha256(
    *,
    contract_name: str,
    semver: str,
    openapi_spec: dict[str, Any],
    grpc_proto_idl: str,
) -> str:
    canonical = json.dumps(
        {
            "contract_name": contract_name,
            "semver": semver,
            "openapi_spec": openapi_spec,
            "grpc_proto_idl": grpc_proto_idl.strip(),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _extract_operations(openapi_spec: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Extract sorted (path, method, operation_id) tuples from an OpenAPI spec."""
    raw_paths = openapi_spec.get("paths")
    if not isinstance(raw_paths, dict):
        return []
    ops: list[tuple[str, str, str]] = []
    for path in sorted(raw_paths.keys()):
        methods = raw_paths[path]
        if not isinstance(methods, dict):
            continue
        for method in sorted(methods.keys()):
            spec_obj = methods[method]
            method_lower = str(method).lower()
            if method_lower not in {"get", "post", "put", "patch", "delete"}:
                continue
            op_id = ""
            if isinstance(spec_obj, dict) and isinstance(
                spec_obj.get("operationId"), str
            ):
                op_id = str(spec_obj["operationId"]).strip()
            if not op_id:
                slug = _IDENT_RE.sub("_", path).strip("_") or "root"
                op_id = f"{method_lower}_{slug}"
            ops.append((str(path), method_lower.upper(), op_id))
    return ops


def _to_snake_case(name: str) -> str:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    cleaned = _IDENT_RE.sub("_", spaced).strip("_").lower()
    return cleaned or "call_endpoint"


def _to_camel_case(name: str) -> str:
    parts = [p for p in _IDENT_RE.split(name) if p]
    if not parts:
        return "callEndpoint"
    first = parts[0][0].lower() + parts[0][1:]
    rest = [p[0].upper() + p[1:] for p in parts[1:]]
    return first + "".join(rest)


def _to_pascal_case(name: str) -> str:
    parts = [p for p in _IDENT_RE.split(name) if p]
    if not parts:
        return "CallEndpoint"
    return "".join(p[0].upper() + p[1:] for p in parts)


def generate_typed_sdk(
    *,
    contract_name: str,
    semver: str,
    frozen_sha256: str,
    openapi_spec: dict[str, Any],
    target_lang: TargetLang,
) -> tuple[str, str]:
    """Deterministically generate a typed client SDK stub and its SHA-256 digest."""
    ops = _extract_operations(openapi_spec)
    class_name = _to_pascal_case(contract_name) + "Client"

    if target_lang == "python":
        lines = [
            f'"""Auto-generated Python SDK for {contract_name}@{semver}."""',
            f'FROZEN_SHA256 = "{frozen_sha256}"',
            "",
            "from typing import Any",
            "",
            f"class {class_name}:",
            "    def __init__(self, base_url: str, token: str) -> None:",
            "        self.base_url = base_url.rstrip('/')",
            "        self.token = token",
            "",
        ]
        if not ops:
            lines.append("    def health(self) -> dict[str, Any]:")
            lines.append('        return {"method": "GET", "path": "/health"}')
        for path, method, op_id in ops:
            fn_name = _to_snake_case(op_id)
            lines.append(
                f"    def {fn_name}(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:"
            )
            lines.append(
                f'        return {{"method": "{method}", "path": "{path}", "payload": payload}}'
            )
        code = "\n".join(lines) + "\n"
    elif target_lang == "typescript":
        lines = [
            f"// Auto-generated TypeScript SDK for {contract_name}@{semver}",
            f'export const FROZEN_SHA256 = "{frozen_sha256}";',
            "",
            "export interface RequestDescriptor {",
            "  method: string;",
            "  path: string;",
            "  payload?: Record<string, unknown>;",
            "}",
            "",
            f"export class {class_name} {{",
            "  constructor(private readonly baseUrl: string, private readonly token: string) {}",
            "",
        ]
        if not ops:
            lines.append("  health(): RequestDescriptor {")
            lines.append('    return { method: "GET", path: "/health" };')
            lines.append("  }")
        for path, method, op_id in ops:
            fn_name = _to_camel_case(op_id)
            lines.append(
                f"  {fn_name}(payload?: Record<string, unknown>): RequestDescriptor {{"
            )
            lines.append(
                f'    return {{ method: "{method}", path: "{path}", payload }};'
            )
            lines.append("  }")
        lines.append("}")
        code = "\n".join(lines) + "\n"
    else:
        pkg_name = _to_snake_case(contract_name).replace("_", "") or "sdk"
        lines = [
            f"// Auto-generated Go SDK for {contract_name}@{semver}",
            f"package {pkg_name}",
            "",
            f'const FrozenSHA256 = "{frozen_sha256}"',
            "",
            "type RequestDescriptor struct {",
            "    Method string",
            "    Path   string",
            "}",
            "",
            f"type {class_name} struct {{",
            "    BaseURL string",
            "    Token   string",
            "}",
            "",
        ]
        if not ops:
            lines.append(f"func (c *{class_name}) Health() RequestDescriptor {{")
            lines.append('    return RequestDescriptor{Method: "GET", Path: "/health"}')
            lines.append("}")
        for path, method, op_id in ops:
            fn_name = _to_pascal_case(op_id)
            lines.append(f"func (c *{class_name}) {fn_name}() RequestDescriptor {{")
            lines.append(
                f'    return RequestDescriptor{{Method: "{method}", Path: "{path}"}}'
            )
            lines.append("}")
        code = "\n".join(lines) + "\n"

    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
    return code, digest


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


class CreateContractRequest(BaseModel):
    contract_name: str = Field(min_length=1, max_length=128)
    semver: str = Field(default="1.0.0", min_length=1, max_length=32)
    openapi_spec: dict[str, Any] = Field(default_factory=dict)
    grpc_proto_idl: str = Field(min_length=1, max_length=32000)
    scopes: list[str] = Field(default_factory=list, max_length=64)


class UpdateContractRequest(BaseModel):
    expected_version: int = Field(ge=1)
    contract_name: str | None = Field(default=None, min_length=1, max_length=128)
    semver: str | None = Field(default=None, min_length=1, max_length=32)
    status: ContractStatus | None = None
    openapi_spec: dict[str, Any] | None = None
    grpc_proto_idl: str | None = Field(default=None, min_length=1, max_length=32000)
    scopes: list[str] | None = Field(default=None, max_length=64)


class GenerateSdkRequest(BaseModel):
    target_lang: TargetLang


class DegradedModeRequest(BaseModel):
    enabled: bool


class OpenApiSdksRepository:
    """SQLite WAL-backed repository for R27-F16 frozen contracts and typed SDKs."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F16",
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
        contract_id: str | None,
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
                "contract_id": contract_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_sdk_usage_ledger_f16
                (id, tenant_id, event_type, contract_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, contract_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=contract_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_contract(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "contract_name": str(row["contract_name"]),
            "semver": str(row["semver"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "frozen_sha256": str(row["frozen_sha256"]),
            "openapi_spec": json.loads(str(row["openapi_spec_json"])),
            "grpc_proto_idl": str(row["grpc_proto_idl"]),
            "scopes": json.loads(str(row["scopes_json"])),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }

    def _row_to_sdk(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "contract_id": str(row["contract_id"]),
            "target_lang": str(row["target_lang"]),
            "generated_code": str(row["generated_code"]),
            "sha256_digest": str(row["sha256_digest"]),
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
                FROM live_call_sdk_idempotency_f16
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_contract(
        self,
        *,
        tenant_id: str,
        req: CreateContractRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        contract_id = f"ctr-{uuid.uuid4().hex[:12]}"
        status: ContractStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        frozen_sha256 = _compute_frozen_sha256(
            contract_name=req.contract_name,
            semver=req.semver,
            openapi_spec=req.openapi_spec,
            grpc_proto_idl=req.grpc_proto_idl,
        )
        openapi_json = json.dumps(req.openapi_spec, sort_keys=True)
        scopes_json = json.dumps(req.scopes, sort_keys=True)
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": contract_id,
                "tenant_id": tenant_id,
                "contract_name": req.contract_name,
                "semver": req.semver,
                "status": status,
                "version": 1,
                "frozen_sha256": frozen_sha256,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_api_key_grants_f16
                    (id, tenant_id, contract_name, semver, status, version,
                     frozen_sha256, openapi_spec_json, grpc_proto_idl, scopes_json,
                     created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    contract_id,
                    tenant_id,
                    req.contract_name,
                    req.semver,
                    status,
                    frozen_sha256,
                    openapi_json,
                    req.grpc_proto_idl,
                    scopes_json,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_api_key_grants_f16 WHERE id = ? AND tenant_id = ?",
                (contract_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_contract(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="contract.frozen",
                contract_id=contract_id,
                payload={
                    "contract_name": req.contract_name,
                    "semver": req.semver,
                    "frozen_sha256": frozen_sha256,
                    "version": 1,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_sdk_idempotency_f16
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (
                        tenant_id,
                        idempotency_key,
                        json.dumps(body, sort_keys=True),
                        now,
                    ),
                )
            conn.commit()
        return 201, body

    def list_contracts(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_api_key_grants_f16
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_contract(r) for r in rows]

    def get_contract(self, tenant_id: str, contract_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_api_key_grants_f16
                WHERE id = ? AND tenant_id = ?
                """,
                (contract_id, tenant_id),
            ).fetchone()
        return self._row_to_contract(row) if row is not None else None

    def update_contract(
        self, tenant_id: str, contract_id: str, req: UpdateContractRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_api_key_grants_f16
                WHERE id = ? AND tenant_id = ?
                """,
                (contract_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "CONTRACT_NOT_FOUND",
                    "message": "Contract not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }

            existing_spec: dict[str, Any] = json.loads(str(row["openapi_spec_json"]))
            new_spec = (
                req.openapi_spec if req.openapi_spec is not None else existing_spec
            )

            # Reject breaking removal of frozen OpenAPI paths
            existing_paths_obj = existing_spec.get("paths")
            new_paths_obj = new_spec.get("paths")
            existing_paths = (
                set(existing_paths_obj.keys())
                if isinstance(existing_paths_obj, dict)
                else set()
            )
            new_paths = (
                set(new_paths_obj.keys()) if isinstance(new_paths_obj, dict) else set()
            )
            removed_paths = sorted(existing_paths - new_paths)
            if removed_paths:
                return 409, {
                    "code": "BREAKING_CONTRACT_CHANGE",
                    "message": f"Cannot remove frozen paths: {', '.join(removed_paths)}",
                    "removed_paths": removed_paths,
                }

            new_name = (
                req.contract_name
                if req.contract_name is not None
                else str(row["contract_name"])
            )
            new_semver = req.semver if req.semver is not None else str(row["semver"])
            new_status = req.status if req.status is not None else str(row["status"])
            new_proto = (
                req.grpc_proto_idl
                if req.grpc_proto_idl is not None
                else str(row["grpc_proto_idl"])
            )
            new_scopes: list[str] = (
                req.scopes
                if req.scopes is not None
                else json.loads(str(row["scopes_json"]))
            )
            new_ver = current_ver + 1
            new_frozen_sha256 = _compute_frozen_sha256(
                contract_name=new_name,
                semver=new_semver,
                openapi_spec=new_spec,
                grpc_proto_idl=new_proto,
            )
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": contract_id,
                    "tenant_id": tenant_id,
                    "contract_name": new_name,
                    "semver": new_semver,
                    "status": new_status,
                    "version": new_ver,
                    "frozen_sha256": new_frozen_sha256,
                },
            )
            conn.execute(
                """
                UPDATE live_call_api_key_grants_f16
                SET contract_name = ?, semver = ?, status = ?, version = ?,
                    frozen_sha256 = ?, openapi_spec_json = ?, grpc_proto_idl = ?,
                    scopes_json = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_semver,
                    new_status,
                    new_ver,
                    new_frozen_sha256,
                    json.dumps(new_spec, sort_keys=True),
                    new_proto,
                    json.dumps(new_scopes, sort_keys=True),
                    now,
                    seal,
                    contract_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_api_key_grants_f16 WHERE id = ? AND tenant_id = ?",
                (contract_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="contract.updated",
                contract_id=contract_id,
                payload={
                    "version": new_ver,
                    "status": new_status,
                    "frozen_sha256": new_frozen_sha256,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_contract(updated), "event": event}

    def delete_contract(
        self, tenant_id: str, contract_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_api_key_grants_f16 WHERE id = ? AND tenant_id = ?",
                (contract_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "CONTRACT_NOT_FOUND",
                    "message": "Contract not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="contract.deleted",
                contract_id=contract_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": contract_id, "event": event}

    def generate_sdk(
        self, tenant_id: str, contract_id: str, req: GenerateSdkRequest
    ) -> tuple[int, dict[str, Any]]:
        degraded = self.is_degraded(tenant_id)
        now = _utc_now_iso()
        sdk_id = f"sdk-{uuid.uuid4().hex[:12]}"
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_api_key_grants_f16 WHERE id = ? AND tenant_id = ?",
                (contract_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "CONTRACT_NOT_FOUND",
                    "message": "Contract not found",
                }
            contract = self._row_to_contract(row)
            code, sha256_digest = generate_typed_sdk(
                contract_name=str(contract["contract_name"]),
                semver=str(contract["semver"]),
                frozen_sha256=str(contract["frozen_sha256"]),
                openapi_spec=dict(contract["openapi_spec"]),
                target_lang=req.target_lang,
            )
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": sdk_id,
                    "tenant_id": tenant_id,
                    "contract_id": contract_id,
                    "target_lang": req.target_lang,
                    "sha256_digest": sha256_digest,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_sdk_artifacts_f16
                    (id, tenant_id, contract_id, target_lang, generated_code,
                     sha256_digest, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sdk_id,
                    tenant_id,
                    contract_id,
                    req.target_lang,
                    code,
                    sha256_digest,
                    now,
                    seal,
                ),
            )
            sdk_row = conn.execute(
                "SELECT * FROM live_call_sdk_artifacts_f16 WHERE id = ? AND tenant_id = ?",
                (sdk_id, tenant_id),
            ).fetchone()
            assert sdk_row is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="sdk.generated",
                contract_id=contract_id,
                payload={
                    "sdk_id": sdk_id,
                    "target_lang": req.target_lang,
                    "sha256_digest": sha256_digest,
                    "degraded_mode": degraded,
                },
            )
            conn.commit()
        return 201, {
            "sdk": self._row_to_sdk(sdk_row),
            "degraded_mode": degraded,
            "event": event,
        }

    def list_sdks(self, tenant_id: str, contract_id: str) -> tuple[int, dict[str, Any]]:
        with self._connect() as conn:
            contract_row = conn.execute(
                "SELECT id FROM live_call_api_key_grants_f16 WHERE id = ? AND tenant_id = ?",
                (contract_id, tenant_id),
            ).fetchone()
            if contract_row is None:
                return 404, {
                    "code": "CONTRACT_NOT_FOUND",
                    "message": "Contract not found",
                }
            rows = conn.execute(
                """
                SELECT * FROM live_call_sdk_artifacts_f16
                WHERE contract_id = ? AND tenant_id = ?
                ORDER BY created_at DESC
                """,
                (contract_id, tenant_id),
            ).fetchall()
        return 200, {"items": [self._row_to_sdk(r) for r in rows]}

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        clamped = max(1, min(limit, 200))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, contract_id, payload_json, hmac_seal, created_at
                FROM live_call_sdk_usage_ledger_f16
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, clamped),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "contract_id": r["contract_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_openapi_sdks_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F16 Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = OpenApiSdksRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F16 Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs",
        version="2.0.0",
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
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "status": "degraded" if degraded else "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": degraded,
            },
        )

    @app.get(f"{API_BASE_PATH}/stream", response_model=None)
    def stream(request: Request, max_events: int = 1) -> StreamingResponse:
        principal = _auth(request, RoleTier.VIEWER)
        count = max(1, min(max_events, 20))

        def _gen() -> Iterator[str]:
            for seq in range(count):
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

    @app.post(f"{API_BASE_PATH}/contracts")
    def create_contract(
        request: Request,
        payload: CreateContractRequest,
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        idempotency_key = request.headers.get("idempotency-key")
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_contract(
            tenant_id=principal.tenant_id,
            req=payload,
            idempotency_key=idempotency_key,
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/contracts")
    def list_contracts(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_contracts(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/contracts/{{contract_id}}")
    def get_contract(request: Request, contract_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_contract(principal.tenant_id, contract_id)
        if item is None:
            return _json(
                404, {"code": "CONTRACT_NOT_FOUND", "message": "Contract not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/contracts/{{contract_id}}")
    def update_contract(
        request: Request, contract_id: str, payload: UpdateContractRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_contract(principal.tenant_id, contract_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/contracts/{{contract_id}}")
    def delete_contract(request: Request, contract_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_contract(principal.tenant_id, contract_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/contracts/{{contract_id}}/sdks")
    def generate_sdk(
        request: Request, contract_id: str, payload: GenerateSdkRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.generate_sdk(principal.tenant_id, contract_id, payload)
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/contracts/{{contract_id}}/sdks")
    def list_sdks(request: Request, contract_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        status, body = repo.list_sdks(principal.tenant_id, contract_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def set_degraded_mode(
        request: Request, payload: DegradedModeRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, payload.enabled)
        return _json(200, {"tenant_id": principal.tenant_id, "degraded_mode": enabled})

    @app.get(f"{API_BASE_PATH}/ledger")
    def list_ledger(request: Request, limit: int = 50) -> JSONResponse:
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
            content=render_openapi_sdks_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F16",
        api_base="/api/v2/live_call/frozen-v1-0-openapi-grpc-typed-client-sdks",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
