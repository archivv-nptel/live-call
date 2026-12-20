"""R27-F79: Open-Weight AI Model Research & Commercial-Safe Voice Stack Service."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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
from core.runtime.hardening import attach_feature_hardening_routes, paginate_items
from core.runtime.resilience import SQLiteDegradedStateStore

FEATURE_ID = "R27-F79"
API_BASE_PATH = "/api/v2/live_call/open-weight-ai-model-research-voice-stack"
UI_BASE_PATH = "/ui/r27-f79"
CLOUDEVENT_TYPE = "com.livecall.r27_f79.voice_stack.updated"
NORMAL_EFFECTIVE_MODE = "balanced_l40s_stack"
DEGRADED_EFFECTIVE_MODE = "budget_l4_cpu_fallback"

MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f79_voice_models.sql"
)

QUARANTINED_MODELS: frozenset[str] = frozenset(
    {
        "livekit-turn-v1",
        "livekit-turn-detector-v1",
        "ten-framework",
        "xtts-v2",
        "fish-s2-pro",
    }
)

APPROVED_LICENSES: dict[str, str] = {
    "silero-vad": "MIT",
    "pipecat-smart-turn-v3.2": "BSD-2-Clause",
    "parakeet-tdt-0.6b-v2": "CC-BY-4.0",
    "parakeet-tdt-0.6b-v3": "CC-BY-4.0",
    "qwen3-asr-0.6b": "Apache-2.0",
    "qwen3.5-4b-fp8": "Apache-2.0",
    "qwen3.5-9b-fp8": "Apache-2.0",
    "qwen3-30b-a3b-fp8": "Apache-2.0",
    "qwen3guard-stream": "Apache-2.0",
    "kokoro-82m": "Apache-2.0",
    "qwen3-tts-1.7b": "Apache-2.0",
    "none": "N/A",
}

COMBO_DEFAULTS: dict[str, tuple[float, int, str]] = {
    "budget_l4": (0.69, 20, "budget_l4_stack"),
    "balanced_l40s": (1.09, 40, "balanced_l40s_stack"),
    "enterprise_h100": (2.89, 100, "enterprise_h100_stack"),
}

PROPRIETARY_BASELINE_USD_PER_MIN = 0.12
P95_LATENCY_SLA_MS = 750.0


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _sha256_hex(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _compute_unit_economics(
    gpu_hourly_usd: float, concurrent_channels: int
) -> tuple[float, float]:
    """Compute estimated $/voice-min and gross margin % vs proprietary $0.12/min baseline."""
    channels = max(concurrent_channels, 1)
    gpu_per_min = gpu_hourly_usd / (60.0 * channels)
    # Include R02 TTS + SFU egress overhead ($0.004/min)
    total_per_min = round(gpu_per_min + 0.004, 5)
    margin = round(
        max(0.0, (1.0 - (total_per_min / PROPRIETARY_BASELINE_USD_PER_MIN)) * 100.0), 2
    )
    return total_per_min, margin


class VoiceStackCreateRequest(BaseModel):
    """Pydantic request payload for creating a commercial-safe open-weight voice stack."""

    name: str = Field(min_length=1, max_length=160)
    combo_tier: str = Field(
        default="balanced_l40s",
        pattern=r"^(budget_l4|balanced_l40s|enterprise_h100)$",
    )
    vad_model: str = Field(default="silero-vad", min_length=2, max_length=80)
    eot_model: str = Field(
        default="pipecat-smart-turn-v3.2", min_length=2, max_length=80
    )
    asr_model: str = Field(default="qwen3-asr-0.6b", min_length=2, max_length=80)
    talker_llm: str = Field(default="qwen3.5-9b-fp8", min_length=2, max_length=80)
    thinker_llm: str = Field(default="none", min_length=2, max_length=80)
    guard_model: str = Field(default="qwen3guard-stream", min_length=2, max_length=80)
    r02_tts_model: str = Field(default="qwen3-tts-1.7b", min_length=2, max_length=80)
    defer_until_eot: bool = True
    p95_turn_latency_ms: float = Field(default=580.0, ge=50.0, le=5000.0)


class VoiceStackPatchRequest(BaseModel):
    """Optimistic-locked update request for an existing voice stack."""

    version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=1, max_length=160)
    combo_tier: str | None = Field(
        default=None, pattern=r"^(budget_l4|balanced_l40s|enterprise_h100)$"
    )
    p95_turn_latency_ms: float | None = Field(default=None, ge=50.0, le=5000.0)
    defer_until_eot: bool | None = None


class DegradedModeRequest(BaseModel):
    """Tenant-scoped degraded-mode toggle payload."""

    enabled: bool


class OpenWeightVoiceStackRepository:
    """SQLite WAL repository for R27-F79 voice stacks and HMAC-sealed ledger."""

    def __init__(self, db_path: Path | str, seal_secret: bytes) -> None:
        self.db_path = Path(db_path)
        self.seal_secret = seal_secret
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.degraded_store = SQLiteDegradedStateStore(
            db_path=self.db_path, feature_id=FEATURE_ID, seal_secret=self.seal_secret
        )
        self._apply_migrations()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _apply_migrations(self) -> None:
        sql = MIGRATION_PATH.read_text(encoding="utf-8")
        with self._connect() as conn:
            conn.executescript(sql)

    def _append_ledger(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        stack_id: str,
        action: str,
        actor_id: str,
        details: dict[str, Any],
    ) -> None:
        entry_id = f"f79-led-{uuid.uuid4().hex[:12]}"
        created_at = _utc_now()
        details_json = json.dumps(details, sort_keys=True, separators=(",", ":"))
        entry_hash = _sha256_hex(
            f"{entry_id}|{tenant_id}|{stack_id}|{action}|{details_json}|{created_at}"
        )
        seal_payload = json.dumps(
            {
                "id": entry_id,
                "tenant_id": tenant_id,
                "stack_id": stack_id,
                "action": action,
                "actor_id": actor_id,
                "details_json": details_json,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        hmac_seal = hmac.new(self.seal_secret, seal_payload, hashlib.sha256).hexdigest()
        conn.execute(
            """
            INSERT INTO live_call_f79_usage_ledger
                (id, tenant_id, stack_id, action, actor_id, details_json, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                stack_id,
                action,
                actor_id,
                details_json,
                entry_hash,
                hmac_seal,
                created_at,
            ),
        )

    def is_degraded(self, tenant_id: str) -> bool:
        return self.degraded_store.is_degraded(tenant_id)

    def set_degraded(self, tenant_id: str, enabled: bool) -> bool:
        return self.degraded_store.set_degraded(tenant_id, enabled)

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "combo_tier": str(row["combo_tier"]),
            "vad_model": str(row["vad_model"]),
            "eot_model": str(row["eot_model"]),
            "asr_model": str(row["asr_model"]),
            "talker_llm": str(row["talker_llm"]),
            "thinker_llm": str(row["thinker_llm"]),
            "guard_model": str(row["guard_model"]),
            "r02_tts_model": str(row["r02_tts_model"]),
            "defer_until_eot": bool(row["defer_until_eot"]),
            "p95_turn_latency_ms": float(row["p95_turn_latency_ms"]),
            "latency_sla_breached": bool(row["latency_sla_breached"]),
            "gpu_hourly_usd": float(row["gpu_hourly_usd"]),
            "concurrent_channels": int(row["concurrent_channels"]),
            "est_cost_per_voice_min_usd": float(row["est_cost_per_voice_min_usd"]),
            "est_gross_margin_pct": float(row["est_gross_margin_pct"]),
            "license_audit_sha256": str(row["license_audit_sha256"]),
            "effective_mode": str(row["effective_mode"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_stack(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        payload: VoiceStackCreateRequest,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        req_hash = _sha256_hex(payload.model_dump_json())
        degraded = self.is_degraded(tenant_id)
        tier = "budget_l4" if degraded else payload.combo_tier
        gpu_hourly, channels, norm_mode = COMBO_DEFAULTS[tier]
        effective_mode = DEGRADED_EFFECTIVE_MODE if degraded else norm_mode
        cost_min, margin_pct = _compute_unit_economics(gpu_hourly, channels)
        sla_breached = payload.p95_turn_latency_ms >= P95_LATENCY_SLA_MS

        selected_models = {
            "vad": payload.vad_model,
            "eot": payload.eot_model,
            "asr": payload.asr_model,
            "talker": payload.talker_llm,
            "thinker": payload.thinker_llm,
            "guard": payload.guard_model,
            "r02_tts": payload.r02_tts_model,
        }
        license_audit_sha256 = _sha256_hex(
            json.dumps(
                {
                    k: APPROVED_LICENSES.get(v.lower(), "CUSTOM_AUDIT")
                    for k, v in selected_models.items()
                },
                sort_keys=True,
            )
        )

        with self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    "SELECT resource_id FROM live_call_f79_idempotency WHERE tenant_id = ? AND idempotency_key = ?",
                    (tenant_id, idempotency_key),
                ).fetchone()
                if existing is not None:
                    row = conn.execute(
                        "SELECT * FROM live_call_f79_voice_stacks WHERE id = ? AND tenant_id = ?",
                        (str(existing["resource_id"]), tenant_id),
                    ).fetchone()
                    if row is not None:
                        return self._row_to_dict(row)

            stack_id = f"f79-stk-{uuid.uuid4().hex[:12]}"
            now = _utc_now()
            conn.execute(
                """
                INSERT INTO live_call_f79_voice_stacks (
                    id, tenant_id, name, combo_tier, vad_model, eot_model, asr_model,
                    talker_llm, thinker_llm, guard_model, r02_tts_model, defer_until_eot,
                    p95_turn_latency_ms, latency_sla_breached, gpu_hourly_usd,
                    concurrent_channels, est_cost_per_voice_min_usd, est_gross_margin_pct,
                    license_audit_sha256, effective_mode, version, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    stack_id,
                    tenant_id,
                    payload.name,
                    tier,
                    payload.vad_model,
                    payload.eot_model,
                    payload.asr_model,
                    payload.talker_llm,
                    payload.thinker_llm,
                    payload.guard_model,
                    payload.r02_tts_model,
                    int(payload.defer_until_eot),
                    payload.p95_turn_latency_ms,
                    int(sla_breached),
                    gpu_hourly,
                    channels,
                    cost_min,
                    margin_pct,
                    license_audit_sha256,
                    effective_mode,
                    now,
                    now,
                ),
            )
            if idempotency_key:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO live_call_f79_idempotency
                        (tenant_id, idempotency_key, request_hash, resource_id, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, req_hash, stack_id, now),
                )
            self._append_ledger(
                conn,
                tenant_id=tenant_id,
                stack_id=stack_id,
                action="create",
                actor_id=actor_id,
                details={"combo_tier": tier, "est_cost_per_voice_min_usd": cost_min},
            )
            row = conn.execute(
                "SELECT * FROM live_call_f79_voice_stacks WHERE id = ? AND tenant_id = ?",
                (stack_id, tenant_id),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row)

    def list_stacks(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM live_call_f79_voice_stacks WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def get_stack(self, tenant_id: str, stack_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f79_voice_stacks WHERE id = ? AND tenant_id = ?",
                (stack_id, tenant_id),
            ).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def patch_stack(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        stack_id: str,
        payload: VoiceStackPatchRequest,
    ) -> tuple[dict[str, Any] | None, bool]:
        """Returns (updated_item, conflict_409)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f79_voice_stacks WHERE id = ? AND tenant_id = ?",
                (stack_id, tenant_id),
            ).fetchone()
            if row is None:
                return None, False
            current_ver = int(row["version"])
            if payload.version != current_ver:
                return None, True

            new_name = payload.name if payload.name is not None else str(row["name"])
            new_tier = (
                payload.combo_tier
                if payload.combo_tier is not None
                else str(row["combo_tier"])
            )
            new_latency = (
                payload.p95_turn_latency_ms
                if payload.p95_turn_latency_ms is not None
                else float(row["p95_turn_latency_ms"])
            )
            new_defer = (
                payload.defer_until_eot
                if payload.defer_until_eot is not None
                else bool(row["defer_until_eot"])
            )
            gpu_hourly, channels, norm_mode = COMBO_DEFAULTS[new_tier]
            cost_min, margin_pct = _compute_unit_economics(gpu_hourly, channels)
            sla_breached = new_latency >= P95_LATENCY_SLA_MS
            now = _utc_now()

            conn.execute(
                """
                UPDATE live_call_f79_voice_stacks
                SET name = ?, combo_tier = ?, p95_turn_latency_ms = ?, latency_sla_breached = ?,
                    defer_until_eot = ?, gpu_hourly_usd = ?, concurrent_channels = ?,
                    est_cost_per_voice_min_usd = ?, est_gross_margin_pct = ?,
                    effective_mode = ?, version = version + 1, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_tier,
                    new_latency,
                    int(sla_breached),
                    int(new_defer),
                    gpu_hourly,
                    channels,
                    cost_min,
                    margin_pct,
                    norm_mode,
                    now,
                    stack_id,
                    tenant_id,
                    current_ver,
                ),
            )
            self._append_ledger(
                conn,
                tenant_id=tenant_id,
                stack_id=stack_id,
                action="patch",
                actor_id=actor_id,
                details={"version": current_ver + 1, "combo_tier": new_tier},
            )
            updated = conn.execute(
                "SELECT * FROM live_call_f79_voice_stacks WHERE id = ? AND tenant_id = ?",
                (stack_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated), False

    def delete_stack(self, *, tenant_id: str, actor_id: str, stack_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f79_voice_stacks WHERE id = ? AND tenant_id = ?",
                (stack_id, tenant_id),
            )
            if cur.rowcount == 0:
                return False
            self._append_ledger(
                conn,
                tenant_id=tenant_id,
                stack_id=stack_id,
                action="delete",
                actor_id=actor_id,
                details={"deleted": True},
            )
            return True

    def list_ledger(self, tenant_id: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, stack_id, action, actor_id, details_json, entry_hash, hmac_seal, created_at
                FROM live_call_f79_usage_ledger
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "id": str(r["id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "stack_id": str(r["stack_id"]),
                    "action": str(r["action"]),
                    "actor_id": str(r["actor_id"]),
                    "details": json.loads(str(r["details_json"])),
                    "entry_hash": str(r["entry_hash"]),
                    "hmac_seal": str(r["hmac_seal"]),
                    "created_at": str(r["created_at"]),
                }
                for r in rows
            ]


def create_open_weight_models_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard | None = None,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the R27-F79 Open-Weight AI Model Research & Voice Stack FastAPI sub-app."""
    resolved_db = Path(db_path)
    if seal_secret is None:
        resolved_secret = require_secret("LIVE_CALL_SEAL_SECRET")
    elif isinstance(seal_secret, bytes):
        resolved_secret = seal_secret
    else:
        resolved_secret = seal_secret.encode("utf-8")

    guard = (
        auth_guard
        if auth_guard is not None
        else LiveCallAuthGuard(signing_secret=require_secret("LIVE_CALL_AUTH_SECRET"))
    )
    repo = OpenWeightVoiceStackRepository(
        db_path=resolved_db, seal_secret=resolved_secret
    )
    app = FastAPI(title="R27-F79 Open-Weight AI Model Research", version="2.0.0")

    def _auth(request: Request, tier: RoleTier) -> AuthenticatedPrincipal:
        return guard.authenticate_and_authorize(
            request.headers, required_tier=tier, cookies=request.cookies
        )

    @app.get(f"{API_BASE_PATH}/health")
    def health(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        degraded = repo.is_degraded(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def ui_console(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> HTMLResponse | JSONResponse:
        from .ui import render_f79_ui

        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        html_doc = render_f79_ui(
            tenant_id=principal.tenant_id,
            api_base=API_BASE_PATH,
            degraded=repo.is_degraded(principal.tenant_id),
        )
        return HTMLResponse(
            content=html_doc, status_code=200, headers={"Cache-Control": "no-store"}
        )

    @app.post(f"{API_BASE_PATH}/stacks")
    def create_stack(
        payload: VoiceStackCreateRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)

        # Commercial-safe license quarantine check
        for model_name in (
            payload.vad_model,
            payload.eot_model,
            payload.asr_model,
            payload.talker_llm,
            payload.thinker_llm,
            payload.guard_model,
            payload.r02_tts_model,
        ):
            if model_name.strip().lower() in QUARANTINED_MODELS:
                return JSONResponse(
                    status_code=403,
                    content={
                        "code": "QUARANTINED_LICENSE_MODEL",
                        "message": f"Model '{model_name}' is quarantined due to non-commercial or non-compete weight license.",
                    },
                    headers={"Cache-Control": "no-store"},
                )

        item = repo.create_stack(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            payload=payload,
            idempotency_key=idempotency_key,
        )
        evt = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            tenant_id=principal.tenant_id,
            subject=item["id"],
            data=item,
        )
        return JSONResponse(
            status_code=201,
            content={**item, "cloudevent": evt},
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/stacks")
    def list_stacks(
        request: Request,
        limit: int = Query(default=25, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = repo.list_stacks(principal.tenant_id)
        page = paginate_items(items, limit=limit, offset=offset)
        return JSONResponse(
            status_code=200,
            content=page,
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/stacks/{{stack_id}}")
    def get_stack(
        stack_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        item = repo.get_stack(principal.tenant_id, stack_id)
        if item is None:
            return JSONResponse(
                status_code=404,
                content={"code": "NOT_FOUND", "message": "Voice stack not found"},
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            status_code=200, content=item, headers={"Cache-Control": "no-store"}
        )

    @app.patch(f"{API_BASE_PATH}/stacks/{{stack_id}}")
    def patch_stack(
        stack_id: str,
        payload: VoiceStackPatchRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        updated, conflict = repo.patch_stack(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            stack_id=stack_id,
            payload=payload,
        )
        if conflict:
            return JSONResponse(
                status_code=409,
                content={"code": "VERSION_CONFLICT", "message": "Stale version"},
                headers={"Cache-Control": "no-store"},
            )
        if updated is None:
            return JSONResponse(
                status_code=404,
                content={"code": "NOT_FOUND", "message": "Voice stack not found"},
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            status_code=200, content=updated, headers={"Cache-Control": "no-store"}
        )

    @app.delete(f"{API_BASE_PATH}/stacks/{{stack_id}}")
    def delete_stack(
        stack_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        deleted = repo.delete_stack(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            stack_id=stack_id,
        )
        if not deleted:
            return JSONResponse(
                status_code=404,
                content={"code": "NOT_FOUND", "message": "Voice stack not found"},
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            status_code=200,
            content={"deleted": True, "id": stack_id},
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def set_degraded_mode(
        payload: DegradedModeRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        enabled = repo.set_degraded(principal.tenant_id, payload.enabled)
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "degraded_mode": enabled,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if enabled else NORMAL_EFFECTIVE_MODE
                ),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/events/stream", response_model=None)
    def stream_events(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> StreamingResponse | JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        entries = repo.list_ledger(principal.tenant_id, limit=10)

        def _gen() -> Iterator[str]:
            if not entries:
                evt = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    tenant_id=principal.tenant_id,
                    subject=principal.tenant_id,
                    data={"status": "ready", "feature_id": FEATURE_ID},
                )
                yield f"event: {CLOUDEVENT_TYPE}\ndata: {json.dumps(evt)}\n\n"
                return
            for entry in entries:
                evt = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    tenant_id=principal.tenant_id,
                    subject=str(entry.get("stack_id") or principal.tenant_id),
                    data=entry,
                )
                yield f"event: {CLOUDEVENT_TYPE}\ndata: {json.dumps(evt)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        api_base=API_BASE_PATH,
        feature_id=FEATURE_ID,
        db_path=resolved_db,
        auth_guard=guard,
        seal_secret=resolved_secret,
        ledger_table="live_call_f79_usage_ledger",
    )

    return app
