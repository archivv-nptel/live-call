"""Standardized production hardening routes and pagination helpers for feature apps."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from core.auth.live_call_auth import (
    AuthError,
    LiveCallAuthGuard,
    RoleTier,
    auth_error_response,
)

from .resilience import (
    SlidingWindowCircuitBreaker,
    verify_sqlite_ledger_table,
)
from .telemetry import attach_otel_telemetry_middleware


def paginate_items(
    items: list[dict[str, Any]], *, limit: int = 50, offset: int = 0
) -> dict[str, Any]:
    """Slice a list with bounded limit/offset and return standard pagination metadata."""
    safe_limit = max(1, min(limit, 200))
    safe_offset = max(0, offset)
    total = len(items)
    page = items[safe_offset : safe_offset + safe_limit]
    return {
        "items": page,
        "total": total,
        "limit": safe_limit,
        "offset": safe_offset,
        "has_more": (safe_offset + len(page)) < total,
    }


def _discover_ledger_table(db_path: Path) -> str | None:
    if not db_path.exists():
        return None
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%ledger%'"
        ).fetchall()
        if not rows:
            return None
        return str(rows[0][0])
    finally:
        conn.close()


def attach_feature_hardening_routes(
    app: FastAPI,
    *,
    feature_id: str,
    api_base: str,
    db_path: Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes,
    circuit_breaker: SlidingWindowCircuitBreaker | None = None,
    ledger_table: str | None = None,
) -> SlidingWindowCircuitBreaker:
    """Attach telemetry middleware, circuit breaker endpoints, and HMAC ledger verification."""
    attach_otel_telemetry_middleware(app, service_name=feature_id.lower())
    cb = circuit_breaker or SlidingWindowCircuitBreaker()
    app.state.circuit_breaker = cb

    existing_paths = {getattr(r, "path", "") for r in app.routes}
    verify_path = f"{api_base}/ledger/verify"
    cb_path = f"{api_base}/circuit-breaker"
    cb_trip_path = f"{api_base}/circuit-breaker/trip"
    cb_reset_path = f"{api_base}/circuit-breaker/reset"

    if verify_path not in existing_paths:

        @app.get(verify_path)
        def verify_feature_ledger(
            request: Request,
            x_correlation_id: str = Header(default=""),
        ) -> JSONResponse:
            started = time.perf_counter()
            try:
                principal = auth_guard.authenticate_and_authorize(
                    request.headers,
                    required_tier=RoleTier.VIEWER,
                    cookies=request.cookies,
                )
            except AuthError as exc:
                return auth_error_response(exc, correlation_id=x_correlation_id)

            if not cb.allow(principal.tenant_id):
                return JSONResponse(
                    status_code=503,
                    content={
                        "code": "CIRCUIT_OPEN",
                        "message": f"Circuit breaker is OPEN for {feature_id}",
                        "circuit": cb.snapshot(principal.tenant_id).to_dict(),
                    },
                    headers={"Cache-Control": "no-store"},
                )

            resolved_table = ledger_table or _discover_ledger_table(db_path)
            if resolved_table is None:
                return JSONResponse(
                    status_code=200,
                    content={
                        "feature_id": feature_id,
                        "verified": True,
                        "checked": 0,
                        "tampered_ids": [],
                        "elapsed_ms": round(
                            (time.perf_counter() - started) * 1000.0, 3
                        ),
                    },
                    headers={"Cache-Control": "no-store"},
                )

            result = verify_sqlite_ledger_table(
                db_path=db_path,
                table_name=resolved_table,
                tenant_id=principal.tenant_id,
                seal_secret=seal_secret,
            )
            result["feature_id"] = feature_id
            result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
            status = 200 if result["verified"] else 409
            if not result["verified"]:
                result["code"] = "LEDGER_INTEGRITY_VIOLATION"
            return JSONResponse(
                status_code=status,
                content=result,
                headers={"Cache-Control": "no-store"},
            )

    if cb_path not in existing_paths:

        @app.get(cb_path)
        def get_circuit_breaker_state(
            request: Request,
            x_correlation_id: str = Header(default=""),
        ) -> JSONResponse:
            try:
                principal = auth_guard.authenticate_and_authorize(
                    request.headers,
                    required_tier=RoleTier.VIEWER,
                    cookies=request.cookies,
                )
            except AuthError as exc:
                return auth_error_response(exc, correlation_id=x_correlation_id)
            return JSONResponse(
                status_code=200,
                content={
                    "feature_id": feature_id,
                    "circuit": cb.snapshot(principal.tenant_id).to_dict(),
                },
                headers={"Cache-Control": "no-store"},
            )

    if cb_trip_path not in existing_paths:

        @app.post(cb_trip_path)
        def trip_circuit_breaker(
            request: Request,
            x_correlation_id: str = Header(default=""),
        ) -> JSONResponse:
            try:
                principal = auth_guard.authenticate_and_authorize(
                    request.headers,
                    required_tier=RoleTier.ADMIN,
                    cookies=request.cookies,
                )
            except AuthError as exc:
                return auth_error_response(exc, correlation_id=x_correlation_id)
            snap = cb.trip(principal.tenant_id)
            return JSONResponse(
                status_code=200,
                content={"feature_id": feature_id, "circuit": snap.to_dict()},
                headers={"Cache-Control": "no-store"},
            )

    if cb_reset_path not in existing_paths:

        @app.post(cb_reset_path)
        def reset_circuit_breaker(
            request: Request,
            x_correlation_id: str = Header(default=""),
        ) -> JSONResponse:
            try:
                principal = auth_guard.authenticate_and_authorize(
                    request.headers,
                    required_tier=RoleTier.ADMIN,
                    cookies=request.cookies,
                )
            except AuthError as exc:
                return auth_error_response(exc, correlation_id=x_correlation_id)
            snap = cb.reset(principal.tenant_id)
            return JSONResponse(
                status_code=200,
                content={"feature_id": feature_id, "circuit": snap.to_dict()},
                headers={"Cache-Control": "no-store"},
            )

    # Ensure static hardening routes take precedence over wildcard /{id} routes
    hardening_paths = {verify_path, cb_path, cb_trip_path, cb_reset_path}
    hardening_routes = [
        r for r in app.router.routes if getattr(r, "path", "") in hardening_paths
    ]
    other_routes = [
        r for r in app.router.routes if getattr(r, "path", "") not in hardening_paths
    ]
    app.router.routes[:] = hardening_routes + other_routes
    return cb
