"""OpenTelemetry W3C traceparent propagation and real Server-Timing middleware."""

from __future__ import annotations

import re
import secrets
import time
import uuid

from fastapi import FastAPI, Request, Response
from starlette.middleware.base import RequestResponseEndpoint

_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")


def parse_or_create_traceparent(incoming: str | None) -> tuple[str, str]:
    """Parse an incoming W3C traceparent header or generate a valid new one.

    Returns ``(traceparent, trace_id)``.
    """
    if incoming:
        match = _TRACEPARENT_RE.match(incoming.strip().lower())
        if match and match.group(1) != "0" * 32 and match.group(2) != "0" * 16:
            trace_id = match.group(1)
            new_span_id = secrets.token_hex(8)
            flags = match.group(3)
            return f"00-{trace_id}-{new_span_id}-{flags}", trace_id
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    return f"00-{trace_id}-{span_id}-01", trace_id


def attach_otel_telemetry_middleware(app: FastAPI, *, service_name: str) -> None:
    """Attach W3C traceparent, X-Trace-Id, Server-Timing, and Cache-Control middleware."""
    if getattr(app.state, "_otel_telemetry_attached", False):
        return
    app.state._otel_telemetry_attached = True

    @app.middleware("http")
    async def _otel_telemetry_middleware(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        started = time.perf_counter()
        traceparent, trace_id = parse_or_create_traceparent(
            request.headers.get("traceparent")
        )
        request_id = (
            request.headers.get("x-request-id") or f"req-{uuid.uuid4().hex[:12]}"
        )
        request.state.traceparent = traceparent
        request.state.trace_id = trace_id
        request.state.request_id = request_id

        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        response.headers.setdefault("traceparent", traceparent)
        response.headers.setdefault("X-Trace-Id", trace_id)
        response.headers.setdefault("X-Request-Id", request_id)
        response.headers.setdefault("X-Service-Name", service_name)
        response.headers["Server-Timing"] = f"app;dur={elapsed_ms:.3f}"
        response.headers.setdefault("Cache-Control", "no-store")
        return response
