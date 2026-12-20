"""Shared production runtime primitives for Live Call services.

Provides DB-backed tenant degraded-mode persistence, sliding-window circuit
breakers, constant-time HMAC-SHA256 ledger verification, pagination helpers,
and OpenTelemetry/W3C traceparent + Server-Timing middleware.
"""

from .hardening import attach_feature_hardening_routes, paginate_items
from .resilience import (
    CircuitBreakerSnapshot,
    CircuitState,
    SlidingWindowCircuitBreaker,
    SQLiteDegradedStateStore,
    verify_hmac_seal,
    verify_sqlite_ledger_table,
)
from .telemetry import attach_otel_telemetry_middleware, parse_or_create_traceparent

__all__ = [
    "CircuitBreakerSnapshot",
    "CircuitState",
    "SQLiteDegradedStateStore",
    "SlidingWindowCircuitBreaker",
    "attach_feature_hardening_routes",
    "attach_otel_telemetry_middleware",
    "paginate_items",
    "parse_or_create_traceparent",
    "verify_hmac_seal",
    "verify_sqlite_ledger_table",
]
