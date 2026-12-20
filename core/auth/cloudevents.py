"""Shared CloudEvents 1.0 builder, sliding-window circuit breaker, and per-tenant rate limiter."""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from datetime import UTC, datetime
from typing import Any


def build_cloudevent(
    *,
    event_type: str,
    source: str,
    subject: str,
    tenant_id: str,
    data: dict[str, Any],
    event_id: str | None = None,
) -> dict[str, Any]:
    """Build a CloudEvents 1.0 structured JSON envelope."""
    return {
        "specversion": "1.0",
        "id": event_id or f"evt-{uuid.uuid4().hex[:16]}",
        "source": source,
        "type": event_type,
        "subject": subject,
        "time": datetime.now(UTC).isoformat(),
        "datacontenttype": "application/json",
        "tenantid": tenant_id,
        "data": data,
    }


class SlidingWindowCircuitBreaker:
    """Per-tenant sliding-window circuit breaker (SES-2: 5 failures / 30s window)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        window_seconds: float = 30.0,
        open_seconds: float = 15.0,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._window_seconds = window_seconds
        self._open_seconds = open_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}
        self._open_until: dict[str, float] = {}

    def is_open(self, tenant_id: str, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        with self._lock:
            until = self._open_until.get(tenant_id, 0.0)
            if ts < until:
                return True
            if until > 0.0:
                self._open_until.pop(tenant_id, None)
            return False

    def record_failure(self, tenant_id: str, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        with self._lock:
            q = self._failures.setdefault(tenant_id, deque())
            q.append(ts)
            cutoff = ts - self._window_seconds
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self._failure_threshold:
                self._open_until[tenant_id] = ts + self._open_seconds
                return True
            return False

    def record_success(self, tenant_id: str) -> None:
        with self._lock:
            self._failures.pop(tenant_id, None)
            self._open_until.pop(tenant_id, None)


class TenantTokenBucketLimiter:
    """Thread-safe per-tenant adaptive token-bucket rate limiter."""

    def __init__(self, *, rate_rps: float = 50.0, burst: float = 100.0) -> None:
        self._rate_rps = rate_rps
        self._burst = burst
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, tenant_id: str, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        with self._lock:
            tokens, last_ts = self._buckets.get(tenant_id, (self._burst, ts))
            elapsed = max(0.0, ts - last_ts)
            tokens = min(self._burst, tokens + elapsed * self._rate_rps)
            if tokens < 1.0:
                self._buckets[tenant_id] = (tokens, ts)
                return False
            self._buckets[tenant_id] = (tokens - 1.0, ts)
            return True
