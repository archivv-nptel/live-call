"""Regression tests for R27-F64 Multi-Tenant Concurrency & Burst Quotas."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f64_multi_tenant_concurrency_quotas import (
    API_BASE_PATH,
    UI_BASE_PATH,
    ConcurrencyQuotaRepository,
    create_concurrency_quota_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, bytes, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32).encode()
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f64.sqlite3"
    app = create_concurrency_quota_app(
        db_path=db_path, auth_guard=guard, seal_secret=seal_secret
    )
    return TestClient(app), auth_repo, seal_secret, db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f64_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f64_crud_burst_degraded_and_isolation(tmp_path: Path) -> None:
    client, guard, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(guard, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(guard, "tenant-b", RoleTier.ADMIN)

    assert client.get(f"{API_BASE_PATH}/quotas").status_code == 401

    created = client.post(
        f"{API_BASE_PATH}/quotas",
        json={
            "pool_name": "pstn-edge",
            "base_limit": 1,
            "burst_limit": 1,
            "qos_tier": "priority",
        },
        headers={**admin_a, "Idempotency-Key": "idem-f64-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    quota_id = created.json()["item"]["id"]

    replay = client.post(
        f"{API_BASE_PATH}/quotas",
        json={
            "pool_name": "pstn-edge",
            "base_limit": 1,
            "burst_limit": 1,
            "qos_tier": "priority",
        },
        headers={**admin_a, "Idempotency-Key": "idem-f64-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == quota_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/quotas/{quota_id}", headers=admin_b).status_code
        == 404
    )

    # Acquire base slot, burst slot, then 429 exhausted
    slot1 = client.post(
        f"{API_BASE_PATH}/quotas/{quota_id}/acquire",
        json={"call_id": "call-1"},
        headers=admin_a,
    )
    assert slot1.status_code == 201
    assert slot1.json()["is_burst"] is False
    lease1 = slot1.json()["lease_id"]

    slot2 = client.post(
        f"{API_BASE_PATH}/quotas/{quota_id}/acquire",
        json={"call_id": "call-2"},
        headers=admin_a,
    )
    assert slot2.status_code == 201
    assert slot2.json()["is_burst"] is True

    slot3 = client.post(
        f"{API_BASE_PATH}/quotas/{quota_id}/acquire",
        json={"call_id": "call-3"},
        headers=admin_a,
    )
    assert slot3.status_code == 429
    assert slot3.json()["code"] == "CONCURRENCY_QUOTA_EXCEEDED"

    # Release one slot and enable degraded mode (disables burst)
    rel = client.post(
        f"{API_BASE_PATH}/quotas/{quota_id}/leases/{lease1}/release",
        headers=admin_a,
    )
    assert rel.status_code == 200
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
        ).status_code
        == 200
    )
    # Persists across repo restart
    restarted = ConcurrencyQuotaRepository(db_path, seal_secret)
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    # Base slot still occupied (1/1), burst blocked in degraded mode
    blocked = client.post(
        f"{API_BASE_PATH}/quotas/{quota_id}/acquire",
        json={"call_id": "call-4"},
        headers=admin_a,
    )
    assert blocked.status_code == 429

    # Optimistic locking PATCH & stale 409
    current = client.get(f"{API_BASE_PATH}/quotas/{quota_id}", headers=admin_a).json()[
        "item"
    ]
    patched = client.patch(
        f"{API_BASE_PATH}/quotas/{quota_id}",
        json={"expected_version": current["version"], "base_limit": 5},
        headers=admin_a,
    )
    assert patched.status_code == 200
    stale = client.patch(
        f"{API_BASE_PATH}/quotas/{quota_id}",
        json={"expected_version": current["version"], "base_limit": 6},
        headers=admin_a,
    )
    assert stale.status_code == 409

    # UI, SSE, ledger verify
    ui = client.get(UI_BASE_PATH, headers=admin_a)
    assert ui.status_code == 200
    assert "PATCH" in ui.text and "DELETE" in ui.text

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=admin_a)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=admin_a)
    assert verify.status_code == 200

    # Delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/quotas/{quota_id}", headers=admin_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/quotas/{quota_id}", headers=admin_a).status_code
        == 404
    )
