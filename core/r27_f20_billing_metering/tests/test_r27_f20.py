"""Positive and negative regression tests for R27-F20 Billing & Metering."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f20_billing_metering import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_billing_metering_app,
)

_AUTH_SECRET = "test-f20-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f20-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_billing_metering_app(
        db_path=tmp_path / "r27_f20.sqlite3",
        auth_guard=guard,
        seal_secret=_SEAL_SECRET,
    )
    return TestClient(app)


def _headers(tenant: str, tier: RoleTier) -> dict[str, str]:
    token = mint_hmac_token(
        secret=_AUTH_SECRET,
        actor_id=f"user-{tenant}",
        tenant_id=tenant,
        roles=[tier.value],
    )
    return {"Authorization": f"Bearer {token}"}


def test_f20_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_billing_metering_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f20_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/entitlements").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f20_crud_metering_quota_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    # Create free plan with 10m quota + idempotency
    r1 = client.post(
        f"{API_BASE_PATH}/entitlements",
        headers={**ed_a, "Idempotency-Key": "idem-f20-1"},
        json={
            "plan_code": "free",
            "monthly_minute_quota": 10,
            "overage_cents_per_min": 5,
            "stripe_customer_ref": "cus_free_001",
        },
    )
    assert r1.status_code == 201
    ent_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/entitlements",
        headers={**ed_a, "Idempotency-Key": "idem-f20-1"},
        json={"plan_code": "free", "stripe_customer_ref": "cus_free_001"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == ent_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/entitlements/{ent_id}", headers=ed_b).status_code
        == 404
    )

    # Usage within free quota succeeds; overage on free plan blocked with 403
    u1 = client.post(
        f"{API_BASE_PATH}/entitlements/{ent_id}/usage",
        headers=ed_a,
        json={"call_id": "call-1", "minutes_billed": 8},
    )
    assert u1.status_code == 201
    assert u1.json()["usage"]["charge_cents"] == 0

    u2 = client.post(
        f"{API_BASE_PATH}/entitlements/{ent_id}/usage",
        headers=ed_a,
        json={"call_id": "call-2", "minutes_billed": 5},
    )
    assert u2.status_code == 403

    # Upgrade to pro via optimistic lock (409 on stale version)
    assert (
        client.patch(
            f"{API_BASE_PATH}/entitlements/{ent_id}",
            headers=ed_a,
            json={"expected_version": 99, "plan_code": "pro"},
        ).status_code
        == 409
    )
    ok_up = client.patch(
        f"{API_BASE_PATH}/entitlements/{ent_id}",
        headers=ed_a,
        json={"expected_version": 1, "plan_code": "pro"},
    )
    assert ok_up.status_code == 200
    assert ok_up.json()["item"]["version"] == 2

    # Pro overage calculates exact incremental cents (8+5=13 -> 3m overage * 5c = 15c)
    u3 = client.post(
        f"{API_BASE_PATH}/entitlements/{ent_id}/usage",
        headers=ed_a,
        json={"call_id": "call-3", "minutes_billed": 5},
    )
    assert u3.status_code == 201
    assert u3.json()["usage"]["overage_minutes"] == 3
    assert u3.json()["usage"]["charge_cents"] == 15

    # Per-tenant degraded mode isolation
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_a).json()["degraded_mode"]
        is True
    )
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Cascading delete without resurrection
    assert (
        client.delete(
            f"{API_BASE_PATH}/entitlements/{ent_id}", headers=ed_a
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/entitlements/{ent_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/entitlements/{ent_id}", headers=ed_a
        ).status_code
        == 404
    )


def test_f20_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed = _headers("tenant-ui", RoleTier.EDITOR)

    sse = client.get(f"{API_BASE_PATH}/stream?max_events=2", headers=ed)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert '"specversion": "1.0"' in sse.text

    ui = client.get(UI_BASE_PATH, headers=ed)
    assert ui.status_code == 200
    assert "<form" in ui.text
    assert "fetch(" in ui.text
    assert ui.headers["cache-control"] == "no-store"

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=ed)
    assert ledger.status_code == 200
    assert "items" in ledger.json()
