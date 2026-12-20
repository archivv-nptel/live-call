"""Positive and negative regression tests for R27-F50 Dynamic SIP LCR Router."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f50_sip_lcr_router import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_sip_lcr_router_app,
)

_AUTH_SECRET = "test-f50-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f50-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_sip_lcr_router_app(
        db_path=tmp_path / "r27_f50.sqlite3",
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


def test_f50_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_sip_lcr_router_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f50_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/trunks").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f50_crud_lcr_quarantine_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    # Invalid prefix rejected with 400
    assert (
        client.post(
            f"{API_BASE_PATH}/trunks",
            headers=ed_a,
            json={
                "carrier_name": "bad",
                "country_prefix": "44",
                "rate_per_min_micros": 4000,
            },
        ).status_code
        == 400
    )

    # Register 3 trunks: 1 low-MOS auto-quarantined, 1 cheap healthy, 1 pricier higher-MOS
    t_bad = client.post(
        f"{API_BASE_PATH}/trunks",
        headers=ed_a,
        json={
            "carrier_name": "flaky-carrier",
            "country_prefix": "+1",
            "rate_per_min_micros": 1000,
            "mos_score": 2.9,
        },
    )
    assert t_bad.status_code == 201
    assert t_bad.json()["item"]["quarantined"] is True

    t_cheap = client.post(
        f"{API_BASE_PATH}/trunks",
        headers={**ed_a, "Idempotency-Key": "idem-f50-1"},
        json={
            "carrier_name": "telnyx-lcr",
            "country_prefix": "+1",
            "rate_per_min_micros": 3500,
            "mos_score": 4.1,
        },
    )
    assert t_cheap.status_code == 201
    cheap_id = t_cheap.json()["item"]["id"]

    t_cheap_dup = client.post(
        f"{API_BASE_PATH}/trunks",
        headers={**ed_a, "Idempotency-Key": "idem-f50-1"},
        json={
            "carrier_name": "telnyx-lcr",
            "country_prefix": "+1",
            "rate_per_min_micros": 3500,
        },
    )
    assert t_cheap_dup.json()["item"]["id"] == cheap_id

    t_prem = client.post(
        f"{API_BASE_PATH}/trunks",
        headers=ed_a,
        json={
            "carrier_name": "twilio-prem",
            "country_prefix": "+1",
            "rate_per_min_micros": 6000,
            "mos_score": 4.6,
        },
    )
    assert t_prem.status_code == 201

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/trunks/{cheap_id}", headers=ed_b).status_code
        == 404
    )

    # Normal LCR selects cheapest healthy unquarantined carrier (telnyx-lcr)
    r1 = client.post(
        f"{API_BASE_PATH}/route",
        headers=ed_a,
        json={"dest_prefix": "+1", "min_mos": 3.8},
    )
    assert r1.status_code == 201
    assert r1.json()["decision"]["carrier_name"] == "telnyx-lcr"
    assert r1.json()["decision"]["routing_mode"] == "least_cost_mos_healthy"

    # Per-tenant degraded mode prioritizes highest MOS (twilio-prem)
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    r2 = client.post(
        f"{API_BASE_PATH}/route",
        headers=ed_a,
        json={"dest_prefix": "+1", "min_mos": 3.8},
    )
    assert r2.json()["decision"]["carrier_name"] == "twilio-prem"
    assert r2.json()["decision"]["routing_mode"] == "mos_priority_degraded"
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/trunks/{cheap_id}",
            headers=ed_a,
            json={"expected_version": 99, "rate_per_min_micros": 3200},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/trunks/{cheap_id}",
        headers=ed_a,
        json={"expected_version": 1, "rate_per_min_micros": 3200},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/trunks/{cheap_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/trunks/{cheap_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/trunks/{cheap_id}", headers=ed_a).status_code
        == 404
    )


def test_f50_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
