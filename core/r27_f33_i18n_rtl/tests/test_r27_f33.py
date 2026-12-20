"""Positive and negative regression tests for R27-F33 Full i18n, RTL & Regional Compliance Pack."""

from __future__ import annotations

import secrets
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f33_i18n_rtl import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_i18n_rtl_app,
)

_AUTH_SECRET = "test-f33-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f33-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_i18n_rtl_app(
        db_path=tmp_path / "r27_f33.sqlite3",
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


def test_f33_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_i18n_rtl_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f33_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/bundles").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f33_crud_rtl_gzip_icu_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    # Create Arabic bundle with idempotency key -> auto-detects RTL and tracks gzip bytes
    r1 = client.post(
        f"{API_BASE_PATH}/bundles",
        headers={**ed_a, "Idempotency-Key": "idem-f33-1"},
        json={
            "locale_code": "ar-SA",
            "region_pack": "mena-gcc",
            "messages": {"greeting": "مرحبا {name}"},
        },
    )
    assert r1.status_code == 201
    item = r1.json()["item"]
    bundle_id = item["id"]
    assert item["direction"] == "rtl"
    assert item["gzip_bytes"] > 0
    assert item["gzip_bytes"] < 15360

    # Duplicate idempotency key returns identical bundle
    r1_dup = client.post(
        f"{API_BASE_PATH}/bundles",
        headers={**ed_a, "Idempotency-Key": "idem-f33-1"},
        json={
            "locale_code": "ar-SA",
            "region_pack": "mena-gcc",
            "messages": {"greeting": "مرحبا {name}"},
        },
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == bundle_id

    # Cross-tenant isolation (404)
    assert (
        client.get(f"{API_BASE_PATH}/bundles/{bundle_id}", headers=ed_b).status_code
        == 404
    )

    # ICU placeholder substitution (normal mode)
    ren = client.post(
        f"{API_BASE_PATH}/bundles/{bundle_id}/render",
        headers=ed_a,
        json={"key": "greeting", "params": {"name": "Amina"}},
    )
    assert ren.status_code == 200
    assert ren.json()["rendered"] == "مرحبا Amina"
    assert ren.json()["direction"] == "rtl"
    assert ren.json()["fallback_used"] is False

    # Per-tenant degraded mode falls back to English default string
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    ren_deg = client.post(
        f"{API_BASE_PATH}/bundles/{bundle_id}/render",
        headers=ed_a,
        json={"key": "greeting", "params": {"name": "Amina"}},
    )
    assert ren_deg.status_code == 200
    assert ren_deg.json()["rendered"] == "Hello Amina"
    assert ren_deg.json()["fallback_used"] is True
    assert ren_deg.json()["locale_code"] == "en"
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/bundles/{bundle_id}",
            headers=ed_a,
            json={"expected_version": 99, "region_pack": "mena-uae"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/bundles/{bundle_id}",
        headers=ed_a,
        json={"expected_version": 1, "region_pack": "mena-uae"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["region_pack"] == "mena-uae"

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/bundles/{bundle_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/bundles/{bundle_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/bundles/{bundle_id}", headers=ed_a).status_code
        == 404
    )


def test_f33_bundle_too_large_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed = _headers("tenant-size", RoleTier.EDITOR)
    # High-entropy hex strings resist gzip compression to exceed 15360 bytes SLA
    large_messages = {f"k{i}": secrets.token_hex(64) for i in range(400)}
    resp = client.post(
        f"{API_BASE_PATH}/bundles",
        headers=ed,
        json={
            "locale_code": "fr-FR",
            "region_pack": "eu-west",
            "messages": large_messages,
        },
    )
    assert resp.status_code == 400
    assert resp.json()["code"] == "BUNDLE_TOO_LARGE"


def test_f33_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
    assert "aria-live" in ui.text
    assert ui.headers["cache-control"] == "no-store"

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=ed)
    assert ledger.status_code == 200
    assert "items" in ledger.json()
