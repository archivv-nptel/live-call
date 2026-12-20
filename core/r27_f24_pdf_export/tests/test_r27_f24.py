"""Positive and negative regression tests for R27-F24 Deterministic PDF Export."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f24_pdf_export import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_pdf_export_app,
)

_AUTH_SECRET = "test-f24-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f24-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_pdf_export_app(
        db_path=tmp_path / "r27_f24.sqlite3",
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


def test_f24_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_pdf_export_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f24_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/templates").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f24_crud_deterministic_pdf_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/templates",
        headers={**ed_a, "Idempotency-Key": "idem-f24-1"},
        json={
            "template_name": "exec-monthly",
            "brand_title": "Acme Voice",
            "page_format": "A4",
        },
    )
    assert r1.status_code == 201
    tpl_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/templates",
        headers={**ed_a, "Idempotency-Key": "idem-f24-1"},
        json={"template_name": "exec-monthly"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == tpl_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/templates/{tpl_id}", headers=ed_b).status_code
        == 404
    )

    # Render deterministic PDF twice -> identical SHA-256 and valid %PDF-1.4 header
    e1 = client.post(
        f"{API_BASE_PATH}/templates/{tpl_id}/export",
        headers=ed_a,
        json={"report_title": "Weekly SLA", "body_text": "All SLAs green."},
    )
    e2 = client.post(
        f"{API_BASE_PATH}/templates/{tpl_id}/export",
        headers=ed_a,
        json={"report_title": "Weekly SLA", "body_text": "All SLAs green."},
    )
    assert e1.status_code == 201
    assert e1.json()["job"]["artifact_sha256"] == e2.json()["job"]["artifact_sha256"]
    pdf_bytes = base64.b64decode(e1.json()["job"]["artifact_b64"])
    assert pdf_bytes.startswith(b"%PDF-1.4\n")

    # Degraded mode falls back to HTML export for tenant-a only
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    e_deg = client.post(
        f"{API_BASE_PATH}/templates/{tpl_id}/export",
        headers=ed_a,
        json={"report_title": "Weekly SLA", "body_text": "Fallback test."},
    )
    assert e_deg.status_code == 201
    assert e_deg.json()["job"]["output_format"] == "html"
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/templates/{tpl_id}",
            headers=ed_a,
            json={"expected_version": 99, "page_format": "LETTER"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/templates/{tpl_id}",
        headers=ed_a,
        json={"expected_version": 1, "page_format": "LETTER"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/templates/{tpl_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/templates/{tpl_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/templates/{tpl_id}", headers=ed_a).status_code
        == 404
    )


def test_f24_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
