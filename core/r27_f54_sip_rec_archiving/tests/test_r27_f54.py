"""Regression tests for R27-F54 Encrypted SIP-REC Compliance Archiving."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard
from core.r27_f54_sip_rec_archiving import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_sip_rec_archiving_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, str, str, str]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    admin_a = f"lc_f54_admin_a_{secrets.token_hex(8)}"
    viewer_a = f"lc_f54_viewer_a_{secrets.token_hex(8)}"
    admin_b = f"lc_f54_admin_b_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=admin_a, tenant_id="tenant-a", actor_id="a-admin", roles=["admin"]
    )
    auth_repo.create_api_key(
        raw_api_key=viewer_a,
        tenant_id="tenant-a",
        actor_id="a-viewer",
        roles=["viewer"],
    )
    auth_repo.create_api_key(
        raw_api_key=admin_b, tenant_id="tenant-b", actor_id="b-admin", roles=["admin"]
    )
    guard = LiveCallAuthGuard(
        signing_secret=secrets.token_hex(32).encode(),
        auth_repo=auth_repo,
    )
    app = create_sip_rec_archiving_app(
        db_path=tmp_path / "f54.sqlite3",
        auth_guard=guard,
        seal_secret=secrets.token_hex(32).encode(),
    )
    return TestClient(app), admin_a, viewer_a, admin_b


def test_f54_auth_and_unencrypted_rejection(tmp_path: Path) -> None:
    client, admin_a, viewer_a, _ = _setup(tmp_path)
    assert client.get(f"{API_BASE_PATH}/archives").status_code == 401
    assert (
        client.post(
            f"{API_BASE_PATH}/archives",
            headers={"X-API-Key": viewer_a},
            json={
                "archive_name": "desk-1",
                "compliance_regime": "mifid_ii",
                "e2ee_key_id": "k-1",
            },
        ).status_code
        == 403
    )

    cr = client.post(
        f"{API_BASE_PATH}/archives",
        headers={"X-API-Key": admin_a},
        json={
            "archive_name": "desk-1",
            "compliance_regime": "mifid_ii",
            "e2ee_key_id": "k-1",
        },
    )
    assert cr.status_code == 201
    aid = cr.json()["item"]["id"]

    # Unencrypted SIP-REC capture rejected with 403
    bad = client.post(
        f"{API_BASE_PATH}/archives/{aid}/capture",
        headers={"X-API-Key": admin_a},
        json={"sip_rec_session_id": "siprec-1", "e2ee_encrypted": False},
    )
    assert bad.status_code == 403
    assert bad.json()["code"] == "UNENCRYPTED_SIPREC_REJECTED"


def test_f54_crud_worm_lock_idempotency_and_degraded_spool(tmp_path: Path) -> None:
    client, admin_a, viewer_a, admin_b = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    hdr_b = {"X-API-Key": admin_b}

    c1 = client.post(
        f"{API_BASE_PATH}/archives",
        headers={**hdr_a, "Idempotency-Key": "idem-f54-1"},
        json={
            "archive_name": "finra-vault",
            "compliance_regime": "finra",
            "worm_locked": True,
            "retention_days": 2555,
            "e2ee_key_id": "r08-key-finra",
        },
    )
    c2 = client.post(
        f"{API_BASE_PATH}/archives",
        headers={**hdr_a, "Idempotency-Key": "idem-f54-1"},
        json={
            "archive_name": "finra-vault",
            "compliance_regime": "finra",
            "worm_locked": True,
            "retention_days": 2555,
            "e2ee_key_id": "r08-key-finra",
        },
    )
    assert c1.status_code == 201 and c2.status_code == 201
    aid = c1.json()["item"]["id"]
    assert aid == c2.json()["item"]["id"]

    # Tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/archives/{aid}", headers=hdr_b).status_code == 404
    )

    # Normal capture writes to WORM object vault
    cap1 = client.post(
        f"{API_BASE_PATH}/archives/{aid}/capture",
        headers=hdr_a,
        json={"sip_rec_session_id": "siprec-100", "e2ee_encrypted": True},
    )
    assert cap1.status_code == 201
    assert cap1.json()["capture"]["storage_tier"] == "r35_worm_object_vault"

    # Degraded mode writes to local encrypted spool
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=hdr_a, json={"enabled": True}
        ).status_code
        == 200
    )
    cap2 = client.post(
        f"{API_BASE_PATH}/archives/{aid}/capture",
        headers=hdr_a,
        json={"sip_rec_session_id": "siprec-101", "e2ee_encrypted": True},
    )
    assert cap2.status_code == 201
    assert cap2.json()["capture"]["storage_tier"] == "local_encrypted_spool"

    # WORM lock blocks DELETE with 409
    blocked_del = client.delete(f"{API_BASE_PATH}/archives/{aid}", headers=hdr_a)
    assert blocked_del.status_code == 409
    assert blocked_del.json()["code"] == "WORM_RETENTION_LOCKED"

    # Optimistic lock conflict on wrong version (409), then unlock and delete
    assert (
        client.patch(
            f"{API_BASE_PATH}/archives/{aid}",
            headers=hdr_a,
            json={"expected_version": 99, "worm_locked": False},
        ).status_code
        == 409
    )
    upd = client.patch(
        f"{API_BASE_PATH}/archives/{aid}",
        headers=hdr_a,
        json={"expected_version": 1, "worm_locked": False, "status": "archived"},
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2
    assert (
        client.delete(f"{API_BASE_PATH}/archives/{aid}", headers=hdr_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/archives/{aid}", headers=hdr_a).status_code == 404
    )

    # Ledger verification + SSE + UI PATCH console
    ver = client.get(f"{API_BASE_PATH}/ledger/verify", headers={"X-API-Key": viewer_a})
    assert ver.status_code == 200 and ver.json()["verified"] is True
    sse = client.get(f"{API_BASE_PATH}/events/stream", headers={"X-API-Key": viewer_a})
    assert sse.status_code == 200 and "event: ready" in sse.text
    ui = client.get(UI_BASE_PATH, headers={"X-API-Key": viewer_a})
    assert ui.status_code == 200 and "PATCH" in ui.text and "fetch(" in ui.text
