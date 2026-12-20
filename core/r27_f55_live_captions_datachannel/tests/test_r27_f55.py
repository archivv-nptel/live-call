"""Regression tests for R27-F55 Sub-Second Live Captions Data-Channel."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard
from core.r27_f55_live_captions_datachannel import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_live_captions_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, str, str, str]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    admin_a = f"lc_f55_admin_a_{secrets.token_hex(8)}"
    viewer_a = f"lc_f55_viewer_a_{secrets.token_hex(8)}"
    admin_b = f"lc_f55_admin_b_{secrets.token_hex(8)}"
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
    app = create_live_captions_app(
        db_path=tmp_path / "f55.sqlite3",
        auth_guard=guard,
        seal_secret=secrets.token_hex(32).encode(),
    )
    return TestClient(app), admin_a, viewer_a, admin_b


def test_f55_auth_and_opt_in_transcript_privacy(tmp_path: Path) -> None:
    client, admin_a, viewer_a, _ = _setup(tmp_path)
    assert client.get(f"{API_BASE_PATH}/channels").status_code == 401
    assert (
        client.post(
            f"{API_BASE_PATH}/channels",
            headers={"X-API-Key": viewer_a},
            json={"channel_name": "ch-1", "language_code": "en-US"},
        ).status_code
        == 403
    )

    cr = client.post(
        f"{API_BASE_PATH}/channels",
        headers={"X-API-Key": admin_a},
        json={"channel_name": "ephemeral-room", "transcript_opt_in": False},
    )
    assert cr.status_code == 201
    cid = cr.json()["item"]["id"]

    em = client.post(
        f"{API_BASE_PATH}/channels/{cid}/captions",
        headers={"X-API-Key": admin_a},
        json={"speaker_label": "Caller", "caption_text": "Hello support"},
    )
    assert em.status_code == 201
    assert em.json()["caption"]["transcript_persisted"] is False
    assert em.json()["caption"]["transport_mode"] == "sctp_ordered_reliable_json"


def test_f55_crud_idempotency_optimistic_lock_degraded_and_ui(tmp_path: Path) -> None:
    client, admin_a, viewer_a, admin_b = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    hdr_b = {"X-API-Key": admin_b}

    c1 = client.post(
        f"{API_BASE_PATH}/channels",
        headers={**hdr_a, "Idempotency-Key": "idem-f55-1"},
        json={
            "channel_name": "wcag-main",
            "language_code": "es-ES",
            "sctp_ordered": True,
            "transcript_opt_in": True,
        },
    )
    c2 = client.post(
        f"{API_BASE_PATH}/channels",
        headers={**hdr_a, "Idempotency-Key": "idem-f55-1"},
        json={
            "channel_name": "wcag-main",
            "language_code": "es-ES",
            "sctp_ordered": True,
            "transcript_opt_in": True,
        },
    )
    assert c1.status_code == 201 and c2.status_code == 201
    cid = c1.json()["item"]["id"]
    assert cid == c2.json()["item"]["id"]

    # Tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/channels/{cid}", headers=hdr_b).status_code == 404
    )

    # Degraded mode switches to compact plain-text SCTP
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=hdr_a, json={"enabled": True}
        ).status_code
        == 200
    )
    em = client.post(
        f"{API_BASE_PATH}/channels/{cid}/captions",
        headers=hdr_a,
        json={"speaker_label": "Agent", "caption_text": "Hola"},
    )
    assert em.status_code == 201
    assert em.json()["caption"]["transport_mode"] == "sctp_ordered_compact_text"
    assert em.json()["caption"]["transcript_persisted"] is True

    # Optimistic locking (409 on wrong version, 200 on version 1)
    assert (
        client.patch(
            f"{API_BASE_PATH}/channels/{cid}",
            headers=hdr_a,
            json={"expected_version": 99, "status": "archived"},
        ).status_code
        == 409
    )
    upd = client.patch(
        f"{API_BASE_PATH}/channels/{cid}",
        headers=hdr_a,
        json={"expected_version": 1, "status": "active", "language_code": "en-US"},
    )
    assert upd.status_code == 200 and upd.json()["item"]["version"] == 2

    # Pagination + Delete + Ledger verify + SSE + UI PATCH console
    lst = client.get(f"{API_BASE_PATH}/channels?limit=10&offset=0", headers=hdr_a)
    assert (
        lst.status_code == 200
        and lst.json()["total"] == 1
        and lst.json()["has_more"] is False
    )
    assert (
        client.delete(f"{API_BASE_PATH}/channels/{cid}", headers=hdr_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/channels/{cid}", headers=hdr_a).status_code == 404
    )

    ver = client.get(f"{API_BASE_PATH}/ledger/verify", headers={"X-API-Key": viewer_a})
    assert ver.status_code == 200 and ver.json()["verified"] is True
    sse = client.get(f"{API_BASE_PATH}/events/stream", headers={"X-API-Key": viewer_a})
    assert sse.status_code == 200 and "event: ready" in sse.text
    ui = client.get(UI_BASE_PATH, headers={"X-API-Key": viewer_a})
    assert ui.status_code == 200 and "PATCH" in ui.text and "fetch(" in ui.text
