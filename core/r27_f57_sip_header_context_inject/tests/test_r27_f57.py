"""Regression tests for R27-F57 Programmable SIP Header & Context Inject."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard
from core.r27_f57_sip_header_context_inject import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_sip_header_inject_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, str, str, str]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    admin_a = f"lc_f57_admin_a_{secrets.token_hex(8)}"
    viewer_a = f"lc_f57_viewer_a_{secrets.token_hex(8)}"
    admin_b = f"lc_f57_admin_b_{secrets.token_hex(8)}"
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
    app = create_sip_header_inject_app(
        db_path=tmp_path / "f57.sqlite3",
        auth_guard=guard,
        seal_secret=secrets.token_hex(32).encode(),
    )
    return TestClient(app), admin_a, viewer_a, admin_b


def test_f57_auth_and_crlf_injection_rejection(tmp_path: Path) -> None:
    client, admin_a, viewer_a, _ = _setup(tmp_path)
    assert client.get(f"{API_BASE_PATH}/rules").status_code == 401
    assert (
        client.post(
            f"{API_BASE_PATH}/rules",
            headers={"X-API-Key": viewer_a},
            json={
                "rule_name": "genesys-1",
                "pbx_vendor": "genesys",
                "allowlist": ["X-Sonora-Context"],
            },
        ).status_code
        == 403
    )

    cr = client.post(
        f"{API_BASE_PATH}/rules",
        headers={"X-API-Key": admin_a},
        json={
            "rule_name": "genesys-1",
            "pbx_vendor": "genesys",
            "allowlist": ["X-Sonora-Context", "User-to-User"],
        },
    )
    assert cr.status_code == 201
    rid = cr.json()["item"]["id"]

    # CRLF in header value rejected with 400 MALFORMED_SIP_HEADER
    bad_val = client.post(
        f"{API_BASE_PATH}/rules/{rid}/inject",
        headers={"X-API-Key": admin_a},
        json={
            "uui_value": "uui-ok",
            "headers": {"X-Sonora-Context": "good\r\nX-Injected: evil"},
        },
    )
    assert bad_val.status_code == 400
    assert bad_val.json()["code"] == "MALFORMED_SIP_HEADER"

    # CRLF in header key rejected with 400 MALFORMED_SIP_HEADER
    bad_key = client.post(
        f"{API_BASE_PATH}/rules/{rid}/inject",
        headers={"X-API-Key": admin_a},
        json={
            "uui_value": "uui-ok",
            "headers": {"X-Bad\nKey": "value"},
        },
    )
    assert bad_key.status_code == 400
    assert bad_key.json()["code"] == "MALFORMED_SIP_HEADER"

    # CRLF in uui_value rejected with 400 MALFORMED_SIP_HEADER
    bad_uui = client.post(
        f"{API_BASE_PATH}/rules/{rid}/inject",
        headers={"X-API-Key": admin_a},
        json={
            "uui_value": "uui\r\nInjected",
            "headers": {"X-Sonora-Context": "ok"},
        },
    )
    assert bad_uui.status_code == 400
    assert bad_uui.json()["code"] == "MALFORMED_SIP_HEADER"


def test_f57_crud_scrubbing_idempotency_degraded_and_pagination(tmp_path: Path) -> None:
    client, admin_a, viewer_a, admin_b = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    hdr_b = {"X-API-Key": admin_b}

    c1 = client.post(
        f"{API_BASE_PATH}/rules",
        headers={**hdr_a, "Idempotency-Key": "idem-f57-1"},
        json={
            "rule_name": "avaya-handoff",
            "pbx_vendor": "avaya",
            "allowlist": ["X-Sonora-Context", "User-to-User"],
        },
    )
    c2 = client.post(
        f"{API_BASE_PATH}/rules",
        headers={**hdr_a, "Idempotency-Key": "idem-f57-1"},
        json={
            "rule_name": "avaya-handoff",
            "pbx_vendor": "avaya",
            "allowlist": ["X-Sonora-Context", "User-to-User"],
        },
    )
    assert c1.status_code == 201 and c2.status_code == 201
    rid = c1.json()["item"]["id"]
    assert rid == c2.json()["item"]["id"]

    # Create a second rule to verify pagination
    c3 = client.post(
        f"{API_BASE_PATH}/rules",
        headers=hdr_a,
        json={
            "rule_name": "cisco-handoff",
            "pbx_vendor": "cisco",
            "allowlist": ["X-Sonora-Call-ID"],
        },
    )
    assert c3.status_code == 201
    page = client.get(
        f"{API_BASE_PATH}/rules?limit=1&offset=0", headers={"X-API-Key": viewer_a}
    )
    assert page.status_code == 200
    assert len(page.json()["items"]) == 1
    assert page.json()["total"] == 2

    # Tenant isolation
    assert client.get(f"{API_BASE_PATH}/rules/{rid}", headers=hdr_b).status_code == 404

    # Normal inject scrubs non-allowlisted headers
    inj1 = client.post(
        f"{API_BASE_PATH}/rules/{rid}/inject",
        headers=hdr_a,
        json={
            "uui_value": "ctx-uui-001",
            "headers": {
                "X-Sonora-Context": "vip-tier",
                "x-unauthorized-header": "drop-me",
            },
        },
    )
    assert inj1.status_code == 201
    body1 = inj1.json()["injection"]
    assert body1["injection_mode"] == "full_header_allowlist"
    assert body1["scrubbed_headers"] == {"X-Sonora-Context": "vip-tier"}
    assert "x-unauthorized-header" in body1["dropped_headers"]

    # Degraded mode returns injection_mode="uui_ani_only"
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=hdr_a, json={"enabled": True}
        ).status_code
        == 200
    )
    inj2 = client.post(
        f"{API_BASE_PATH}/rules/{rid}/inject",
        headers=hdr_a,
        json={
            "uui_value": "ctx-uui-002",
            "headers": {"X-Sonora-Context": "vip-tier"},
        },
    )
    assert inj2.status_code == 201
    body2 = inj2.json()["injection"]
    assert body2["injection_mode"] == "uui_ani_only"
    assert body2["scrubbed_headers"] == {}

    # Optimistic lock conflict on wrong version (409), then update and delete
    assert (
        client.patch(
            f"{API_BASE_PATH}/rules/{rid}",
            headers=hdr_a,
            json={"expected_version": 99, "status": "disabled"},
        ).status_code
        == 409
    )
    upd = client.patch(
        f"{API_BASE_PATH}/rules/{rid}",
        headers=hdr_a,
        json={"expected_version": 1, "status": "disabled"},
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2
    assert (
        client.delete(f"{API_BASE_PATH}/rules/{rid}", headers=hdr_a).status_code == 200
    )
    assert client.get(f"{API_BASE_PATH}/rules/{rid}", headers=hdr_a).status_code == 404

    # Health + ledger verification + SSE CloudEvents 1.0 + UI PATCH console
    hlth = client.get(f"{API_BASE_PATH}/health", headers={"X-API-Key": viewer_a})
    assert hlth.status_code == 200 and hlth.json()["feature_id"] == "R27-F57"
    ver = client.get(f"{API_BASE_PATH}/ledger/verify", headers={"X-API-Key": viewer_a})
    assert ver.status_code == 200 and ver.json()["verified"] is True
    sse = client.get(f"{API_BASE_PATH}/events/stream", headers={"X-API-Key": viewer_a})
    assert sse.status_code == 200 and "event: ready" in sse.text
    ui = client.get(UI_BASE_PATH, headers={"X-API-Key": viewer_a})
    assert ui.status_code == 200 and "PATCH" in ui.text and "fetch(" in ui.text
