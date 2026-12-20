"""Comprehensive positive and negative tests for R27-F74 Automated SIP Trunk Number-Porting API."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f74_sip_number_porting_api.service import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_number_porting_app,
)

AUTH_SECRET = "test-f74-auth-secret-material-32bytes-minimum"
SEAL_SECRET = "test-f74-seal-secret-material-32bytes-minimum"


def _make_headers(
    auth_repo: SQLiteAuthRepository, tenant_id: str, actor_id: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_test_{tenant_id}_{actor_id}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_r27_f74_full_lifecycle_csr_lint_loa_gate_and_hardening(tmp_path: Path) -> None:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    guard = LiveCallAuthGuard(signing_secret=AUTH_SECRET, auth_repo=auth_repo)
    app = create_number_porting_app(
        db_path=tmp_path / "r27_f74.sqlite3",
        auth_guard=guard,
        seal_secret=SEAL_SECRET,
    )
    admin_a = _make_headers(auth_repo, "tenant_alpha", "admin_a", RoleTier.ADMIN)
    viewer_a = _make_headers(auth_repo, "tenant_alpha", "viewer_a", RoleTier.VIEWER)
    admin_b = _make_headers(auth_repo, "tenant_beta", "admin_b", RoleTier.ADMIN)

    with TestClient(app) as client:
        # Unauthenticated fail-closed
        assert client.get(f"{API_BASE_PATH}/orders").status_code == 401
        assert client.get(UI_BASE_PATH).status_code == 401

        # Viewer cannot create or toggle degraded mode
        assert (
            client.post(
                f"{API_BASE_PATH}/orders", json={"name": "Nope"}, headers=viewer_a
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"{API_BASE_PATH}/degraded-mode",
                json={"enabled": True},
                headers=viewer_a,
            ).status_code
            == 403
        )

        # CSR lint rejection on invalid E.164 DID
        bad_csr = client.post(
            f"{API_BASE_PATH}/orders",
            json={"name": "Bad DID", "did_e164": "555-0199"},
            headers=admin_a,
        )
        assert bad_csr.status_code == 422
        assert bad_csr.json()["code"] == "CSR_LINT_FAILED"

        # LOA verification gate blocks immediate submission without signed LOA
        no_loa = client.post(
            f"{API_BASE_PATH}/orders",
            json={
                "name": "Unsigned Port",
                "did_e164": "+14155550199",
                "loa_signed": False,
                "submit_immediately": True,
            },
            headers=admin_a,
        )
        assert no_loa.status_code == 403
        assert no_loa.json()["code"] == "LOA_VERIFICATION_REQUIRED"

        # Valid create with Idempotency-Key
        idem_headers = {**admin_a, "Idempotency-Key": "f74-idem-001"}
        created = client.post(
            f"{API_BASE_PATH}/orders",
            json={
                "name": "HQ SIP DID Port",
                "did_e164": "+14155550188",
                "target_carrier": "telnyx",
                "loa_signed": True,
                "submit_immediately": True,
            },
            headers=idem_headers,
        )
        assert created.status_code == 201
        assert "no-store" in created.headers.get("cache-control", "").lower()
        body = created.json()
        order_id = body["id"]
        assert body["port_status"] == "submitted"
        assert len(body["loa_signature_sha256"]) == 64
        assert body["cloudevent"]["specversion"] == "1.0"

        # Idempotent replay returns exact same ID
        replay = client.post(
            f"{API_BASE_PATH}/orders",
            json={"name": "HQ SIP DID Port"},
            headers=idem_headers,
        )
        assert replay.status_code == 201
        assert replay.json()["id"] == order_id

        # Cross-tenant isolation
        assert (
            client.get(
                f"{API_BASE_PATH}/orders/{order_id}", headers=admin_b
            ).status_code
            == 404
        )

        # Optimistic lock conflict (409) and valid PATCH
        conflict = client.patch(
            f"{API_BASE_PATH}/orders/{order_id}",
            json={"version": 99, "port_status": "foc_confirmed"},
            headers=admin_a,
        )
        assert conflict.status_code == 409

        patched = client.patch(
            f"{API_BASE_PATH}/orders/{order_id}",
            json={
                "version": 1,
                "port_status": "foc_confirmed",
                "foc_date": "2026-12-28",
            },
            headers=admin_a,
        )
        assert patched.status_code == 200
        assert patched.json()["version"] == 2
        assert patched.json()["port_status"] == "foc_confirmed"

        # Degraded mode toggle + SSE + Ledger verify + UI console
        deg = client.post(
            f"{API_BASE_PATH}/degraded-mode",
            json={"enabled": True},
            headers=admin_a,
        )
        assert deg.status_code == 200
        assert deg.json()["effective_mode"] == "manual_loa_queue_fallback"

        sse = client.get(f"{API_BASE_PATH}/events/stream", headers=viewer_a)
        assert sse.status_code == 200
        assert "text/event-stream" in sse.headers.get("content-type", "")

        ui = client.get(UI_BASE_PATH, headers=viewer_a)
        assert ui.status_code == 200
        assert "R27-F74" in ui.text
        assert "fetch(" in ui.text

        # Delete preserves immutable HMAC ledger
        deleted = client.delete(f"{API_BASE_PATH}/orders/{order_id}", headers=admin_a)
        assert deleted.status_code == 200
        assert (
            client.get(
                f"{API_BASE_PATH}/orders/{order_id}", headers=admin_a
            ).status_code
            == 404
        )

        ledger_check = client.get(f"{API_BASE_PATH}/ledger/verify", headers=viewer_a)
        assert ledger_check.status_code == 200
        assert ledger_check.json()["verified"] is True
        assert ledger_check.json()["checked"] >= 3
