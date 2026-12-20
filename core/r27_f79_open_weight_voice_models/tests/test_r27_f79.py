"""Comprehensive positive and negative tests for R27-F79 Open-Weight AI Model Voice Stacks."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f79_open_weight_voice_models.service import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_open_weight_models_app,
)

AUTH_SECRET = "test-f79-auth-secret-material-32bytes-minimum"
SEAL_SECRET = "test-f79-seal-secret-material-32bytes-minimum"


def _make_headers(
    auth_repo: SQLiteAuthRepository, tenant_id: str, actor_id: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f79_{tenant_id}_{actor_id}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_r27_f79_license_quarantine_economics_crud_and_hardening(
    tmp_path: Path,
) -> None:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    guard = LiveCallAuthGuard(signing_secret=AUTH_SECRET, auth_repo=auth_repo)
    app = create_open_weight_models_app(
        db_path=tmp_path / "r27_f79.sqlite3",
        auth_guard=guard,
        seal_secret=SEAL_SECRET,
    )
    admin_a = _make_headers(auth_repo, "tenant_alpha", "admin_a", RoleTier.ADMIN)
    viewer_a = _make_headers(auth_repo, "tenant_alpha", "viewer_a", RoleTier.VIEWER)
    admin_b = _make_headers(auth_repo, "tenant_beta", "admin_b", RoleTier.ADMIN)

    with TestClient(app) as client:
        # Fail-closed unauthenticated
        assert client.get(f"{API_BASE_PATH}/stacks").status_code == 401
        assert client.get(UI_BASE_PATH).status_code == 401

        # Viewer cannot mutate
        assert (
            client.post(
                f"{API_BASE_PATH}/stacks", json={"name": "Blocked"}, headers=viewer_a
            ).status_code
            == 403
        )

        # Quarantined license model rejected (403)
        quarantined = client.post(
            f"{API_BASE_PATH}/stacks",
            json={"name": "Bad License", "r02_tts_model": "xtts-v2"},
            headers=admin_a,
        )
        assert quarantined.status_code == 403
        assert quarantined.json()["code"] == "QUARANTINED_LICENSE_MODEL"

        # Valid create with Idempotency-Key + economics verification
        idem = {**admin_a, "Idempotency-Key": "f79-idem-001"}
        created = client.post(
            f"{API_BASE_PATH}/stacks",
            json={
                "name": "L40S Balanced Voice Stack",
                "combo_tier": "balanced_l40s",
                "p95_turn_latency_ms": 510.0,
            },
            headers=idem,
        )
        assert created.status_code == 201
        body = created.json()
        stack_id = body["id"]
        assert body["latency_sla_breached"] is False
        assert body["est_gross_margin_pct"] >= 88.0
        assert len(body["license_audit_sha256"]) == 64
        assert body["cloudevent"]["specversion"] == "1.0"

        # Idempotent replay
        replay = client.post(
            f"{API_BASE_PATH}/stacks",
            json={"name": "L40S Balanced Voice Stack"},
            headers=idem,
        )
        assert replay.status_code == 201
        assert replay.json()["id"] == stack_id

        # Cross-tenant isolation (404)
        assert (
            client.get(
                f"{API_BASE_PATH}/stacks/{stack_id}", headers=admin_b
            ).status_code
            == 404
        )

        # Optimistic locking (409) & valid PATCH triggering SLA breach
        assert (
            client.patch(
                f"{API_BASE_PATH}/stacks/{stack_id}",
                json={"version": 99, "p95_turn_latency_ms": 810.0},
                headers=admin_a,
            ).status_code
            == 409
        )
        patched = client.patch(
            f"{API_BASE_PATH}/stacks/{stack_id}",
            json={"version": 1, "p95_turn_latency_ms": 810.0},
            headers=admin_a,
        )
        assert patched.status_code == 200
        assert patched.json()["version"] == 2
        assert patched.json()["latency_sla_breached"] is True

        # Degraded mode forces budget_l4_cpu_fallback
        deg = client.post(
            f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
        )
        assert deg.status_code == 200
        assert deg.json()["effective_mode"] == "budget_l4_cpu_fallback"

        deg_stack = client.post(
            f"{API_BASE_PATH}/stacks",
            json={"name": "Degraded Fallback", "combo_tier": "enterprise_h100"},
            headers=admin_a,
        )
        assert deg_stack.status_code == 201
        assert deg_stack.json()["combo_tier"] == "budget_l4"
        assert deg_stack.json()["effective_mode"] == "budget_l4_cpu_fallback"

        # SSE + UI + Delete + Ledger Verify
        sse = client.get(f"{API_BASE_PATH}/events/stream", headers=viewer_a)
        assert sse.status_code == 200
        assert "text/event-stream" in sse.headers.get("content-type", "")

        ui = client.get(UI_BASE_PATH, headers=viewer_a)
        assert ui.status_code == 200
        assert "R27-F79" in ui.text
        assert "fetch(" in ui.text

        assert (
            client.delete(
                f"{API_BASE_PATH}/stacks/{stack_id}", headers=admin_a
            ).status_code
            == 200
        )
        ledger = client.get(f"{API_BASE_PATH}/ledger/verify", headers=viewer_a)
        assert ledger.status_code == 200
        assert ledger.json()["verified"] is True
        assert ledger.json()["checked"] >= 3
