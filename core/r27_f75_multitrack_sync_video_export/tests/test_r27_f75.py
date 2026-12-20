"""Comprehensive positive and negative tests for R27-F75 Multi-Track Synchronized Video-Clip Export."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f75_multitrack_sync_video_export.service import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_multitrack_export_app,
)

AUTH_SECRET = "test-f75-auth-secret-material-32bytes-minimum"
SEAL_SECRET = "test-f75-seal-secret-material-32bytes-minimum"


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


def test_r27_f75_full_lifecycle_acl_gate_drift_sla_and_hardening(
    tmp_path: Path,
) -> None:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    guard = LiveCallAuthGuard(signing_secret=AUTH_SECRET, auth_repo=auth_repo)
    app = create_multitrack_export_app(
        db_path=tmp_path / "r27_f75.sqlite3",
        auth_guard=guard,
        seal_secret=SEAL_SECRET,
    )
    admin_a = _make_headers(auth_repo, "tenant_alpha", "admin_a", RoleTier.ADMIN)
    viewer_a = _make_headers(auth_repo, "tenant_alpha", "viewer_a", RoleTier.VIEWER)
    admin_b = _make_headers(auth_repo, "tenant_beta", "admin_b", RoleTier.ADMIN)

    with TestClient(app) as client:
        # Unauthenticated fail-closed
        assert client.get(f"{API_BASE_PATH}/exports").status_code == 401
        assert client.get(UI_BASE_PATH).status_code == 401

        # Viewer RBAC denial
        assert (
            client.post(
                f"{API_BASE_PATH}/exports", json={"name": "Blocked"}, headers=viewer_a
            ).status_code
            == 403
        )

        # R22 recording ACL gate blocks unverified export
        denied = client.post(
            f"{API_BASE_PATH}/exports",
            json={"name": "No ACL", "recording_acl_verified": False},
            headers=admin_a,
        )
        assert denied.status_code == 403
        assert denied.json()["code"] == "RECORDING_ACL_DENIED"

        # Valid create with <5ms drift SLA + Idempotency-Key
        idem_headers = {**admin_a, "Idempotency-Key": "f75-idem-001"}
        created = client.post(
            f"{API_BASE_PATH}/exports",
            json={
                "name": "Interview Studio ISO",
                "room_id": "studio-9",
                "av_drift_ms": 2.4,
                "participant_ids": ["host", "guest_a", "guest_b"],
            },
            headers=idem_headers,
        )
        assert created.status_code == 201
        assert "no-store" in created.headers.get("cache-control", "").lower()
        body = created.json()
        job_id = body["id"]
        assert body["drift_sla_breached"] is False
        assert body["track_count"] == 3
        assert len(body["manifest_sha256"]) == 64
        assert body["cloudevent"]["specversion"] == "1.0"

        # Idempotent replay
        replay = client.post(
            f"{API_BASE_PATH}/exports",
            json={"name": "Interview Studio ISO"},
            headers=idem_headers,
        )
        assert replay.status_code == 201
        assert replay.json()["id"] == job_id

        # Cross-tenant isolation
        assert (
            client.get(f"{API_BASE_PATH}/exports/{job_id}", headers=admin_b).status_code
            == 404
        )

        # Optimistic lock conflict (409) & valid PATCH triggering drift SLA flag
        assert (
            client.patch(
                f"{API_BASE_PATH}/exports/{job_id}",
                json={"version": 99, "r23_r09_hook_status": "exported_r2"},
                headers=admin_a,
            ).status_code
            == 409
        )
        patched = client.patch(
            f"{API_BASE_PATH}/exports/{job_id}",
            json={
                "version": 1,
                "r23_r09_hook_status": "hook_dispatched",
                "av_drift_ms": 6.2,
            },
            headers=admin_a,
        )
        assert patched.status_code == 200
        assert patched.json()["version"] == 2
        assert patched.json()["drift_sla_breached"] is True
        assert patched.json()["r23_r09_hook_status"] == "hook_dispatched"

        # Degraded mode forces audio_only_iso_fallback
        deg = client.post(
            f"{API_BASE_PATH}/degraded-mode",
            json={"enabled": True},
            headers=admin_a,
        )
        assert deg.status_code == 200
        assert deg.json()["effective_mode"] == "audio_only_iso_fallback"

        deg_job = client.post(
            f"{API_BASE_PATH}/exports",
            json={"name": "Degraded Audio Fallback"},
            headers=admin_a,
        )
        assert deg_job.status_code == 201
        assert deg_job.json()["export_mode"] == "audio_only_iso_fallback"
        assert deg_job.json()["container_format"] == "audio_wav_only"

        # SSE + UI console
        sse = client.get(f"{API_BASE_PATH}/events/stream", headers=viewer_a)
        assert sse.status_code == 200
        assert "text/event-stream" in sse.headers.get("content-type", "")

        ui = client.get(UI_BASE_PATH, headers=viewer_a)
        assert ui.status_code == 200
        assert "R27-F75" in ui.text
        assert "fetch(" in ui.text

        # Delete preserves immutable HMAC ledger
        assert (
            client.delete(
                f"{API_BASE_PATH}/exports/{job_id}", headers=admin_a
            ).status_code
            == 200
        )
        assert (
            client.get(f"{API_BASE_PATH}/exports/{job_id}", headers=admin_a).status_code
            == 404
        )

        ledger_check = client.get(f"{API_BASE_PATH}/ledger/verify", headers=viewer_a)
        assert ledger_check.status_code == 200
        assert ledger_check.json()["verified"] is True
        assert ledger_check.json()["checked"] >= 4
