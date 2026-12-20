"""Positive and negative regression tests for R27-F47 Real-Time Egress Live-Stream R10 Pipe."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f47_egress_r10_pipe import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_egress_r10_pipe_app,
)

_AUTH_SECRET = "test-f47-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f47-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_egress_r10_pipe_app(
        db_path=tmp_path / "r27_f47.sqlite3",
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


def test_f47_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_egress_r10_pipe_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f47_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/pipes").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f47_crud_consent_latency_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/pipes",
        headers={**ed_a, "Idempotency-Key": "idem-f47-1"},
        json={
            "pipe_name": "r10-live-pcm",
            "sample_rate_hz": 16000,
            "ring_buffer_frames": 64,
            "r22_consent_required": True,
        },
    )
    assert r1.status_code == 201
    pipe_id = r1.json()["item"]["id"]

    # Idempotency deduplication
    r1_dup = client.post(
        f"{API_BASE_PATH}/pipes",
        headers={**ed_a, "Idempotency-Key": "idem-f47-1"},
        json={"pipe_name": "r10-live-pcm"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == pipe_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/pipes/{pipe_id}", headers=ed_b).status_code == 404
    )

    # R22 consent enforcement (403 when missing)
    no_consent = client.post(
        f"{API_BASE_PATH}/pipes/{pipe_id}/push",
        headers=ed_a,
        json={"room_id": "room-1", "frame_count": 32, "r22_consent_granted": False},
    )
    assert no_consent.status_code == 403
    assert no_consent.json()["code"] == "R22_CONSENT_REQUIRED"

    # Normal mode push: latency < 100ms, 0 dropped frames
    ok_push = client.post(
        f"{API_BASE_PATH}/pipes/{pipe_id}/push",
        headers=ed_a,
        json={"room_id": "room-1", "frame_count": 32, "r22_consent_granted": True},
    )
    assert ok_push.status_code == 201
    batch = ok_push.json()["batch"]
    assert batch["latency_ms"] < 100
    assert batch["dropped_frames"] == 0
    assert batch["frames_pushed"] == 32
    assert batch["backpressure_mode"] == "direct_realtime"

    # Per-tenant degraded mode activates ring_buffer_drop_oldest
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    deg_push = client.post(
        f"{API_BASE_PATH}/pipes/{pipe_id}/push",
        headers=ed_a,
        json={"room_id": "room-1", "frame_count": 64, "r22_consent_granted": True},
    )
    assert deg_push.status_code == 201
    deg_batch = deg_push.json()["batch"]
    assert deg_batch["backpressure_mode"] == "ring_buffer_drop_oldest"
    assert deg_batch["dropped_frames"] > 0
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/pipes/{pipe_id}",
            headers=ed_a,
            json={"expected_version": 99, "sample_rate_hz": 24000},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/pipes/{pipe_id}",
        headers=ed_a,
        json={"expected_version": 1, "sample_rate_hz": 24000},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/pipes/{pipe_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/pipes/{pipe_id}", headers=ed_a).status_code == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/pipes/{pipe_id}", headers=ed_a).status_code
        == 404
    )


def test_f47_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
