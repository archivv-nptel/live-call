"""Positive and negative regression tests for R27-F52 Multi-Party AI Moderator & Breakout SFU."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f52_multiparty_ai_moderator import (
    API_BASE_PATH,
    FEATURE_ID,
    UI_BASE_PATH,
    MultipartyModeratorRepository,
    create_multiparty_moderator_app,
)

_AUTH_SECRET = "test-f52-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f52-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_multiparty_moderator_app(
        db_path=tmp_path / "r27_f52.sqlite3",
        auth_guard=guard,
        seal_secret=_SEAL_SECRET,
    )
    return TestClient(app)


def _headers(tenant: str, tier: RoleTier) -> dict[str, str]:
    token = mint_hmac_token(
        secret=_AUTH_SECRET,
        actor_id=f"user-{tenant}-{tier.value}",
        tenant_id=tenant,
        roles=[tier.value],
    )
    return {"Authorization": f"Bearer {token}"}


def test_f52_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_multiparty_moderator_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f52_auth_401_and_rbac_403(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/rooms").status_code == 401
    assert client.get(f"{API_BASE_PATH}/events/stream?max_events=1").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401

    viewer_a = _headers("tenant-a", RoleTier.VIEWER)
    editor_a = _headers("tenant-a", RoleTier.EDITOR)

    assert (
        client.post(
            f"{API_BASE_PATH}/rooms",
            headers=viewer_a,
            json={"room_name": "forbidden-room"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode",
            headers=editor_a,
            json={"enabled": True},
        ).status_code
        == 403
    )


def test_f52_validation_422_and_crud_idempotency_locking(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    # max_active_talkers out of bounds -> 422
    assert (
        client.post(
            f"{API_BASE_PATH}/rooms",
            headers=ed_a,
            json={"room_name": "too-many", "max_active_talkers": 11},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/rooms",
            headers=ed_a,
            json={"room_name": "too-few", "max_active_talkers": 0},
        ).status_code
        == 422
    )

    # Create with Idempotency-Key
    r1 = client.post(
        f"{API_BASE_PATH}/rooms",
        headers={**ed_a, "Idempotency-Key": "idem-f52-1"},
        json={
            "room_name": "breakout-alpha",
            "max_active_talkers": 4,
            "spatial_mux_enabled": True,
        },
    )
    assert r1.status_code == 201
    room_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/rooms",
        headers={**ed_a, "Idempotency-Key": "idem-f52-1"},
        json={"room_name": "breakout-alpha", "max_active_talkers": 4},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == room_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/rooms/{room_id}", headers=ed_b).status_code == 404
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/rooms/{room_id}",
            headers=ed_a,
            json={"expected_version": 99, "max_active_talkers": 6},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/rooms/{room_id}",
        headers=ed_a,
        json={"expected_version": 1, "max_active_talkers": 6, "status": "active"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["max_active_talkers"] == 6

    # Delete cascades without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/rooms/{room_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/rooms/{room_id}", headers=ed_a).status_code == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/rooms/{room_id}", headers=ed_a).status_code
        == 404
    )


def test_f52_moderate_acl_priority_lock_and_degraded_persistence(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "r27_f52_mod.sqlite3"
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_multiparty_moderator_app(
        db_path=db_file, auth_guard=guard, seal_secret=_SEAL_SECRET
    )
    assert isinstance(app.state.repo, MultipartyModeratorRepository)
    client = TestClient(app)

    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    room_id = client.post(
        f"{API_BASE_PATH}/rooms",
        headers=ed_a,
        json={"room_name": "main-stage", "max_active_talkers": 3},
    ).json()["item"]["id"]

    # Participant ACL denied -> 403
    denied = client.post(
        f"{API_BASE_PATH}/rooms/{room_id}/moderate",
        headers=ed_a,
        json={
            "speaker_id": "spk-blocked",
            "acl_allowed": False,
            "overlapping_talkers": 1,
        },
    )
    assert denied.status_code == 403
    assert denied.json()["code"] == "PARTICIPANT_ACL_DENIED"

    # Normal turn within limit -> spatial_mux_open
    ok_turn = client.post(
        f"{API_BASE_PATH}/rooms/{room_id}/moderate",
        headers=ed_a,
        json={"speaker_id": "spk-1", "acl_allowed": True, "overlapping_talkers": 2},
    )
    assert ok_turn.status_code == 201
    assert ok_turn.json()["turn"]["floor_lock_mode"] == "spatial_mux_open"
    assert ok_turn.json()["turn"]["active_talker_count"] == 2

    # Overlapping talkers > max_active_talkers -> active_speaker_priority_lock
    prio = client.post(
        f"{API_BASE_PATH}/rooms/{room_id}/moderate",
        headers=ed_a,
        json={"speaker_id": "spk-2", "acl_allowed": True, "overlapping_talkers": 7},
    )
    assert prio.status_code == 201
    assert prio.json()["turn"]["floor_lock_mode"] == "active_speaker_priority_lock"
    assert prio.json()["turn"]["active_talker_count"] == 3

    # Degraded mode forces strict_single_speaker_lock and isolates tenant-b
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    deg = client.post(
        f"{API_BASE_PATH}/rooms/{room_id}/moderate",
        headers=ed_a,
        json={"speaker_id": "spk-3", "acl_allowed": True, "overlapping_talkers": 5},
    )
    assert deg.status_code == 201
    assert deg.json()["turn"]["floor_lock_mode"] == "strict_single_speaker_lock"
    assert deg.json()["turn"]["active_talker_count"] == 1
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Restart app on same DB -> degraded mode persists via SQLiteDegradedStateStore
    restarted_app = create_multiparty_moderator_app(
        db_path=db_file, auth_guard=guard, seal_secret=_SEAL_SECRET
    )
    restarted_client = TestClient(restarted_app)
    assert (
        restarted_client.get(f"{API_BASE_PATH}/health", headers=ed_a).json()[
            "degraded_mode"
        ]
        is True
    )


def test_f52_pagination_ledger_verify_circuit_breaker_sse_and_ui(
    tmp_path: Path,
) -> None:
    client = _make_client(tmp_path)
    ed = _headers("tenant-ops", RoleTier.EDITOR)
    adm = _headers("tenant-ops", RoleTier.ADMIN)

    for idx in range(3):
        resp = client.post(
            f"{API_BASE_PATH}/rooms",
            headers=ed,
            json={"room_name": f"room-{idx}"},
        )
        assert resp.status_code == 201

    page1 = client.get(f"{API_BASE_PATH}/rooms?limit=2&offset=0", headers=ed)
    assert page1.status_code == 200
    p1 = page1.json()
    assert len(p1["items"]) == 2
    assert p1["total"] == 3
    assert p1["has_more"] is True
    assert p1["limit"] == 2
    assert p1["offset"] == 0

    page2 = client.get(f"{API_BASE_PATH}/rooms?limit=2&offset=2", headers=ed)
    assert page2.status_code == 200
    assert len(page2.json()["items"]) == 1
    assert page2.json()["has_more"] is False

    # Ledger & HMAC verification
    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=ed)
    assert ledger.status_code == 200
    assert len(ledger.json()["items"]) == 3

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=ed)
    assert verify.status_code == 200
    assert verify.json()["verified"] is True
    assert verify.json()["feature_id"] == FEATURE_ID

    # Circuit breaker trip -> 503 on verify, then reset -> 200
    cb_state = client.get(f"{API_BASE_PATH}/circuit-breaker", headers=ed)
    assert cb_state.status_code == 200
    trip = client.post(f"{API_BASE_PATH}/circuit-breaker/trip", headers=adm)
    assert trip.status_code == 200
    assert client.get(f"{API_BASE_PATH}/ledger/verify", headers=ed).status_code == 503
    reset = client.post(f"{API_BASE_PATH}/circuit-breaker/reset", headers=adm)
    assert reset.status_code == 200
    assert client.get(f"{API_BASE_PATH}/ledger/verify", headers=ed).status_code == 200

    # SSE stream
    sse = client.get(f"{API_BASE_PATH}/events/stream?max_events=2", headers=ed)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert '"specversion": "1.0"' in sse.text

    # UI console including PATCH form with expected_version
    ui = client.get(UI_BASE_PATH, headers=ed)
    assert ui.status_code == 200
    assert "<form" in ui.text
    assert "fetch(" in ui.text
    assert 'method: "PATCH"' in ui.text
    assert 'name="expected_version"' in ui.text
    assert ui.headers["cache-control"] == "no-store"
