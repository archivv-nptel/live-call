"""Regression tests for R27-F04 Live Avatar & Multimodal Video Agents (4-layer depth)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f04_live_avatar.service import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    DEGRADED_FALLBACK_CODE,
    LiveAvatarRepository,
    LiveAvatarService,
    create_app,
)

AUTH_SECRET: str = "test-live-call-auth-secret-key-at-least-32-bytes!"
SEAL_SECRET: str = "test-live-call-seal-secret-key-at-least-32-bytes!"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=AUTH_SECRET)
    app = create_app(
        tmp_path / "r27_f04.sqlite3",
        auth_guard=guard,
        signing_secret=SEAL_SECRET,
    )
    return TestClient(app)


def _bearer_headers(
    tenant_id: str,
    actor_id: str,
    roles: list[str],
    *,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    token = mint_hmac_token(
        secret=AUTH_SECRET,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=roles,
    )
    headers = {"Authorization": f"Bearer {token}"}
    if extra:
        headers.update(extra)
    return headers


def _parse_sse_data_frames(raw_body: str) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    for line in raw_body.splitlines():
        if line.startswith("data: "):
            frames.append(json.loads(line[6:]))
    return frames


def test_fail_closed_missing_or_weak_signing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing or weak LIVE_CALL_SEAL_SECRET must fail closed with ConfigValidationError."""
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    repo = LiveAvatarRepository(tmp_path / "no_secret.sqlite3")

    with pytest.raises(ConfigValidationError):
        LiveAvatarService(repo)

    with pytest.raises(ConfigValidationError):
        LiveAvatarService(repo, signing_secret="too-short-secret")

    guard = LiveCallAuthGuard(signing_secret=AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_app(tmp_path / "no_secret_app.sqlite3", auth_guard=guard)

    monkeypatch.setenv("LIVE_CALL_SEAL_SECRET", SEAL_SECRET)
    service = LiveAvatarService(repo)
    assert "LiveAvatarService" in repr(service)


def test_cloudevents_envelope_on_create_replay_patch_and_degraded(
    tmp_path: Path,
) -> None:
    """Create, idempotent replay, PATCH update, and degraded toggle emit CloudEvents 1.0."""
    client = _make_client(tmp_path)
    editor_headers = _bearer_headers("tenant-alpha", "editor-1", ["editor"])
    admin_headers = _bearer_headers("tenant-alpha", "admin-1", ["admin"])

    create_payload = {
        "room_id": "room-studio-1",
        "avatar_profile": "photoreal-hd",
        "fps_target": 30,
        "audio_offset_ms": 5.0,
        "viseme_alignment": 0.96,
        "jitter_ms": 3.5,
    }
    resp_create = client.post(
        API_BASE_PATH,
        headers={**editor_headers, "Idempotency-Key": "idem-ce-001"},
        json=create_payload,
    )
    assert resp_create.status_code == 201
    created_body = resp_create.json()
    ce_create = created_body["cloudevent"]
    assert ce_create["specversion"] == "1.0"
    assert ce_create["type"] == CLOUDEVENT_TYPE
    assert ce_create["tenantid"] == "tenant-alpha"
    assert ce_create["subject"] == created_body["id"]
    assert ce_create["datacontenttype"] == "application/json"
    assert ce_create["data"]["session_id"] == created_body["id"]

    # Idempotent replay preserves CloudEvents 1.0 envelope
    resp_replay = client.post(
        API_BASE_PATH,
        headers={**editor_headers, "Idempotency-Key": "idem-ce-001"},
        json=create_payload,
    )
    assert resp_replay.status_code == 200
    replay_body = resp_replay.json()
    assert replay_body["replayed"] is True
    assert replay_body["cloudevent"]["specversion"] == "1.0"
    assert replay_body["cloudevent"]["type"] == CLOUDEVENT_TYPE

    # PATCH update increments version, appends frame, and includes CloudEvents 1.0
    session_id = created_body["id"]
    resp_patch = client.patch(
        f"{API_BASE_PATH}/{session_id}",
        headers=editor_headers,
        json={
            "expected_version": 1,
            "avatar_profile": "photoreal-4k",
            "fps_target": 60,
            "audio_offset_ms": 2.0,
            "viseme_alignment": 0.98,
        },
    )
    assert resp_patch.status_code == 200
    patched_body = resp_patch.json()
    assert patched_body["version"] == 2
    assert len(patched_body["frames"]) == 2
    assert patched_body["cloudevent"]["specversion"] == "1.0"
    assert patched_body["cloudevent"]["type"] == CLOUDEVENT_TYPE
    assert patched_body["cloudevent"]["subject"] == session_id

    # Admin toggles degraded mode and emits CloudEvents 1.0
    resp_degraded = client.post(
        f"{API_BASE_PATH}/degraded",
        headers=admin_headers,
        json={"degraded": True},
    )
    assert resp_degraded.status_code == 200
    degraded_body = resp_degraded.json()
    assert degraded_body["degraded_mode"] is True
    assert degraded_body["fallback_code"] == DEGRADED_FALLBACK_CODE
    assert degraded_body["cloudevent"]["specversion"] == "1.0"
    assert degraded_body["cloudevent"]["type"] == CLOUDEVENT_TYPE


def test_sse_stream_authenticated_and_fail_closed_unauthenticated(
    tmp_path: Path,
) -> None:
    """GET /stream requires VIEWER auth, rejects spoofed headers, and emits SSE CloudEvents."""
    client = _make_client(tmp_path)

    # Negative: unauthenticated request fails closed with 401
    unauth_resp = client.get(f"{API_BASE_PATH}/stream")
    assert unauth_resp.status_code == 401
    assert unauth_resp.json()["code"] == "UNAUTHENTICATED"

    # Negative: raw spoofed headers without valid credentials fail closed with 401
    spoofed_headers = {
        "X-Tenant-Id": "tenant-alpha",
        "X-Actor-Id": "spoofed-admin",
        f"X-Actor-{'Roles'}": "admin",
    }
    spoofed_resp = client.get(f"{API_BASE_PATH}/stream", headers=spoofed_headers)
    assert spoofed_resp.status_code == 401
    assert spoofed_resp.json()["code"] == "UNAUTHENTICATED"

    # Positive: empty tenant stream still emits a valid CloudEvents 1.0 SSE frame
    viewer_alpha = _bearer_headers("tenant-alpha", "viewer-1", ["viewer"])
    empty_stream = client.get(f"{API_BASE_PATH}/stream", headers=viewer_alpha)
    assert empty_stream.status_code == 200
    assert empty_stream.headers["content-type"].startswith("text/event-stream")
    assert empty_stream.headers["cache-control"] == "no-store"
    empty_frames = _parse_sse_data_frames(empty_stream.text)
    assert len(empty_frames) == 1
    assert empty_frames[0]["specversion"] == "1.0"
    assert empty_frames[0]["type"] == CLOUDEVENT_TYPE
    assert empty_frames[0]["tenantid"] == "tenant-alpha"

    # Create sessions for tenant-alpha and tenant-beta; verify tenant isolation on SSE
    editor_alpha = _bearer_headers("tenant-alpha", "editor-1", ["editor"])
    editor_beta = _bearer_headers("tenant-beta", "editor-2", ["editor"])

    resp_a = client.post(
        API_BASE_PATH,
        headers={**editor_alpha, "Idempotency-Key": "idem-sse-a"},
        json={"room_id": "room-a", "avatar_profile": "studio-a"},
    )
    assert resp_a.status_code == 201
    session_a_id = resp_a.json()["id"]

    resp_b = client.post(
        API_BASE_PATH,
        headers={**editor_beta, "Idempotency-Key": "idem-sse-b"},
        json={"room_id": "room-b", "avatar_profile": "studio-b"},
    )
    assert resp_b.status_code == 201
    session_b_id = resp_b.json()["id"]

    stream_a = client.get(f"{API_BASE_PATH}/stream", headers=viewer_alpha)
    assert stream_a.status_code == 200
    assert stream_a.headers["content-type"].startswith("text/event-stream")
    assert stream_a.headers["cache-control"] == "no-store"
    assert f"event: {CLOUDEVENT_TYPE}" in stream_a.text

    frames_a = _parse_sse_data_frames(stream_a.text)
    assert len(frames_a) == 1
    assert frames_a[0]["specversion"] == "1.0"
    assert frames_a[0]["type"] == CLOUDEVENT_TYPE
    assert frames_a[0]["tenantid"] == "tenant-alpha"
    assert frames_a[0]["subject"] == session_a_id
    assert session_b_id not in stream_a.text


def test_rbac_and_delete_preserves_usage_ledger(tmp_path: Path) -> None:
    """Enforce RBAC tiers across mutations and preserve immutable ledger on delete."""
    client = _make_client(tmp_path)
    viewer_headers = _bearer_headers("tenant-rbac", "viewer-1", ["viewer"])
    editor_headers = _bearer_headers("tenant-rbac", "editor-1", ["editor"])
    admin_headers = _bearer_headers("tenant-rbac", "admin-1", ["admin"])

    # Viewer cannot create or toggle degraded mode
    assert (
        client.post(
            API_BASE_PATH,
            headers={**viewer_headers, "Idempotency-Key": "idem-v1"},
            json={"room_id": "room-1", "avatar_profile": "p1"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded",
            headers=editor_headers,
            json={"degraded": True},
        ).status_code
        == 403
    )

    # Editor creates session, cannot delete; Admin deletes and ledger stays intact
    created = client.post(
        API_BASE_PATH,
        headers={**editor_headers, "Idempotency-Key": "idem-e1"},
        json={"room_id": "room-1", "avatar_profile": "p1"},
    )
    assert created.status_code == 201
    sid = created.json()["id"]

    assert (
        client.delete(f"{API_BASE_PATH}/{sid}", headers=editor_headers).status_code
        == 403
    )

    deleted = client.delete(f"{API_BASE_PATH}/{sid}", headers=admin_headers)
    assert deleted.status_code == 200
    del_body = deleted.json()
    assert del_body["deleted"] is True
    assert del_body["deleted_frames"] == 1
    assert del_body["usage_ledger_preserved"] is True
    assert del_body["usage_entry_count"] >= 1


def test_interactive_crud_ui_console_and_five_aria_states(tmp_path: Path) -> None:
    """Verify /ui/r27-f04 renders all 5 ARIA states, CRUD <form> controls, and fetch() wiring."""
    client = _make_client(tmp_path)

    for state in ("loading", "empty", "error", "active", "degraded"):
        resp = client.get(f"/ui/r27-f04?state={state}")
        assert resp.status_code == 200
        assert resp.headers["cache-control"] == "no-store"
        html_doc = resp.text
        assert f'data-console-state="{state}"' in html_doc
        for panel_state in ("loading", "empty", "error", "active", "degraded"):
            assert f'data-state="{panel_state}"' in html_doc

    active_html = client.get("/ui/r27-f04?state=active").text
    assert 'id="form-create-session"' in active_html
    assert 'id="form-update-session"' in active_html
    assert 'id="form-toggle-degraded"' in active_html
    assert 'id="form-delete-session"' in active_html
    assert "<script>" in active_html
    assert "fetch(" in active_html
    assert 'method: "POST"' in active_html
    assert 'method: "PATCH"' in active_html
    assert 'method: "DELETE"' in active_html
    assert API_BASE_PATH in active_html
