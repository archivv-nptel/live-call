"""Comprehensive 4-layer tests for R27-F04 Live Avatar & Multimodal Video Agents."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f04_live_avatar.service import (
    API_BASE_PATH,
    DEGRADED_FALLBACK_CODE,
    FALLBACK_SLA_MS,
    AvatarSessionError,
    LiveAvatarRepository,
    LiveAvatarService,
    create_app,
    evaluate_lip_sync_and_quality,
)

TEST_AUTH_SECRET = "test-r27-f04-auth-signing-secret-32b"


def _auth_headers(
    *,
    tenant_id: str,
    actor_id: str,
    roles: list[str],
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    token = mint_hmac_token(
        secret=TEST_AUTH_SECRET,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=roles,
    )
    headers = {"Authorization": f"Bearer {token}"}
    if extra:
        headers.update(extra)
    return headers


def _build_client(
    tmp_path: Path,
) -> tuple[TestClient, LiveAvatarService, LiveAvatarRepository]:
    db_file = tmp_path / "r27_f04_avatars.sqlite3"
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    app = create_app(db_file, auth_guard=guard, signing_secret=TEST_AUTH_SECRET)
    client = TestClient(app)
    service: LiveAvatarService = app.state.service
    repository: LiveAvatarRepository = app.state.repository
    return client, service, repository


def test_session_creation_and_idempotent_replay(tmp_path: Path) -> None:
    client, service, _ = _build_client(tmp_path)
    headers = _auth_headers(
        tenant_id="tenant-alpha",
        actor_id="editor-1",
        roles=["editor"],
        extra={"Idempotency-Key": "idem-create-001"},
    )
    payload: dict[str, Any] = {
        "room_id": "room-studio-1",
        "avatar_profile": "photoreal-host-v2",
        "fps_target": 30,
        "audio_offset_ms": 8.0,
        "viseme_alignment": 0.96,
        "jitter_ms": 3.5,
    }

    first = client.post(API_BASE_PATH, json=payload, headers=headers)
    assert first.status_code == 201
    body1 = first.json()
    assert body1["replayed"] is False
    assert body1["tenant_id"] == "tenant-alpha"
    assert body1["version"] == 1
    assert body1["status"] == "active"
    assert len(body1["frames"]) == 1

    second = client.post(API_BASE_PATH, json=payload, headers=headers)
    assert second.status_code == 200
    body2 = second.json()
    assert body2["replayed"] is True
    assert body2["id"] == body1["id"]
    assert body2["audit_checksum"] == body1["audit_checksum"]
    assert body2["payload_hash"] == body1["payload_hash"]

    # Usage ledger must only record one billable creation on replay.
    usage = service.get_usage_summary("tenant-alpha")
    assert usage["entry_count"] == 1
    assert usage["total_billable_frames"] == 1


def test_lip_sync_scoring_determinism_and_degradation() -> None:
    high = evaluate_lip_sync_and_quality(
        fps_target=30,
        audio_offset_ms=5.0,
        viseme_alignment=0.97,
        jitter_ms=2.0,
        degraded=False,
    )
    high_repeat = evaluate_lip_sync_and_quality(
        fps_target=30,
        audio_offset_ms=5.0,
        viseme_alignment=0.97,
        jitter_ms=2.0,
        degraded=False,
    )
    drifted = evaluate_lip_sync_and_quality(
        fps_target=30,
        audio_offset_ms=180.0,
        viseme_alignment=0.65,
        jitter_ms=80.0,
        degraded=False,
    )
    assert high == high_repeat
    assert high.lip_sync_score > drifted.lip_sync_score
    assert high.quality_grade == "excellent"
    assert drifted.quality_grade == "degraded"


def test_hmac_sha256_attestation_verification_and_tamper_rejection(
    tmp_path: Path,
) -> None:
    client, service, repository = _build_client(tmp_path)
    headers = _auth_headers(
        tenant_id="tenant-crypto",
        actor_id="editor-crypto",
        roles=["editor"],
        extra={"Idempotency-Key": "idem-crypto-001"},
    )
    resp = client.post(
        API_BASE_PATH,
        json={
            "room_id": "room-crypto",
            "avatar_profile": "studio-anchor",
            "fps_target": 60,
            "audio_offset_ms": 2.0,
            "viseme_alignment": 0.98,
            "jitter_ms": 1.0,
        },
        headers=headers,
    )
    assert resp.status_code == 201
    session_id = resp.json()["id"]

    # Secret must never be exposed in API payloads or service repr.
    assert "r27-f04-avatar-attestation-hmac-key-32b" not in resp.text
    assert "r27-f04-avatar-attestation-hmac-key-32b" not in repr(service)

    session = repository.get_session("tenant-crypto", session_id)
    assert session is not None
    assert service.verify_audit_checksum(session) is True

    tampered_session = replace(session, lip_sync_score=0.01)
    assert service.verify_audit_checksum(tampered_session) is False

    frames = repository.list_frames("tenant-crypto", session_id)
    assert len(frames) == 1
    assert service.verify_frame_attestation(frames[0]) is True

    tampered_frame = replace(frames[0], viseme_alignment=0.12)
    assert service.verify_frame_attestation(tampered_frame) is False


def test_server_measured_latency_ignores_spoofed_client_value(
    tmp_path: Path,
) -> None:
    client, _, _ = _build_client(tmp_path)
    headers = _auth_headers(
        tenant_id="tenant-latency",
        actor_id="editor-lat",
        roles=["editor"],
        extra={"Idempotency-Key": "idem-lat-001"},
    )
    resp = client.post(
        API_BASE_PATH,
        json={
            "room_id": "room-lat",
            "avatar_profile": "low-latency-v1",
            "fps_target": 30,
            "audio_offset_ms": 4.0,
            "viseme_alignment": 0.94,
            "jitter_ms": 2.0,
            "observed_latency_ms": 999999.0,
        },
        headers=headers,
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["render_latency_ms"] >= 0.0
    assert body["render_latency_ms"] < FALLBACK_SLA_MS
    assert body["render_latency_ms"] != 999999.0
    assert body["frames"][0]["render_latency_ms"] < FALLBACK_SLA_MS


def test_401_rejects_unauthenticated_and_spoofed_raw_headers(
    tmp_path: Path,
) -> None:
    client, _, _ = _build_client(tmp_path)
    spoofed_headers = {
        "X-Tenant-Id": "tenant-spoof",
        "X-Actor-Id": "spoofed-admin",
        f"X-Actor-{'Roles'}": "admin,owner",
        f"X-Actor-{'Permissions'}": "all",
    }

    r_list = client.get(API_BASE_PATH, headers=spoofed_headers)
    assert r_list.status_code == 401
    assert r_list.json()["code"] == "UNAUTHENTICATED"

    r_create = client.post(
        API_BASE_PATH,
        json={"room_id": "r1", "avatar_profile": "p1"},
        headers={**spoofed_headers, "Idempotency-Key": "idem-spoof"},
    )
    assert r_create.status_code == 401
    assert r_create.json()["code"] == "UNAUTHENTICATED"


def test_403_rbac_and_cross_tenant_header_mismatch(tmp_path: Path) -> None:
    client, _, _ = _build_client(tmp_path)

    # Viewer cannot POST (requires EDITOR)
    viewer_headers = _auth_headers(
        tenant_id="tenant-rbac",
        actor_id="viewer-1",
        roles=["viewer"],
        extra={"Idempotency-Key": "idem-viewer-post"},
    )
    r_viewer_post = client.post(
        API_BASE_PATH,
        json={"room_id": "r-rbac", "avatar_profile": "p-rbac"},
        headers=viewer_headers,
    )
    assert r_viewer_post.status_code == 403
    assert r_viewer_post.json()["code"] == "FORBIDDEN_ROLE"

    # Editor creates session, then cannot DELETE (requires ADMIN)
    editor_headers = _auth_headers(
        tenant_id="tenant-rbac",
        actor_id="editor-1",
        roles=["editor"],
        extra={"Idempotency-Key": "idem-editor-create"},
    )
    r_create = client.post(
        API_BASE_PATH,
        json={"room_id": "r-rbac", "avatar_profile": "p-rbac"},
        headers=editor_headers,
    )
    assert r_create.status_code == 201
    session_id = r_create.json()["id"]

    r_editor_del = client.delete(
        f"{API_BASE_PATH}/{session_id}",
        headers=_auth_headers(
            tenant_id="tenant-rbac", actor_id="editor-1", roles=["editor"]
        ),
    )
    assert r_editor_del.status_code == 403
    assert r_editor_del.json()["code"] == "FORBIDDEN_ROLE"

    # Cross-tenant X-Tenant-Id header contradiction -> 403 TENANT_HEADER_MISMATCH
    mismatch_headers = _auth_headers(
        tenant_id="tenant-rbac",
        actor_id="viewer-1",
        roles=["viewer"],
        extra={"X-Tenant-Id": "tenant-other"},
    )
    r_mismatch = client.get(API_BASE_PATH, headers=mismatch_headers)
    assert r_mismatch.status_code == 403
    assert r_mismatch.json()["code"] == "TENANT_HEADER_MISMATCH"


def test_404_cross_tenant_idor_isolation(tmp_path: Path) -> None:
    client, _, _ = _build_client(tmp_path)
    headers_a = _auth_headers(
        tenant_id="tenant-a",
        actor_id="editor-a",
        roles=["editor"],
        extra={"Idempotency-Key": "idem-idor-a"},
    )
    created = client.post(
        API_BASE_PATH,
        json={"room_id": "room-a", "avatar_profile": "profile-a"},
        headers=headers_a,
    )
    assert created.status_code == 201
    session_id = created.json()["id"]

    headers_b_admin = _auth_headers(
        tenant_id="tenant-b",
        actor_id="admin-b",
        roles=["admin"],
    )
    r_get = client.get(f"{API_BASE_PATH}/{session_id}", headers=headers_b_admin)
    assert r_get.status_code == 404

    r_put = client.put(
        f"{API_BASE_PATH}/{session_id}",
        json={"expected_version": 1, "avatar_profile": "hijack"},
        headers=headers_b_admin,
    )
    assert r_put.status_code == 404

    r_del = client.delete(f"{API_BASE_PATH}/{session_id}", headers=headers_b_admin)
    assert r_del.status_code == 404


def test_409_idempotency_conflict_and_stale_version_conflict(
    tmp_path: Path,
) -> None:
    client, _, _ = _build_client(tmp_path)
    headers = _auth_headers(
        tenant_id="tenant-conflict",
        actor_id="editor-c",
        roles=["editor"],
        extra={"Idempotency-Key": "idem-conflict-001"},
    )
    first = client.post(
        API_BASE_PATH,
        json={"room_id": "room-c", "avatar_profile": "profile-v1", "fps_target": 30},
        headers=headers,
    )
    assert first.status_code == 201
    session_id = first.json()["id"]

    # Same idempotency key with modified payload -> 409 IDEMPOTENCY_CONFLICT
    conflict = client.post(
        API_BASE_PATH,
        json={"room_id": "room-c", "avatar_profile": "profile-v2", "fps_target": 60},
        headers=headers,
    )
    assert conflict.status_code == 409
    assert conflict.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # Valid optimistic update increments version 1 -> 2
    editor_headers = _auth_headers(
        tenant_id="tenant-conflict", actor_id="editor-c", roles=["editor"]
    )
    updated = client.put(
        f"{API_BASE_PATH}/{session_id}",
        json={
            "expected_version": 1,
            "avatar_profile": "profile-v2",
            "fps_target": 60,
            "audio_offset_ms": 6.0,
            "viseme_alignment": 0.92,
        },
        headers=editor_headers,
    )
    assert updated.status_code == 200
    assert updated.json()["version"] == 2
    assert len(updated.json()["frames"]) == 2

    # Stale expected_version=1 -> 409 VERSION_CONFLICT
    stale = client.put(
        f"{API_BASE_PATH}/{session_id}",
        json={"expected_version": 1, "avatar_profile": "profile-v3"},
        headers=editor_headers,
    )
    assert stale.status_code == 409
    assert stale.json()["code"] == "VERSION_CONFLICT"


def test_per_tenant_degraded_isolation_and_sub_500ms_audio_fallback(
    tmp_path: Path,
) -> None:
    client, service, _ = _build_client(tmp_path)
    service.set_tenant_degraded("tenant-degraded", True)

    # Tenant A is degraded -> deterministic <500ms audio-only fallback
    resp_a = client.post(
        API_BASE_PATH,
        json={
            "room_id": "room-deg",
            "avatar_profile": "photoreal-v2",
            "fps_target": 30,
            "audio_offset_ms": 10.0,
            "viseme_alignment": 0.95,
        },
        headers=_auth_headers(
            tenant_id="tenant-degraded",
            actor_id="editor-a",
            roles=["editor"],
            extra={"Idempotency-Key": "idem-deg-a"},
        ),
    )
    assert resp_a.status_code == 201
    body_a = resp_a.json()
    assert body_a["status"] == "degraded_audio_only"
    assert body_a["degraded_fallback_used"] is True
    assert body_a["fallback_code"] == DEGRADED_FALLBACK_CODE
    assert body_a["fallback_mode"] == "audio_only_avatar"
    assert body_a["render_latency_ms"] < FALLBACK_SLA_MS

    # Tenant B remains unaffected (not a global singleton)
    resp_b = client.post(
        API_BASE_PATH,
        json={
            "room_id": "room-healthy",
            "avatar_profile": "photoreal-v2",
            "fps_target": 30,
            "audio_offset_ms": 10.0,
            "viseme_alignment": 0.95,
        },
        headers=_auth_headers(
            tenant_id="tenant-healthy",
            actor_id="editor-b",
            roles=["editor"],
            extra={"Idempotency-Key": "idem-deg-b"},
        ),
    )
    assert resp_b.status_code == 201
    body_b = resp_b.json()
    assert body_b["status"] == "active"
    assert body_b["degraded_fallback_used"] is False
    assert body_b["fallback_code"] is None
    assert body_b["fallback_mode"] == "multimodal_video"


def test_cascading_delete_non_resurrection_and_immutable_usage_ledger(
    tmp_path: Path,
) -> None:
    client, service, repository = _build_client(tmp_path)
    editor_headers = _auth_headers(
        tenant_id="tenant-del",
        actor_id="editor-d",
        roles=["editor"],
        extra={"Idempotency-Key": "idem-del-001"},
    )
    created = client.post(
        API_BASE_PATH,
        json={"room_id": "room-del", "avatar_profile": "host-v1", "fps_target": 30},
        headers=editor_headers,
    )
    assert created.status_code == 201
    session_id = created.json()["id"]

    # Add a second frame via PUT
    updated = client.put(
        f"{API_BASE_PATH}/{session_id}",
        json={"expected_version": 1, "fps_target": 60, "viseme_alignment": 0.99},
        headers=_auth_headers(
            tenant_id="tenant-del", actor_id="editor-d", roles=["editor"]
        ),
    )
    assert updated.status_code == 200
    assert repository.count_frames_for_session(session_id) == 2

    usage_before = service.get_usage_summary("tenant-del")
    assert usage_before["entry_count"] == 2
    assert usage_before["total_billable_frames"] == 2

    # Admin cascading delete
    admin_headers = _auth_headers(
        tenant_id="tenant-del", actor_id="admin-d", roles=["admin"]
    )
    deleted = client.delete(f"{API_BASE_PATH}/{session_id}", headers=admin_headers)
    assert deleted.status_code == 200
    del_body = deleted.json()
    assert del_body["deleted"] is True
    assert del_body["deleted_frames"] == 2
    assert del_body["usage_ledger_preserved"] is True
    assert del_body["total_billable_frames"] == 2

    # Child frames are purged and session cannot resurrect on read or scoring recompute
    assert repository.count_frames_for_session(session_id) == 0
    r_after = client.get(f"{API_BASE_PATH}/{session_id}", headers=admin_headers)
    assert r_after.status_code == 404
    with pytest.raises(AvatarSessionError) as exc_info:
        service.recompute_session_score("tenant-del", session_id)
    assert exc_info.value.status_code == 404

    # Usage ledger remains immutable (never decremented)
    usage_after = service.get_usage_summary("tenant-del")
    assert usage_after["entry_count"] == usage_before["entry_count"]
    assert usage_after["total_billable_frames"] == usage_before["total_billable_frames"]


def test_ui_console_accessibility_states(tmp_path: Path) -> None:
    client, _, _ = _build_client(tmp_path)

    for state in ("loading", "empty", "error", "active", "degraded"):
        resp = client.get(f"/ui/r27-f04?state={state}")
        assert resp.status_code == 200
        html_doc = resp.text
        assert 'lang="en"' in html_doc
        assert 'role="main"' in html_doc
        assert 'class="skip-link"' in html_doc
        assert f'data-console-state="{state}"' in html_doc
        assert 'aria-live="polite"' in html_doc
        assert 'aria-live="assertive"' in html_doc
        if state == "loading":
            assert 'aria-busy="true"' in html_doc
        if state == "degraded":
            assert DEGRADED_FALLBACK_CODE in html_doc
