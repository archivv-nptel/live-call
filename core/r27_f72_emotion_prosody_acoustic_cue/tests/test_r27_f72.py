"""Regression tests for R27-F72 Real-Time Emotion & Prosody Acoustic Cue."""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f72_emotion_prosody_acoustic_cue import (
    API_BASE_PATH,
    UI_BASE_PATH,
    ProsodyAcousticCueRepository,
    create_f72_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, bytes, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32)
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f72.sqlite3"
    app = create_f72_app(db_path=db_path, auth_guard=guard, seal_secret=seal_secret)
    return TestClient(app), auth_repo, seal_secret.encode("utf-8"), db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f72_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f72_crud_privacy_guardrail_degraded_and_isolation(tmp_path: Path) -> None:
    client, auth_repo, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(auth_repo, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(auth_repo, "tenant-b", RoleTier.ADMIN)

    # Unauthenticated rejected
    assert client.get(f"{API_BASE_PATH}/sessions").status_code == 401

    # Cultural variance guardrail: advisory_only=False rejected (400)
    rejected = client.post(
        f"{API_BASE_PATH}/sessions",
        json={"name": "Hard Gate Attempt", "advisory_only": False},
        headers=admin_a,
    )
    assert rejected.status_code == 400
    assert rejected.json()["code"] == "ADVISORY_SOFT_CUE_REQUIRED"
    assert rejected.headers.get("cache-control") == "no-store"

    # Minimal {"name": "..."} payload succeeds with defaults
    minimal = client.post(
        f"{API_BASE_PATH}/sessions",
        json={"name": "Default Prosody Session"},
        headers=admin_a,
    )
    assert minimal.status_code == 201
    minimal_item = minimal.json()["item"]
    assert minimal_item["call_session_id"] == "call-default"
    assert minimal_item["pitch_hz"] == 185.0
    assert minimal_item["energy_dbfs"] == -18.0
    assert minimal_item["speaking_rate_wpm"] == 145
    assert minimal_item["signal_latency_ms"] == 32.5
    assert minimal_item["advisory_only"] is True
    assert minimal_item["tone_hint"] == "neutral_steady"
    assert minimal_item["sla_breached"] is False

    # Ephemeral RAM privacy invariant + Idempotency-Key + high-energy de-escalation cue
    raw_audio = "pcm16_sensitive_voice_frame_sample_0123456789abcdef"
    created = client.post(
        f"{API_BASE_PATH}/sessions",
        json={
            "name": "Escalation Monitor",
            "call_session_id": "call-live-99",
            "pitch_hz": 270.0,
            "energy_dbfs": -8.5,
            "speaking_rate_wpm": 182,
            "signal_latency_ms": 41.2,
            "raw_audio_sample": raw_audio,
        },
        headers={**admin_a, "Idempotency-Key": "idem-f72-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    item = created.json()["item"]
    session_id = item["id"]

    expected_digest = hashlib.sha256(raw_audio.encode("utf-8")).hexdigest()
    assert item["ephemeral_frame_digest"] == expected_digest
    assert item["tone_hint"] == "deescalate_calm_empathy"
    assert item["sla_breached"] is False
    assert "raw_audio_sample" not in item
    assert raw_audio not in created.text

    with sqlite3.connect(db_path) as conn:
        raw_dump = "\n".join(str(r) for r in conn.iterdump())
    assert raw_audio not in raw_dump

    # Idempotent replay returns same session
    replay = client.post(
        f"{API_BASE_PATH}/sessions",
        json={"name": "Escalation Monitor", "raw_audio_sample": raw_audio},
        headers={**admin_a, "Idempotency-Key": "idem-f72-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == session_id

    # Cross-tenant isolation
    assert (
        client.get(
            f"{API_BASE_PATH}/sessions/{session_id}", headers=admin_b
        ).status_code
        == 404
    )

    # Cue event with SLA breach (>= 80.0ms) and fast speech classification
    cue_slow = client.post(
        f"{API_BASE_PATH}/sessions/{session_id}/cues",
        json={
            "pitch_hz": 215.0,
            "energy_dbfs": -15.0,
            "speaking_rate_wpm": 190,
            "signal_latency_ms": 80.0,
            "raw_audio_sample": "second_ephemeral_audio_chunk_xyz",
        },
        headers=admin_a,
    )
    assert cue_slow.status_code == 201
    assert cue_slow.json()["tone_hint"] == "reassure_slow_pace"
    assert cue_slow.json()["sla_breached"] is True
    assert cue_slow.json()["degraded_mode"] is False
    assert "second_ephemeral_audio_chunk_xyz" not in cue_slow.text

    # Cue event rejecting advisory_only=False
    cue_bad = client.post(
        f"{API_BASE_PATH}/sessions/{session_id}/cues",
        json={"advisory_only": False},
        headers=admin_a,
    )
    assert cue_bad.status_code == 400
    assert cue_bad.json()["code"] == "ADVISORY_SOFT_CUE_REQUIRED"

    # Enable degraded mode -> persists across restart & switches to neutral_advisory_passthrough
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
        ).status_code
        == 200
    )
    restarted = ProsodyAcousticCueRepository(db_path, seal_secret)
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    cue_degraded = client.post(
        f"{API_BASE_PATH}/sessions/{session_id}/cues",
        json={"pitch_hz": 280.0, "energy_dbfs": -6.0, "speaking_rate_wpm": 195},
        headers=admin_a,
    )
    assert cue_degraded.status_code == 201
    assert cue_degraded.json()["degraded_mode"] is True
    assert cue_degraded.json()["effective_mode"] == "neutral_advisory_passthrough"
    assert cue_degraded.json()["tone_hint"] == "neutral_steady"

    # Optimistic locking PATCH & stale 409
    current = client.get(
        f"{API_BASE_PATH}/sessions/{session_id}", headers=admin_a
    ).json()["item"]
    patched = client.patch(
        f"{API_BASE_PATH}/sessions/{session_id}",
        json={
            "expected_version": current["version"],
            "name": "Updated Escalation Monitor",
            "status": "paused",
        },
        headers=admin_a,
    )
    assert patched.status_code == 200
    assert patched.json()["item"]["name"] == "Updated Escalation Monitor"
    stale = client.patch(
        f"{API_BASE_PATH}/sessions/{session_id}",
        json={"expected_version": current["version"], "name": "Stale Write"},
        headers=admin_a,
    )
    assert stale.status_code == 409

    # PATCH advisory_only=False rejected (400)
    patch_bad = client.patch(
        f"{API_BASE_PATH}/sessions/{session_id}",
        json={
            "expected_version": patched.json()["item"]["version"],
            "advisory_only": False,
        },
        headers=admin_a,
    )
    assert patch_bad.status_code == 400
    assert patch_bad.json()["code"] == "ADVISORY_SOFT_CUE_REQUIRED"

    # Pagination, health, degraded GET, UI, SSE, ledger & ledger/verify
    listing = client.get(f"{API_BASE_PATH}/sessions?limit=1&offset=0", headers=admin_a)
    assert listing.status_code == 200
    assert listing.headers.get("cache-control") == "no-store"
    assert len(listing.json()["items"]) == 1
    assert listing.json()["degraded_mode"] is True
    assert listing.json()["effective_mode"] == "neutral_advisory_passthrough"

    health = client.get(f"{API_BASE_PATH}/health", headers=admin_a)
    assert health.status_code == 200
    assert health.json()["degraded_mode"] is True
    assert health.json()["effective_mode"] == "neutral_advisory_passthrough"

    degraded_get = client.get(f"{API_BASE_PATH}/degraded-mode", headers=admin_a)
    assert degraded_get.status_code == 200
    assert degraded_get.json()["degraded_mode"] is True

    ui = client.get(UI_BASE_PATH, headers=admin_a)
    assert ui.status_code == 200
    assert "PATCH" in ui.text and "DELETE" in ui.text

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=admin_a)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")

    ledger_before = client.get(f"{API_BASE_PATH}/ledger", headers=admin_a)
    assert ledger_before.status_code == 200
    count_before = len(ledger_before.json()["entries"])
    assert count_before >= 4

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=admin_a)
    assert verify.status_code == 200
    assert verify.json()["verified"] is True

    # Delete cascades cue_events while preserving ledger
    assert (
        client.delete(
            f"{API_BASE_PATH}/sessions/{session_id}", headers=admin_a
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/sessions/{session_id}", headers=admin_a
        ).status_code
        == 404
    )
    with sqlite3.connect(db_path) as conn:
        remaining_cues = conn.execute(
            "SELECT COUNT(*) FROM f72_cue_events WHERE session_id = ?",
            (session_id,),
        ).fetchone()[0]
    assert remaining_cues == 0

    ledger_after = client.get(f"{API_BASE_PATH}/ledger", headers=admin_a)
    assert ledger_after.status_code == 200
    assert len(ledger_after.json()["entries"]) == count_before + 1


def test_f72_match_enthusiastic_and_role_enforcement(tmp_path: Path) -> None:
    client, auth_repo, _seal_secret, _db_path = _setup(tmp_path)
    viewer = _headers(auth_repo, "tenant-role", RoleTier.VIEWER)
    editor = _headers(auth_repo, "tenant-role", RoleTier.EDITOR)

    assert (
        client.post(
            f"{API_BASE_PATH}/sessions",
            json={"name": "Viewer Attempt"},
            headers=viewer,
        ).status_code
        == 403
    )

    created = client.post(
        f"{API_BASE_PATH}/sessions",
        json={
            "name": "Warm Greeting",
            "pitch_hz": 205.0,
            "energy_dbfs": -14.0,
            "speaking_rate_wpm": 152,
            "signal_latency_ms": 28.0,
        },
        headers=editor,
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["tone_hint"] == "match_enthusiastic"
    assert item["sla_breached"] is False

    # Editor cannot delete (requires ADMIN)
    assert (
        client.delete(
            f"{API_BASE_PATH}/sessions/{item['id']}", headers=editor
        ).status_code
        == 403
    )
