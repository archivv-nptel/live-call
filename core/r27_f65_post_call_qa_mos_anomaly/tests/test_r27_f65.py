"""Regression tests for R27-F65 Automated Post-Call QA & MOS Anomaly."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f65_post_call_qa_mos_anomaly import (
    API_BASE_PATH,
    UI_BASE_PATH,
    PostCallQaRepository,
    create_post_call_qa_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, bytes, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32).encode()
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f65.sqlite3"
    app = create_post_call_qa_app(
        db_path=db_path, auth_guard=guard, seal_secret=seal_secret
    )
    return TestClient(app), auth_repo, seal_secret, db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f65_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f65_crud_anomalies_privacy_degraded_and_isolation(tmp_path: Path) -> None:
    client, guard, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(guard, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(guard, "tenant-b", RoleTier.ADMIN)

    assert client.get(f"{API_BASE_PATH}/monitors").status_code == 401

    created = client.post(
        f"{API_BASE_PATH}/monitors",
        json={
            "monitor_name": "edge-mos-watch",
            "min_mos_threshold": 3.4,
            "max_jitter_ms": 35.0,
            "alert_channel": "r07_telemetry",
        },
        headers={**admin_a, "Idempotency-Key": "idem-f65-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    monitor_id = created.json()["item"]["id"]

    # Idempotency replay
    replay = client.post(
        f"{API_BASE_PATH}/monitors",
        json={
            "monitor_name": "edge-mos-watch",
            "min_mos_threshold": 3.4,
            "max_jitter_ms": 35.0,
            "alert_channel": "r07_telemetry",
        },
        headers={**admin_a, "Idempotency-Key": "idem-f65-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == monitor_id

    # Cross-tenant isolation
    assert (
        client.get(
            f"{API_BASE_PATH}/monitors/{monitor_id}", headers=admin_b
        ).status_code
        == 404
    )

    # Zero audio retention privacy invariant
    forbidden = client.post(
        f"{API_BASE_PATH}/monitors/{monitor_id}/evaluate",
        json={
            "call_id": "call-priv",
            "mos_score": 4.2,
            "jitter_ms": 10.0,
            "rx_packets": 100,
            "tx_packets": 100,
            "audio_retained": True,
        },
        headers=admin_a,
    )
    assert forbidden.status_code == 403
    assert forbidden.json()["code"] == "AUDIO_RETENTION_FORBIDDEN"

    # Healthy call
    healthy = client.post(
        f"{API_BASE_PATH}/monitors/{monitor_id}/evaluate",
        json={
            "call_id": "call-ok",
            "mos_score": 4.3,
            "jitter_ms": 12.0,
            "rx_packets": 900,
            "tx_packets": 880,
            "silence_ratio": 0.1,
            "vad_energy_active": True,
            "audio_retained": False,
        },
        headers=admin_a,
    )
    assert healthy.status_code == 200
    assert healthy.json()["alert_triggered"] is False
    assert healthy.json()["anomalies"] == []

    # Anomaly detection: one-way audio + low MOS + jitter spike + silence anomaly
    bad = client.post(
        f"{API_BASE_PATH}/monitors/{monitor_id}/evaluate",
        json={
            "call_id": "call-bad",
            "mos_score": 2.1,
            "jitter_ms": 75.0,
            "rx_packets": 0,
            "tx_packets": 500,
            "silence_ratio": 0.92,
            "vad_energy_active": True,
            "audio_retained": False,
        },
        headers=admin_a,
    )
    assert bad.status_code == 200
    assert bad.json()["alert_triggered"] is True
    assert set(bad.json()["anomalies"]) == {
        "one_way_audio",
        "mos_below_threshold",
        "jitter_spike",
        "silence_anomaly",
    }

    # Degraded mode persists across repo restart
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
        ).status_code
        == 200
    )
    restarted = PostCallQaRepository(db_path, seal_secret)
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    deg_eval = client.post(
        f"{API_BASE_PATH}/monitors/{monitor_id}/evaluate",
        json={
            "call_id": "call-deg",
            "mos_score": 4.0,
            "jitter_ms": 15.0,
            "rx_packets": 200,
            "tx_packets": 200,
            "audio_retained": False,
        },
        headers=admin_a,
    )
    assert deg_eval.status_code == 200
    assert deg_eval.json()["qa_mode"] == "metrics_only_no_llm_qa"

    # Optimistic locking PATCH & stale 409
    current = client.get(
        f"{API_BASE_PATH}/monitors/{monitor_id}", headers=admin_a
    ).json()["item"]
    patched = client.patch(
        f"{API_BASE_PATH}/monitors/{monitor_id}",
        json={"expected_version": current["version"], "min_mos_threshold": 3.8},
        headers=admin_a,
    )
    assert patched.status_code == 200
    stale = client.patch(
        f"{API_BASE_PATH}/monitors/{monitor_id}",
        json={"expected_version": current["version"], "min_mos_threshold": 3.9},
        headers=admin_a,
    )
    assert stale.status_code == 409

    # UI, SSE, ledger verify
    ui = client.get(UI_BASE_PATH, headers=admin_a)
    assert ui.status_code == 200
    assert "PATCH" in ui.text and "DELETE" in ui.text

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=admin_a)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=admin_a)
    assert verify.status_code == 200

    # Delete without resurrection
    assert (
        client.delete(
            f"{API_BASE_PATH}/monitors/{monitor_id}", headers=admin_a
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/monitors/{monitor_id}", headers=admin_a
        ).status_code
        == 404
    )
