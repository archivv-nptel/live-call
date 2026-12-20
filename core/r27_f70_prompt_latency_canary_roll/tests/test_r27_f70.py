"""Regression tests for R27-F70 Voice-Agent Prompt & Latency Canary Roll."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f70_prompt_latency_canary_roll import (
    API_BASE_PATH,
    UI_BASE_PATH,
    CanaryRolloutRepository,
    create_canary_rollout_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, bytes, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32).encode()
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f70.sqlite3"
    app = create_canary_rollout_app(
        db_path=db_path, auth_guard=guard, seal_secret=seal_secret
    )
    return TestClient(app), auth_repo, seal_secret, db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f70_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f70_crud_min_window_auto_rollback_degraded_and_isolation(
    tmp_path: Path,
) -> None:
    client, auth_repo, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(auth_repo, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(auth_repo, "tenant-b", RoleTier.ADMIN)

    assert client.get(f"{API_BASE_PATH}/rollouts").status_code == 401

    created = client.post(
        f"{API_BASE_PATH}/rollouts",
        json={
            "rollout_name": "prompt-v5",
            "prompt_version": "v5.0.1",
            "traffic_percent": 5,
            "min_eval_calls": 50,
            "min_mos_threshold": 3.7,
            "max_p95_latency_ms": 300.0,
        },
        headers={**admin_a, "Idempotency-Key": "idem-f70-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    rollout_id = created.json()["item"]["id"]

    replay = client.post(
        f"{API_BASE_PATH}/rollouts",
        json={
            "rollout_name": "prompt-v5",
            "prompt_version": "v5.0.1",
            "traffic_percent": 5,
            "min_eval_calls": 50,
            "min_mos_threshold": 3.7,
            "max_p95_latency_ms": 300.0,
        },
        headers={**admin_a, "Idempotency-Key": "idem-f70-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == rollout_id

    assert (
        client.get(
            f"{API_BASE_PATH}/rollouts/{rollout_id}", headers=admin_b
        ).status_code
        == 404
    )

    # Below 50-call eval window -> hold
    hold = client.post(
        f"{API_BASE_PATH}/rollouts/{rollout_id}/evaluate",
        json={
            "sample_calls": 20,
            "canary_mos": 2.5,
            "canary_p95_latency_ms": 500.0,
        },
        headers=admin_a,
    )
    assert hold.status_code == 200
    assert hold.json()["decision"] == "hold_insufficient_sample"
    assert hold.json()["rolled_back"] is False

    # Healthy >= 50 calls -> promote_eligible
    ok = client.post(
        f"{API_BASE_PATH}/rollouts/{rollout_id}/evaluate",
        json={
            "sample_calls": 65,
            "canary_mos": 4.2,
            "canary_p95_latency_ms": 220.0,
        },
        headers=admin_a,
    )
    assert ok.status_code == 200
    assert ok.json()["decision"] == "promote_eligible"
    assert ok.json()["rolled_back"] is False

    # MOS drop >= 50 calls -> auto_rollback to 0%
    rb = client.post(
        f"{API_BASE_PATH}/rollouts/{rollout_id}/evaluate",
        json={
            "sample_calls": 60,
            "canary_mos": 3.1,
            "canary_p95_latency_ms": 260.0,
        },
        headers=admin_a,
    )
    assert rb.status_code == 200
    assert rb.json()["decision"] == "auto_rollback"
    assert rb.json()["rolled_back"] is True
    assert rb.json()["effective_traffic_percent"] == 0

    after_rb = client.get(
        f"{API_BASE_PATH}/rollouts/{rollout_id}", headers=admin_a
    ).json()["item"]
    assert after_rb["status"] == "rolled_back"
    assert after_rb["traffic_percent"] == 0

    # Degraded mode persists across restart & freezes canary at 0%
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
        ).status_code
        == 200
    )
    restarted = CanaryRolloutRepository(db_path, seal_secret)
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    frozen = client.post(
        f"{API_BASE_PATH}/rollouts/{rollout_id}/evaluate",
        json={
            "sample_calls": 100,
            "canary_mos": 4.5,
            "canary_p95_latency_ms": 180.0,
        },
        headers=admin_a,
    )
    assert frozen.status_code == 200
    assert frozen.json()["decision"] == "frozen_degraded_zero_canary"

    # Optimistic locking PATCH & stale 409
    patched = client.patch(
        f"{API_BASE_PATH}/rollouts/{rollout_id}",
        json={"expected_version": after_rb["version"], "traffic_percent": 10},
        headers=admin_a,
    )
    assert patched.status_code == 200
    stale = client.patch(
        f"{API_BASE_PATH}/rollouts/{rollout_id}",
        json={"expected_version": after_rb["version"], "traffic_percent": 15},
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
    assert verify.json()["verified"] is True

    assert (
        client.delete(
            f"{API_BASE_PATH}/rollouts/{rollout_id}", headers=admin_a
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/rollouts/{rollout_id}", headers=admin_a
        ).status_code
        == 404
    )
