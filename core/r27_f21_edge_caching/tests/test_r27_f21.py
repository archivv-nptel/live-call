"""Positive and negative regression tests for R27-F21 Edge Caching."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f21_edge_caching import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_edge_caching_app,
)

_AUTH_SECRET = "test-f21-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f21-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_edge_caching_app(
        db_path=tmp_path / "r27_f21.sqlite3",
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


def test_f21_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_edge_caching_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f21_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/policies").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f21_crud_coalesce_degraded_bypass_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/policies",
        headers={**ed_a, "Idempotency-Key": "idem-f21-1"},
        json={
            "policy_name": "voice-edge-v1",
            "ttl_seconds": 120,
            "baseline_p95_ms": 200.0,
            "target_reduction_pct": 40.0,
            "singleflight_enabled": True,
        },
    )
    assert r1.status_code == 201
    policy_id = r1.json()["item"]["id"]

    # Idempotent replay returns same policy ID
    r1_dup = client.post(
        f"{API_BASE_PATH}/policies",
        headers={**ed_a, "Idempotency-Key": "idem-f21-1"},
        json={"policy_name": "voice-edge-v1"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == policy_id

    # Cross-tenant isolation (404)
    assert (
        client.get(f"{API_BASE_PATH}/policies/{policy_id}", headers=ed_b).status_code
        == 404
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/policies/{policy_id}/coalesce",
            headers=ed_b,
            json={"cache_key": "k1", "payload": {"a": 1}, "observed_p95_ms": 80.0},
        ).status_code
        == 404
    )

    # Cache miss -> stores entry with SHA-256 digest and latency reduction %
    sample_payload = {"greeting": "welcome"}
    expected_sha = hashlib.sha256(
        json.dumps(sample_payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()
    miss = client.post(
        f"{API_BASE_PATH}/policies/{policy_id}/coalesce",
        headers=ed_a,
        json={
            "cache_key": "greeting:en-US",
            "payload": sample_payload,
            "observed_p95_ms": 100.0,
        },
    )
    assert miss.status_code == 201
    miss_entry = miss.json()["entry"]
    assert miss_entry["hit"] is False
    assert miss_entry["cache_status"] == "miss"
    assert miss_entry["hit_count"] == 0
    assert miss_entry["payload_sha256"] == expected_sha
    assert miss_entry["latency_reduction_pct"] == 50.0

    # Cache hit -> increments hit_count and recomputes latency reduction vs baseline
    hit = client.post(
        f"{API_BASE_PATH}/policies/{policy_id}/coalesce",
        headers=ed_a,
        json={
            "cache_key": "greeting:en-US",
            "payload": {"ignored": True},
            "observed_p95_ms": 50.0,
        },
    )
    assert hit.status_code == 200
    hit_entry = hit.json()["entry"]
    assert hit_entry["hit"] is True
    assert hit_entry["cache_status"] == "hit"
    assert hit_entry["hit_count"] == 1
    assert hit_entry["payload"] == sample_payload
    assert hit_entry["latency_reduction_pct"] == 75.0

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/policies/{policy_id}",
            headers=ed_a,
            json={"expected_version": 99, "ttl_seconds": 30},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/policies/{policy_id}",
        headers=ed_a,
        json={"expected_version": 1, "ttl_seconds": 90},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["ttl_seconds"] == 90

    # Per-tenant degraded mode isolation & clean cache bypass
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_a).json()["degraded_mode"]
        is True
    )
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )
    bypass = client.post(
        f"{API_BASE_PATH}/policies/{policy_id}/coalesce",
        headers=ed_a,
        json={
            "cache_key": "greeting:en-US",
            "payload": sample_payload,
            "observed_p95_ms": 210.0,
        },
    )
    assert bypass.status_code == 200
    assert bypass.json()["entry"]["hit"] is False
    assert bypass.json()["entry"]["cache_status"] == "bypass_degraded"
    assert bypass.json()["entry"]["degraded_mode"] is True

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/policies/{policy_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/policies/{policy_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/policies/{policy_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/policies/{policy_id}/coalesce",
            headers=ed_a,
            json={"cache_key": "greeting:en-US", "payload": sample_payload},
        ).status_code
        == 404
    )


def test_f21_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
