"""Positive and negative regression tests for R27-F17 Storage Partitioning & Backup."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f17_storage_partitioning import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    UI_BASE_PATH,
    create_storage_partitioning_app,
)

_AUTH_SECRET = "test-f17-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f17-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> tuple[TestClient, LiveCallAuthGuard]:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_storage_partitioning_app(
        db_path=tmp_path / "r27_f17.sqlite3",
        auth_guard=guard,
        seal_secret=_SEAL_SECRET,
    )
    return TestClient(app), guard


def _headers(_guard: LiveCallAuthGuard, tenant: str, tier: RoleTier) -> dict[str, str]:
    token = mint_hmac_token(
        secret=_AUTH_SECRET,
        actor_id=f"user-{tenant}",
        tenant_id=tenant,
        roles=[tier.value],
    )
    return {"Authorization": f"Bearer {token}"}


def test_f17_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_storage_partitioning_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f17_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/catalogs").status_code == 401
    assert client.get(f"{API_BASE_PATH}/ledger").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f17_crud_partition_routing_backup_verification_and_isolation(
    tmp_path: Path,
) -> None:
    client, guard = _make_client(tmp_path)
    ed_a = _headers(guard, "tenant-a", RoleTier.EDITOR)
    adm_a = _headers(guard, "tenant-a", RoleTier.ADMIN)
    ed_b = _headers(guard, "tenant-b", RoleTier.EDITOR)

    # Create catalog with idempotency
    r1 = client.post(
        f"{API_BASE_PATH}/catalogs",
        headers={**ed_a, "Idempotency-Key": "idem-f17-1"},
        json={
            "table_name": "call_transcripts",
            "hash_buckets": 16,
            "range_granularity": "monthly",
            "retention_days": 180,
            "object_store_bucket": "s3://sonora-call-backups",
        },
    )
    assert r1.status_code == 201
    assert r1.headers["cache-control"] == "no-store"
    cat_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/catalogs",
        headers={**ed_a, "Idempotency-Key": "idem-f17-1"},
        json={
            "table_name": "call_transcripts",
            "object_store_bucket": "s3://sonora-call-backups",
        },
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == cat_id

    # Cross-tenant isolation (404)
    assert (
        client.get(f"{API_BASE_PATH}/catalogs/{cat_id}", headers=ed_b).status_code
        == 404
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/catalogs/{cat_id}/backups", headers=ed_b
        ).status_code
        == 404
    )

    # Deterministic tenant-hash bucket + time-range partition key & verified checksum
    expected_bucket = (
        int.from_bytes(hashlib.sha256(b"tenant-a").digest()[:4], "big") % 16
    )
    payload_text = "pg_dump:call_transcripts:2026-12"
    payload_sha = hashlib.sha256(payload_text.encode("utf-8")).hexdigest()

    b1 = client.post(
        f"{API_BASE_PATH}/catalogs/{cat_id}/backups",
        headers=ed_a,
        json={
            "partition_date": "2026-12-19",
            "snapshot_payload": payload_text,
            "expected_sha256": payload_sha,
        },
    )
    assert b1.status_code == 201
    b1_body = b1.json()
    assert b1_body["hash_bucket"] == expected_bucket
    assert b1_body["partition_key"] == f"p_{expected_bucket}_202612"
    assert b1_body["backup"]["verified"] is True
    assert b1_body["backup"]["backup_status"] == "verified"
    assert b1_body["backup"]["snapshot_sha256"] == payload_sha

    # Mismatched checksum marks backup as failed / unverified
    bad_sha = "0" * 64
    b2 = client.post(
        f"{API_BASE_PATH}/catalogs/{cat_id}/backups",
        headers=ed_a,
        json={
            "partition_date": "2026-12-19",
            "snapshot_payload": payload_text,
            "expected_sha256": bad_sha,
        },
    )
    assert b2.status_code == 201
    assert b2.json()["backup"]["verified"] is False
    assert b2.json()["backup"]["backup_status"] == "failed"

    backups_list = client.get(
        f"{API_BASE_PATH}/catalogs/{cat_id}/backups", headers=ed_a
    )
    assert backups_list.status_code == 200
    assert len(backups_list.json()["items"]) == 2

    # Per-tenant degraded mode isolation
    deg = client.post(
        f"{API_BASE_PATH}/degraded-mode",
        headers=adm_a,
        json={"enabled": True},
    )
    assert deg.status_code == 200
    assert deg.json()["degraded_mode"] is True

    health_a = client.get(f"{API_BASE_PATH}/health", headers=ed_a)
    assert health_a.status_code == 200
    assert health_a.json()["degraded_mode"] is True

    health_b = client.get(f"{API_BASE_PATH}/health", headers=ed_b)
    assert health_b.status_code == 200
    assert health_b.json()["degraded_mode"] is False

    # Optimistic lock conflict (409) & valid update (200)
    bad_patch = client.patch(
        f"{API_BASE_PATH}/catalogs/{cat_id}",
        headers=ed_a,
        json={"expected_version": 99, "retention_days": 365},
    )
    assert bad_patch.status_code == 409

    ok_patch = client.patch(
        f"{API_BASE_PATH}/catalogs/{cat_id}",
        headers=ed_a,
        json={
            "expected_version": 1,
            "range_granularity": "daily",
            "retention_days": 365,
        },
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["range_granularity"] == "daily"

    # Cascading delete without resurrection (404)
    assert (
        client.delete(f"{API_BASE_PATH}/catalogs/{cat_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/catalogs/{cat_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/catalogs/{cat_id}/backups", headers=ed_a
        ).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/catalogs/{cat_id}", headers=ed_a).status_code
        == 404
    )


def test_f17_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
    client, guard = _make_client(tmp_path)
    ed = _headers(guard, "tenant-ui", RoleTier.EDITOR)

    sse = client.get(f"{API_BASE_PATH}/stream?max_events=2", headers=ed)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert '"specversion": "1.0"' in sse.text
    assert CLOUDEVENT_TYPE in sse.text

    ui = client.get(UI_BASE_PATH, headers=ed)
    assert ui.status_code == 200
    assert "<form" in ui.text
    assert "fetch(" in ui.text
    assert ui.headers["cache-control"] == "no-store"

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=ed)
    assert ledger.status_code == 200
    assert "items" in ledger.json()
