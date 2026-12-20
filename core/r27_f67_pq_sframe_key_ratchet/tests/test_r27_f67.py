"""Regression tests for R27-F67 R08 Post-Quantum SFrame Key Ratchet."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f67_pq_sframe_key_ratchet import (
    API_BASE_PATH,
    UI_BASE_PATH,
    PqSFrameRatchetRepository,
    create_f67_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, bytes, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32).encode()
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f67.sqlite3"
    app = create_f67_app(db_path=db_path, auth_guard=guard, seal_secret=seal_secret)
    return TestClient(app), auth_repo, seal_secret, db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f67_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def _pubkey_sha(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def test_f67_crud_ratchet_fallback_degraded_and_isolation(tmp_path: Path) -> None:
    client, auth_repo, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(auth_repo, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(auth_repo, "tenant-b", RoleTier.ADMIN)

    # Unauthenticated rejected
    assert client.get(f"{API_BASE_PATH}/sessions").status_code == 401

    # Validation bounds on rotation interval (10..300)
    bad_interval = client.post(
        f"{API_BASE_PATH}/sessions",
        json={
            "call_id": "call-bad",
            "client_kem_pubkey_sha256": _pubkey_sha("bad"),
            "rotation_interval_seconds": 5,
        },
        headers=admin_a,
    )
    assert bad_interval.status_code == 422

    # Legacy browser without fallback -> 403 PQ_HANDSHAKE_REQUIRED
    rejected = client.post(
        f"{API_BASE_PATH}/sessions",
        json={
            "call_id": "call-legacy-deny",
            "cipher_suite": "ml_kem_768_aes_256_gcm",
            "client_kem_pubkey_sha256": _pubkey_sha("legacy-deny"),
            "supports_ml_kem": False,
            "allow_hybrid_x25519_fallback": False,
        },
        headers=admin_a,
    )
    assert rejected.status_code == 403
    assert rejected.headers.get("cache-control") == "no-store"
    assert rejected.json()["code"] == "PQ_HANDSHAKE_REQUIRED"

    # Legacy browser with hybrid fallback enabled -> 201 hybrid_x25519_aes_256_gcm
    fb_resp = client.post(
        f"{API_BASE_PATH}/sessions",
        json={
            "call_id": "call-legacy-allow",
            "cipher_suite": "hybrid_ml_kem_768_x25519_aes_256_gcm",
            "client_kem_pubkey_sha256": _pubkey_sha("legacy-allow"),
            "supports_ml_kem": False,
            "allow_hybrid_x25519_fallback": True,
        },
        headers=admin_a,
    )
    assert fb_resp.status_code == 201
    fb_item = fb_resp.json()["item"]
    assert fb_item["effective_suite"] == "hybrid_x25519_aes_256_gcm"
    assert fb_item["fallback_used"] is True

    # Create primary PQ session with Idempotency-Key
    pk1 = _pubkey_sha("client-pk-1")
    created = client.post(
        f"{API_BASE_PATH}/sessions",
        json={
            "call_id": "call-pq-1",
            "cipher_suite": "ml_kem_768_aes_256_gcm",
            "client_kem_pubkey_sha256": pk1,
            "rotation_interval_seconds": 60,
            "supports_ml_kem": True,
            "frame_crypto_ms": 1.8,
        },
        headers={**admin_a, "Idempotency-Key": "idem-f67-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    item = created.json()["item"]
    session_id = item["id"]
    assert item["epoch"] == 1
    assert item["effective_suite"] == "ml_kem_768_aes_256_gcm"
    assert item["fallback_used"] is False
    assert item["sla_breach"] is False
    assert "raw_key" not in item
    expected_fp1 = hmac.new(
        seal_secret,
        f"{session_id}|1|{'0' * 64}|{pk1}".encode(),
        hashlib.sha256,
    ).hexdigest()
    assert item["key_fingerprint"] == expected_fp1

    # Idempotency replay returns identical session
    replay = client.post(
        f"{API_BASE_PATH}/sessions",
        json={
            "call_id": "call-pq-1",
            "cipher_suite": "ml_kem_768_aes_256_gcm",
            "client_kem_pubkey_sha256": pk1,
        },
        headers={**admin_a, "Idempotency-Key": "idem-f67-1"},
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

    # Pagination
    paged = client.get(f"{API_BASE_PATH}/sessions?limit=1&offset=0", headers=admin_a)
    assert paged.status_code == 200
    assert paged.json()["total"] == 2
    assert len(paged.json()["items"]) == 1
    assert paged.json()["has_more"] is True

    # Cryptographic ratchet epoch 2 (within SLA)
    pk2 = _pubkey_sha("client-pk-2")
    r2 = client.post(
        f"{API_BASE_PATH}/sessions/{session_id}/ratchet",
        json={"client_kem_pubkey_sha256": pk2, "frame_crypto_ms": 3.5},
        headers=admin_a,
    )
    assert r2.status_code == 200
    r2_body = r2.json()
    assert r2_body["epoch"] == 2
    assert r2_body["sla_breach"] is False
    expected_fp2 = hmac.new(
        seal_secret,
        f"{session_id}|2|{expected_fp1}|{pk2}".encode(),
        hashlib.sha256,
    ).hexdigest()
    assert r2_body["key_fingerprint"] == expected_fp2

    # Ratchet epoch 3 (SLA breach > 4.0ms)
    pk3 = _pubkey_sha("client-pk-3")
    r3 = client.post(
        f"{API_BASE_PATH}/sessions/{session_id}/ratchet",
        json={"client_kem_pubkey_sha256": pk3, "frame_crypto_ms": 4.2},
        headers=admin_a,
    )
    assert r3.status_code == 200
    assert r3.json()["epoch"] == 3
    assert r3.json()["sla_breach"] is True

    # Enable degraded mode -> forces hybrid_x25519_aes_256_gcm & persists across restart
    dm_post = client.post(
        f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
    )
    assert dm_post.status_code == 200
    assert dm_post.json()["degraded_mode"] is True
    dm_get = client.get(f"{API_BASE_PATH}/degraded-mode", headers=admin_a)
    assert dm_get.status_code == 200
    assert dm_get.json()["effective_suite"] == "hybrid_x25519_aes_256_gcm"

    restarted = PqSFrameRatchetRepository(db_path, seal_secret)
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    r4 = client.post(
        f"{API_BASE_PATH}/sessions/{session_id}/ratchet",
        json={
            "client_kem_pubkey_sha256": _pubkey_sha("client-pk-4"),
            "frame_crypto_ms": 1.0,
        },
        headers=admin_a,
    )
    assert r4.status_code == 200
    assert r4.json()["effective_suite"] == "hybrid_x25519_aes_256_gcm"
    assert r4.json()["degraded_mode"] is True

    # Optimistic locking PATCH & stale 409
    current = client.get(
        f"{API_BASE_PATH}/sessions/{session_id}", headers=admin_a
    ).json()
    assert len(current["epochs"]) == 4
    ver = current["item"]["version"]
    patched = client.patch(
        f"{API_BASE_PATH}/sessions/{session_id}",
        json={"expected_version": ver, "rotation_interval_seconds": 120},
        headers=admin_a,
    )
    assert patched.status_code == 200
    assert patched.json()["item"]["rotation_interval_seconds"] == 120
    stale = client.patch(
        f"{API_BASE_PATH}/sessions/{session_id}",
        json={"expected_version": ver, "rotation_interval_seconds": 90},
        headers=admin_a,
    )
    assert stale.status_code == 409
    assert stale.json()["code"] == "VERSION_CONFLICT"

    # Health, UI, SSE, ledger, ledger/verify
    health = client.get(f"{API_BASE_PATH}/health", headers=admin_a)
    assert health.status_code == 200
    assert health.headers.get("cache-control") == "no-store"

    ui = client.get(UI_BASE_PATH, headers=admin_a)
    assert ui.status_code == 200
    assert ui.headers.get("cache-control") == "no-store"
    assert "PATCH" in ui.text and "DELETE" in ui.text and "ratchet" in ui.text.lower()

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=admin_a)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=admin_a)
    assert ledger.status_code == 200
    assert len(ledger.json()["entries"]) > 0

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=admin_a)
    assert verify.status_code == 200
    assert verify.json()["verified"] is True

    # Delete session cascades epochs & returns 404 on subsequent GET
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
    conn = sqlite3.connect(db_path)
    try:
        remaining = conn.execute(
            "SELECT COUNT(*) FROM live_call_f67_key_epochs WHERE session_id = ?",
            (session_id,),
        ).fetchone()[0]
        assert remaining == 0
    finally:
        conn.close()
