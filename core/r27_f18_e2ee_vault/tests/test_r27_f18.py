"""Positive and negative regression tests for R27-F18 Zero-Knowledge E2EE Vault."""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f18_e2ee_vault import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_e2ee_vault_app,
)

_AUTH_SECRET = "test-f18-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f18-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> tuple[TestClient, LiveCallAuthGuard]:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_e2ee_vault_app(
        db_path=tmp_path / "r27_f18.sqlite3",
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


def test_f18_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_e2ee_vault_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f18_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/vaults").status_code == 401
    assert client.get(f"{API_BASE_PATH}/ledger").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f18_crud_zero_knowledge_blobs_rotation_and_isolation(tmp_path: Path) -> None:
    client, guard = _make_client(tmp_path)
    ed_a = _headers(guard, "tenant-a", RoleTier.EDITOR)
    adm_a = _headers(guard, "tenant-a", RoleTier.ADMIN)
    ed_b = _headers(guard, "tenant-b", RoleTier.EDITOR)

    # Create vault with idempotency
    r1 = client.post(
        f"{API_BASE_PATH}/vaults",
        headers={**ed_a, "Idempotency-Key": "idem-f18-1"},
        json={"vault_name": "sensitive-calls", "aad_context": "tenant-a:pii"},
    )
    assert r1.status_code == 201
    assert r1.headers["cache-control"] == "no-store"
    vault_item = r1.json()["item"]
    vault_id = vault_item["id"]
    assert vault_item["key_version"] == 1
    assert vault_item["seal_verified"] is True

    r1_dup = client.post(
        f"{API_BASE_PATH}/vaults",
        headers={**ed_a, "Idempotency-Key": "idem-f18-1"},
        json={"vault_name": "sensitive-calls"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == vault_id

    # Cross-tenant read blocked (404)
    assert (
        client.get(f"{API_BASE_PATH}/vaults/{vault_id}", headers=ed_b).status_code
        == 404
    )
    assert (
        client.get(f"{API_BASE_PATH}/vaults/{vault_id}/blobs", headers=ed_b).status_code
        == 404
    )

    # Reject invalid base64 ciphertext and short (< 12 bytes) nonce with 400
    bad_b64 = client.post(
        f"{API_BASE_PATH}/vaults/{vault_id}/blobs",
        headers=ed_a,
        json={
            "blob_label": "bad-b64",
            "ciphertext_b64": "!!!not-base64!!!",
            "nonce_b64": base64.b64encode(os.urandom(12)).decode("ascii"),
        },
    )
    assert bad_b64.status_code == 400

    short_nonce = client.post(
        f"{API_BASE_PATH}/vaults/{vault_id}/blobs",
        headers=ed_a,
        json={
            "blob_label": "short-nonce",
            "ciphertext_b64": base64.b64encode(b"opaque-ciphertext").decode("ascii"),
            "nonce_b64": base64.b64encode(b"12345678").decode("ascii"),
        },
    )
    assert short_nonce.status_code == 400

    # Client-side AES-256-GCM encryption: server only sees ciphertext + 96-bit nonce
    client_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    plaintext_secret = b"patient-ssn-000-00-0000"
    ciphertext = AESGCM(client_key).encrypt(nonce, plaintext_secret, b"blob-aad")
    ct_b64 = base64.b64encode(ciphertext).decode("ascii")
    nonce_b64 = base64.b64encode(nonce).decode("ascii")

    stored = client.post(
        f"{API_BASE_PATH}/vaults/{vault_id}/blobs",
        headers=ed_a,
        json={
            "blob_label": "call-transcript-encrypted",
            "ciphertext_b64": ct_b64,
            "nonce_b64": nonce_b64,
        },
    )
    assert stored.status_code == 201
    blob = stored.json()["blob"]
    assert blob["ciphertext_b64"] == ct_b64
    assert blob["ciphertext_sha256"] == hashlib.sha256(ciphertext).hexdigest()
    assert blob["seal_verified"] is True
    assert b"patient-ssn" not in stored.content

    listed = client.get(f"{API_BASE_PATH}/vaults/{vault_id}/blobs", headers=ed_a)
    assert listed.status_code == 200
    assert len(listed.json()["items"]) == 1

    # Optimistic lock conflict (409)
    bad_patch = client.patch(
        f"{API_BASE_PATH}/vaults/{vault_id}",
        headers=ed_a,
        json={"expected_version": 99, "rotate_key": True},
    )
    assert bad_patch.status_code == 409

    # Key rotation increments version & key_version and re-wraps DEK
    rotated = client.patch(
        f"{API_BASE_PATH}/vaults/{vault_id}",
        headers=ed_a,
        json={"expected_version": 1, "rotate_key": True},
    )
    assert rotated.status_code == 200
    rot_item = rotated.json()["item"]
    assert rot_item["version"] == 2
    assert rot_item["key_version"] == 2
    assert rot_item["wrapped_dek_b64"] != vault_item["wrapped_dek_b64"]
    assert rot_item["seal_verified"] is True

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
    assert health_a.json()["status"] == "degraded"

    health_b = client.get(f"{API_BASE_PATH}/health", headers=ed_b)
    assert health_b.status_code == 200
    assert health_b.json()["degraded_mode"] is False

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/vaults/{vault_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/vaults/{vault_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.get(f"{API_BASE_PATH}/vaults/{vault_id}/blobs", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/vaults/{vault_id}", headers=ed_a).status_code
        == 404
    )


def test_f18_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
    client, guard = _make_client(tmp_path)
    ed = _headers(guard, "tenant-ui", RoleTier.EDITOR)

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
