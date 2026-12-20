"""R27-F18: 100% 4-layer production R08 Zero-Knowledge E2EE Sensitive Vault Mode."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from core.auth.cloudevents import build_cloudevent
from core.auth.env_config import require_secret
from core.auth.live_call_auth import (
    AuthenticatedPrincipal,
    AuthError,
    LiveCallAuthGuard,
    RoleTier,
    auth_error_response,
)
from core.runtime import (
    SQLiteDegradedStateStore,
    attach_feature_hardening_routes,
    paginate_items,
)

from .ui import render_e2ee_vault_console

FEATURE_ID = "R27-F18"
API_BASE_PATH = "/api/v2/live_call/r08-zero-knowledge-e2ee-sensitive-vault-mode"
UI_BASE_PATH = "/ui/r27-f18"
CLOUDEVENT_TYPE = "com.sonora.r27.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f18_e2ee_vault.sql"
)

VaultStatus = Literal["active", "degraded", "archived"]
_MIN_NONCE_BYTES = 12


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _verify_hmac_seal(
    secret: bytes, payload: dict[str, Any], expected_seal: str
) -> bool:
    computed = _compute_hmac_seal(secret, payload)
    return hmac.compare_digest(computed, expected_seal)


def _decode_b64_strict(value: str) -> bytes | None:
    if not value or not value.strip():
        return None
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None


def _derive_kek(
    master_secret: bytes, tenant_id: str, vault_id: str, key_version: int
) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=tenant_id.encode("utf-8"),
        info=f"r27-f18-kek:{vault_id}:v{key_version}".encode(),
    )
    return hkdf.derive(master_secret)


def _wrap_ephemeral_dek(
    *,
    master_secret: bytes,
    tenant_id: str,
    vault_id: str,
    key_version: int,
    aad_bytes: bytes,
) -> tuple[str, str]:
    """Generate an ephemeral 256-bit DEK and wrap it with AES-256-GCM.

    The plaintext DEK is never persisted; only the wrapped envelope and 96-bit
    nonce are returned for storage.
    """
    kek = _derive_kek(master_secret, tenant_id, vault_id, key_version)
    ephemeral_dek = os.urandom(32)
    nonce = os.urandom(_MIN_NONCE_BYTES)
    wrapped = AESGCM(kek).encrypt(nonce, ephemeral_dek, aad_bytes)
    return (
        base64.b64encode(wrapped).decode("ascii"),
        base64.b64encode(nonce).decode("ascii"),
    )


class TokenBucketLimiter:
    """Thread-safe per-tenant adaptive token-bucket rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, tenant_id: str, *, rate_rps: int = 30, burst: int = 60) -> bool:
        ts = time.monotonic()
        with self._lock:
            tokens, last_ts = self._buckets.get(tenant_id, (float(burst), ts))
            elapsed = max(0.0, ts - last_ts)
            tokens = min(float(burst), tokens + elapsed * float(rate_rps))
            if tokens < 1.0:
                self._buckets[tenant_id] = (tokens, ts)
                return False
            self._buckets[tenant_id] = (tokens - 1.0, ts)
            return True


class CreateVaultRequest(BaseModel):
    vault_name: str = Field(min_length=1, max_length=128)
    wrapped_dek_b64: str | None = Field(default=None, max_length=4096)
    nonce_b64: str | None = Field(default=None, max_length=512)
    aad_context: str | None = Field(default=None, max_length=512)


class UpdateVaultRequest(BaseModel):
    expected_version: int = Field(ge=1)
    vault_name: str | None = Field(default=None, min_length=1, max_length=128)
    status: VaultStatus | None = None
    rotate_key: bool = False
    wrapped_dek_b64: str | None = Field(default=None, max_length=4096)
    nonce_b64: str | None = Field(default=None, max_length=512)
    aad_context: str | None = Field(default=None, max_length=512)


class StoreBlobRequest(BaseModel):
    blob_label: str = Field(min_length=1, max_length=256)
    ciphertext_b64: str = Field(min_length=1, max_length=131072)
    nonce_b64: str = Field(min_length=1, max_length=512)
    key_version: int | None = Field(default=None, ge=1)


class DegradedModeRequest(BaseModel):
    enabled: bool


class E2EEVaultRepository:
    """SQLite WAL-backed repository for R27-F18 zero-knowledge E2EE vaults & blobs."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F18",
            seal_secret=self._seal_secret,
        )
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        ddl = MIGRATION_PATH.read_text(encoding="utf-8")
        with self._connect() as conn:
            conn.executescript(ddl)
            conn.commit()

    def is_degraded(self, tenant_id: str) -> bool:
        with self._lock:
            return tenant_id in self._degraded_tenants

    def set_degraded(self, tenant_id: str, enabled: bool) -> bool:
        with self._lock:
            if enabled:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)
            return enabled

    def _vault_seal_payload(
        self,
        *,
        vault_id: str,
        tenant_id: str,
        vault_name: str,
        status: str,
        version: int,
        key_version: int,
        wrapped_dek_b64: str,
        nonce_b64: str,
        aad_sha256: str,
    ) -> dict[str, Any]:
        return {
            "id": vault_id,
            "tenant_id": tenant_id,
            "vault_name": vault_name,
            "status": status,
            "version": version,
            "key_version": key_version,
            "wrapped_dek_b64": wrapped_dek_b64,
            "nonce_b64": nonce_b64,
            "aad_sha256": aad_sha256,
        }

    def _blob_seal_payload(
        self,
        *,
        blob_id: str,
        tenant_id: str,
        vault_id: str,
        blob_label: str,
        nonce_b64: str,
        key_version: int,
        ciphertext_sha256: str,
    ) -> dict[str, Any]:
        return {
            "id": blob_id,
            "tenant_id": tenant_id,
            "vault_id": vault_id,
            "blob_label": blob_label,
            "nonce_b64": nonce_b64,
            "key_version": key_version,
            "ciphertext_sha256": ciphertext_sha256,
        }

    def _append_ledger(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        event_type: str,
        vault_id: str | None,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        now = _utc_now_iso()
        entry_id = f"sec-{uuid.uuid4().hex[:12]}"
        payload_json = json.dumps(payload, sort_keys=True)
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": entry_id,
                "tenant_id": tenant_id,
                "event_type": event_type,
                "vault_id": vault_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_security_audit_ledger_f18
                (id, tenant_id, event_type, vault_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, vault_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=vault_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_vault(self, row: sqlite3.Row) -> dict[str, Any]:
        seal_payload = self._vault_seal_payload(
            vault_id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            vault_name=str(row["vault_name"]),
            status=str(row["status"]),
            version=int(row["version"]),
            key_version=int(row["key_version"]),
            wrapped_dek_b64=str(row["wrapped_dek_b64"]),
            nonce_b64=str(row["nonce_b64"]),
            aad_sha256=str(row["aad_sha256"]),
        )
        stored_seal = str(row["hmac_seal"])
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "vault_name": str(row["vault_name"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "key_version": int(row["key_version"]),
            "wrapped_dek_b64": str(row["wrapped_dek_b64"]),
            "nonce_b64": str(row["nonce_b64"]),
            "aad_sha256": str(row["aad_sha256"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": stored_seal,
            "seal_verified": _verify_hmac_seal(
                self._seal_secret, seal_payload, stored_seal
            ),
        }

    def _row_to_blob(self, row: sqlite3.Row) -> dict[str, Any]:
        seal_payload = self._blob_seal_payload(
            blob_id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            vault_id=str(row["vault_id"]),
            blob_label=str(row["blob_label"]),
            nonce_b64=str(row["nonce_b64"]),
            key_version=int(row["key_version"]),
            ciphertext_sha256=str(row["ciphertext_sha256"]),
        )
        stored_seal = str(row["hmac_seal"])
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "vault_id": str(row["vault_id"]),
            "blob_label": str(row["blob_label"]),
            "ciphertext_b64": str(row["ciphertext_b64"]),
            "nonce_b64": str(row["nonce_b64"]),
            "key_version": int(row["key_version"]),
            "ciphertext_sha256": str(row["ciphertext_sha256"]),
            "created_at": str(row["created_at"]),
            "hmac_seal": stored_seal,
            "seal_verified": _verify_hmac_seal(
                self._seal_secret, seal_payload, stored_seal
            ),
        }

    def check_idempotency(
        self, tenant_id: str, idempotency_key: str
    ) -> tuple[int, dict[str, Any]] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT response_status, response_body_json
                FROM live_call_e2ee_idempotency_f18
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_vault(
        self,
        *,
        tenant_id: str,
        req: CreateVaultRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        vault_id = f"vlt-{uuid.uuid4().hex[:12]}"
        status: VaultStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        aad_source = req.aad_context or f"{tenant_id}:{vault_id}:v1"
        aad_bytes = aad_source.encode("utf-8")
        aad_sha256 = hashlib.sha256(aad_bytes).hexdigest()

        if req.wrapped_dek_b64 is not None or req.nonce_b64 is not None:
            if req.wrapped_dek_b64 is None or req.nonce_b64 is None:
                return 400, {
                    "code": "INVALID_CRYPTO_MATERIAL",
                    "message": "Both wrapped_dek_b64 and nonce_b64 must be provided together",
                }
            dek_bytes = _decode_b64_strict(req.wrapped_dek_b64)
            nonce_bytes = _decode_b64_strict(req.nonce_b64)
            if dek_bytes is None or len(dek_bytes) == 0:
                return 400, {
                    "code": "INVALID_WRAPPED_DEK",
                    "message": "wrapped_dek_b64 must be valid non-empty base64",
                }
            if nonce_bytes is None or len(nonce_bytes) < _MIN_NONCE_BYTES:
                return 400, {
                    "code": "INVALID_NONCE",
                    "message": "nonce_b64 must decode to at least 12 bytes (96-bit nonce)",
                }
            wrapped_dek_b64 = req.wrapped_dek_b64
            nonce_b64 = req.nonce_b64
        else:
            wrapped_dek_b64, nonce_b64 = _wrap_ephemeral_dek(
                master_secret=self._seal_secret,
                tenant_id=tenant_id,
                vault_id=vault_id,
                key_version=1,
                aad_bytes=aad_bytes,
            )

        seal = _compute_hmac_seal(
            self._seal_secret,
            self._vault_seal_payload(
                vault_id=vault_id,
                tenant_id=tenant_id,
                vault_name=req.vault_name,
                status=status,
                version=1,
                key_version=1,
                wrapped_dek_b64=wrapped_dek_b64,
                nonce_b64=nonce_b64,
                aad_sha256=aad_sha256,
            ),
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_e2ee_vaults_f18
                    (id, tenant_id, vault_name, status, version, key_version,
                     wrapped_dek_b64, nonce_b64, aad_sha256,
                     created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, 1, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    vault_id,
                    tenant_id,
                    req.vault_name,
                    status,
                    wrapped_dek_b64,
                    nonce_b64,
                    aad_sha256,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_e2ee_vaults_f18 WHERE id = ? AND tenant_id = ?",
                (vault_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_vault(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="vault.created",
                vault_id=vault_id,
                payload={
                    "vault_name": req.vault_name,
                    "version": 1,
                    "key_version": 1,
                    "aad_sha256": aad_sha256,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_e2ee_idempotency_f18
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_vaults(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_e2ee_vaults_f18
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_vault(r) for r in rows]

    def get_vault(self, tenant_id: str, vault_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_e2ee_vaults_f18
                WHERE id = ? AND tenant_id = ?
                """,
                (vault_id, tenant_id),
            ).fetchone()
        return self._row_to_vault(row) if row is not None else None

    def update_vault(
        self, tenant_id: str, vault_id: str, req: UpdateVaultRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_e2ee_vaults_f18
                WHERE id = ? AND tenant_id = ?
                """,
                (vault_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {"code": "VAULT_NOT_FOUND", "message": "Vault not found"}
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }

            new_name = (
                req.vault_name if req.vault_name is not None else str(row["vault_name"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            current_key_ver = int(row["key_version"])
            new_key_ver = current_key_ver
            new_wrapped_dek = str(row["wrapped_dek_b64"])
            new_nonce = str(row["nonce_b64"])
            new_aad_sha256 = str(row["aad_sha256"])

            client_supplied_crypto = (
                req.wrapped_dek_b64 is not None or req.nonce_b64 is not None
            )
            rotated = req.rotate_key or client_supplied_crypto

            if rotated:
                new_key_ver = current_key_ver + 1
                aad_source = req.aad_context or f"{tenant_id}:{vault_id}:v{new_key_ver}"
                aad_bytes = aad_source.encode("utf-8")
                new_aad_sha256 = hashlib.sha256(aad_bytes).hexdigest()

                if client_supplied_crypto:
                    if req.wrapped_dek_b64 is None or req.nonce_b64 is None:
                        return 400, {
                            "code": "INVALID_CRYPTO_MATERIAL",
                            "message": "Both wrapped_dek_b64 and nonce_b64 must be provided together",
                        }
                    dek_bytes = _decode_b64_strict(req.wrapped_dek_b64)
                    nonce_bytes = _decode_b64_strict(req.nonce_b64)
                    if dek_bytes is None or len(dek_bytes) == 0:
                        return 400, {
                            "code": "INVALID_WRAPPED_DEK",
                            "message": "wrapped_dek_b64 must be valid non-empty base64",
                        }
                    if nonce_bytes is None or len(nonce_bytes) < _MIN_NONCE_BYTES:
                        return 400, {
                            "code": "INVALID_NONCE",
                            "message": "nonce_b64 must decode to at least 12 bytes (96-bit nonce)",
                        }
                    new_wrapped_dek = req.wrapped_dek_b64
                    new_nonce = req.nonce_b64
                else:
                    new_wrapped_dek, new_nonce = _wrap_ephemeral_dek(
                        master_secret=self._seal_secret,
                        tenant_id=tenant_id,
                        vault_id=vault_id,
                        key_version=new_key_ver,
                        aad_bytes=aad_bytes,
                    )

            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                self._vault_seal_payload(
                    vault_id=vault_id,
                    tenant_id=tenant_id,
                    vault_name=new_name,
                    status=new_status,
                    version=new_ver,
                    key_version=new_key_ver,
                    wrapped_dek_b64=new_wrapped_dek,
                    nonce_b64=new_nonce,
                    aad_sha256=new_aad_sha256,
                ),
            )
            conn.execute(
                """
                UPDATE live_call_e2ee_vaults_f18
                SET vault_name = ?, status = ?, version = ?, key_version = ?,
                    wrapped_dek_b64 = ?, nonce_b64 = ?, aad_sha256 = ?,
                    updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_status,
                    new_ver,
                    new_key_ver,
                    new_wrapped_dek,
                    new_nonce,
                    new_aad_sha256,
                    now,
                    seal,
                    vault_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_e2ee_vaults_f18 WHERE id = ? AND tenant_id = ?",
                (vault_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="vault.key_rotated" if rotated else "vault.updated",
                vault_id=vault_id,
                payload={
                    "version": new_ver,
                    "key_version": new_key_ver,
                    "status": new_status,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_vault(updated), "event": event}

    def delete_vault(self, tenant_id: str, vault_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_e2ee_vaults_f18 WHERE id = ? AND tenant_id = ?",
                (vault_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {"code": "VAULT_NOT_FOUND", "message": "Vault not found"}
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="vault.deleted",
                vault_id=vault_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": vault_id, "event": event}

    def store_blob(
        self, tenant_id: str, vault_id: str, req: StoreBlobRequest
    ) -> tuple[int, dict[str, Any]]:
        ciphertext_bytes = _decode_b64_strict(req.ciphertext_b64)
        if ciphertext_bytes is None or len(ciphertext_bytes) == 0:
            return 400, {
                "code": "INVALID_CIPHERTEXT",
                "message": "ciphertext_b64 must be valid non-empty base64",
            }
        nonce_bytes = _decode_b64_strict(req.nonce_b64)
        if nonce_bytes is None or len(nonce_bytes) < _MIN_NONCE_BYTES:
            return 400, {
                "code": "INVALID_NONCE",
                "message": "nonce_b64 must decode to at least 12 bytes (96-bit nonce)",
            }

        now = _utc_now_iso()
        blob_id = f"blb-{uuid.uuid4().hex[:12]}"
        ciphertext_sha256 = hashlib.sha256(ciphertext_bytes).hexdigest()

        with self._lock, self._connect() as conn:
            vault_row = conn.execute(
                "SELECT key_version FROM live_call_e2ee_vaults_f18 WHERE id = ? AND tenant_id = ?",
                (vault_id, tenant_id),
            ).fetchone()
            if vault_row is None:
                return 404, {"code": "VAULT_NOT_FOUND", "message": "Vault not found"}
            key_ver = (
                req.key_version
                if req.key_version is not None
                else int(vault_row["key_version"])
            )
            seal = _compute_hmac_seal(
                self._seal_secret,
                self._blob_seal_payload(
                    blob_id=blob_id,
                    tenant_id=tenant_id,
                    vault_id=vault_id,
                    blob_label=req.blob_label,
                    nonce_b64=req.nonce_b64,
                    key_version=key_ver,
                    ciphertext_sha256=ciphertext_sha256,
                ),
            )
            conn.execute(
                """
                INSERT INTO live_call_e2ee_blobs_f18
                    (id, tenant_id, vault_id, blob_label, ciphertext_b64,
                     nonce_b64, key_version, ciphertext_sha256, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    blob_id,
                    tenant_id,
                    vault_id,
                    req.blob_label,
                    req.ciphertext_b64,
                    req.nonce_b64,
                    key_ver,
                    ciphertext_sha256,
                    now,
                    seal,
                ),
            )
            blob_row = conn.execute(
                "SELECT * FROM live_call_e2ee_blobs_f18 WHERE id = ? AND tenant_id = ?",
                (blob_id, tenant_id),
            ).fetchone()
            assert blob_row is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="blob.stored",
                vault_id=vault_id,
                payload={
                    "blob_id": blob_id,
                    "blob_label": req.blob_label,
                    "key_version": key_ver,
                    "ciphertext_sha256": ciphertext_sha256,
                },
            )
            conn.commit()
        return 201, {"blob": self._row_to_blob(blob_row), "event": event}

    def list_blobs(self, tenant_id: str, vault_id: str) -> tuple[int, dict[str, Any]]:
        degraded = self.is_degraded(tenant_id)
        with self._connect() as conn:
            vault_row = conn.execute(
                "SELECT id FROM live_call_e2ee_vaults_f18 WHERE id = ? AND tenant_id = ?",
                (vault_id, tenant_id),
            ).fetchone()
            if vault_row is None:
                return 404, {"code": "VAULT_NOT_FOUND", "message": "Vault not found"}
            rows = conn.execute(
                """
                SELECT * FROM live_call_e2ee_blobs_f18
                WHERE vault_id = ? AND tenant_id = ?
                ORDER BY created_at DESC
                """,
                (vault_id, tenant_id),
            ).fetchall()
        return 200, {
            "vault_id": vault_id,
            "degraded_mode": degraded,
            "items": [self._row_to_blob(r) for r in rows],
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, vault_id, payload_json, hmac_seal, created_at
                FROM live_call_security_audit_ledger_f18
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "vault_id": r["vault_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_e2ee_vault_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F18 Zero-Knowledge E2EE Sensitive Vault Mode."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = E2EEVaultRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F18 Zero-Knowledge E2EE Sensitive Vault", version="2.0.0")
    app.state.repo = repo

    def _auth(request: Request, required_tier: RoleTier) -> AuthenticatedPrincipal:
        return auth_guard.authenticate_and_authorize(
            request.headers, required_tier=required_tier, cookies=request.cookies
        )

    def _json(status: int, content: dict[str, Any]) -> JSONResponse:
        return JSONResponse(
            status_code=status,
            content=content,
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return _json(500, {"code": "INTERNAL_ERROR"})

    @app.get(f"{API_BASE_PATH}/health")
    def health(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "status": "degraded" if degraded else "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": degraded,
            },
        )

    @app.get(f"{API_BASE_PATH}/stream", response_model=None)
    def stream(
        request: Request,
        max_events: Annotated[int, Query(ge=1, le=20)] = 1,
    ) -> StreamingResponse:
        principal = _auth(request, RoleTier.VIEWER)

        def _gen() -> Iterator[str]:
            for seq in range(max_events):
                ev = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    subject=f"heartbeat-{seq + 1}",
                    tenant_id=principal.tenant_id,
                    data={
                        "feature_id": FEATURE_ID,
                        "seq": seq + 1,
                        "degraded_mode": repo.is_degraded(principal.tenant_id),
                    },
                )
                yield f"data: {json.dumps(ev)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/vaults")
    def create_vault(
        request: Request,
        payload: CreateVaultRequest,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_vault(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/vaults")
    def list_vaults(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_vaults(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/vaults/{{vault_id}}")
    def get_vault(request: Request, vault_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_vault(principal.tenant_id, vault_id)
        if item is None:
            return _json(404, {"code": "VAULT_NOT_FOUND", "message": "Vault not found"})
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/vaults/{{vault_id}}")
    def update_vault(
        request: Request, vault_id: str, payload: UpdateVaultRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.update_vault(principal.tenant_id, vault_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/vaults/{{vault_id}}")
    def delete_vault(request: Request, vault_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_vault(principal.tenant_id, vault_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/vaults/{{vault_id}}/blobs")
    def store_blob(
        request: Request, vault_id: str, payload: StoreBlobRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.store_blob(principal.tenant_id, vault_id, payload)
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/vaults/{{vault_id}}/blobs")
    def list_blobs(request: Request, vault_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        status, body = repo.list_blobs(principal.tenant_id, vault_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def set_degraded_mode(
        request: Request, payload: DegradedModeRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, payload.enabled)
        return _json(200, {"tenant_id": principal.tenant_id, "degraded_mode": enabled})

    @app.get(f"{API_BASE_PATH}/ledger")
    def list_ledger(
        request: Request,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(200, {"items": repo.list_ledger(principal.tenant_id, limit=limit)})

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def ui_console(request: Request) -> HTMLResponse | JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return HTMLResponse(
            content=render_e2ee_vault_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F18",
        api_base="/api/v2/live_call/r08-zero-knowledge-e2ee-sensitive-vault-mode",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
