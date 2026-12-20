"""Comprehensive tests for validated env config, SQLite auth repo, DB-backed guard, and CloudEvents."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from core.auth.cloudevents import (
    SlidingWindowCircuitBreaker,
    TenantTokenBucketLimiter,
    build_cloudevent,
)
from core.auth.db_auth_repo import SQLiteAuthRepository, hash_api_key
from core.auth.env_config import (
    ConfigValidationError,
    LiveCallEnvConfig,
    require_secret,
)
from core.auth.live_call_auth import (
    AuthError,
    LiveCallAuthGuard,
    RoleTier,
    mint_hmac_token,
)

AUTH_SECRET = "test-live-call-auth-secret-minimum-32-bytes!"
SEAL_SECRET = "test-live-call-seal-secret-minimum-32-bytes!"


def test_env_config_fails_closed_on_missing_or_short_secrets(tmp_path: Path) -> None:
    """LiveCallEnvConfig.from_env rejects missing vars and secrets shorter than 32 bytes."""
    data_dir = str(tmp_path / "data")

    with pytest.raises(ConfigValidationError, match="LIVE_CALL_AUTH_SECRET"):
        LiveCallEnvConfig.from_env(
            {
                "LIVE_CALL_SEAL_SECRET": SEAL_SECRET,
                "LIVE_CALL_DATA_DIR": data_dir,
            }
        )

    with pytest.raises(ConfigValidationError, match="LIVE_CALL_SEAL_SECRET"):
        LiveCallEnvConfig.from_env(
            {
                "LIVE_CALL_AUTH_SECRET": AUTH_SECRET,
                "LIVE_CALL_DATA_DIR": data_dir,
            }
        )

    with pytest.raises(ConfigValidationError, match="LIVE_CALL_DATA_DIR"):
        LiveCallEnvConfig.from_env(
            {
                "LIVE_CALL_AUTH_SECRET": AUTH_SECRET,
                "LIVE_CALL_SEAL_SECRET": SEAL_SECRET,
            }
        )

    with pytest.raises(ConfigValidationError, match="at least 32 bytes"):
        LiveCallEnvConfig.from_env(
            {
                "LIVE_CALL_AUTH_SECRET": "too-short-secret",
                "LIVE_CALL_SEAL_SECRET": SEAL_SECRET,
                "LIVE_CALL_DATA_DIR": data_dir,
            }
        )

    with pytest.raises(ConfigValidationError, match="at least 32 bytes"):
        LiveCallEnvConfig.from_env(
            {
                "LIVE_CALL_AUTH_SECRET": AUTH_SECRET,
                "LIVE_CALL_SEAL_SECRET": "short-seal",
                "LIVE_CALL_DATA_DIR": data_dir,
            }
        )

    with pytest.raises(ConfigValidationError, match="at least 32 bytes"):
        require_secret("LIVE_CALL_AUTH_SECRET", explicit_value="under-32-bytes")


def test_env_config_loads_valid_configuration(tmp_path: Path) -> None:
    """LiveCallEnvConfig.from_env returns validated config when all fields satisfy constraints."""
    data_dir = tmp_path / "runtime_state"
    cfg = LiveCallEnvConfig.from_env(
        {
            "LIVE_CALL_AUTH_SECRET": AUTH_SECRET,
            "LIVE_CALL_SEAL_SECRET": SEAL_SECRET,
            "LIVE_CALL_DATA_DIR": str(data_dir),
            "LIVE_CALL_AUTH_ISSUER": "custom-issuer",
            "LIVE_CALL_AUTH_AUDIENCE": "custom-audience",
        }
    )
    assert cfg.auth_secret == AUTH_SECRET.encode("utf-8")
    assert cfg.seal_secret == SEAL_SECRET.encode("utf-8")
    assert cfg.data_dir == data_dir
    assert cfg.issuer == "custom-issuer"
    assert cfg.audience == "custom-audience"


def test_sqlite_auth_repo_hashes_keys_and_revokes(tmp_path: Path) -> None:
    """SQLiteAuthRepository stores SHA-256 hashes only and hides revoked keys from lookup."""
    db_path = tmp_path / "auth.sqlite3"
    repo = SQLiteAuthRepository(db_path)
    raw_key = "lc_live_db_backed_secret_key_0001"

    with pytest.raises(ValueError, match="at least 16 characters"):
        repo.create_api_key(
            raw_api_key="short_key",
            tenant_id="tenant-alpha",
            actor_id="svc-short",
            roles=["editor"],
        )

    key_id = repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id="tenant-alpha",
        actor_id="svc-alpha",
        roles=["editor", "viewer"],
        label="primary-service",
    )
    digest = hash_api_key(raw_key)

    # Verify raw plaintext key is never persisted in SQLite
    with sqlite3.connect(str(db_path)) as conn:
        row = conn.execute(
            "SELECT key_id, key_hash, label, revoked_at FROM live_call_auth_api_keys WHERE key_id = ?",
            (key_id,),
        ).fetchone()
    assert row is not None
    assert row[0] == key_id
    assert row[1] == digest
    assert row[1] != raw_key
    assert raw_key not in str(row)
    assert row[3] is None

    principal = repo.lookup_api_key_by_hash(digest)
    assert principal is not None
    assert principal.tenant_id == "tenant-alpha"
    assert principal.actor_id == "svc-alpha"
    assert principal.roles == frozenset({"editor", "viewer"})
    assert principal.auth_method == "db_api_key"
    assert principal.token_id == key_id

    assert repo.revoke_api_key(key_id) is True
    assert repo.revoke_api_key(key_id) is False
    assert repo.lookup_api_key_by_hash(digest) is None


def test_auth_guard_resolves_db_api_keys_and_enforces_memberships(
    tmp_path: Path,
) -> None:
    """LiveCallAuthGuard with auth_repo resolves DB API keys, rejects revoked keys, and checks memberships."""
    repo = SQLiteAuthRepository(tmp_path / "guard_auth.sqlite3")
    raw_key = "lc_live_guard_db_key_987654321"
    key_id = repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id="tenant-alpha",
        actor_id="svc-db-worker",
        roles=["editor"],
    )

    now = [1_700_000_000.0]
    guard = LiveCallAuthGuard(
        signing_secret=AUTH_SECRET,
        auth_repo=repo,
        wall_clock=lambda: now[0],
        monotonic_clock=lambda: now[0],
    )

    # DB API key resolves directly without in-memory registration
    principal = guard.authenticate_and_authorize(
        {"X-API-Key": raw_key},
        required_tier=RoleTier.EDITOR,
        requested_tenant_id="tenant-alpha",
    )
    assert principal.tenant_id == "tenant-alpha"
    assert principal.actor_id == "svc-db-worker"
    assert principal.auth_method == "db_api_key"
    assert principal.token_id == key_id

    # Revoking in DB immediately rejects with 401
    assert repo.revoke_api_key(key_id) is True
    with pytest.raises(AuthError) as exc_revoked:
        guard.authenticate_and_authorize(
            {"X-API-Key": raw_key},
            required_tier=RoleTier.VIEWER,
        )
    assert exc_revoked.value.status_code == 401
    assert exc_revoked.value.code == "UNAUTHENTICATED"

    # Spoofed headers without verifiable credentials fail with 401
    with pytest.raises(AuthError) as exc_spoof:
        guard.authenticate_and_authorize(
            {
                "X-Tenant-Id": "tenant-alpha",
                "X-Actor-Id": "spoofed-admin",
                f"X-Actor-{'Roles'}": "admin,owner",
            },
            required_tier=RoleTier.VIEWER,
        )
    assert exc_spoof.value.status_code == 401

    # Active DB membership allows Bearer token within intersected DB roles
    repo.upsert_membership(
        tenant_id="tenant-alpha",
        actor_id="alice",
        roles=["editor"],
        status="active",
    )
    bearer = mint_hmac_token(
        secret=AUTH_SECRET,
        tenant_id="tenant-alpha",
        actor_id="alice",
        roles=["admin", "editor"],
        now=now[0],
    )
    alice_principal = guard.authenticate_and_authorize(
        {"Authorization": f"Bearer {bearer}"},
        required_tier=RoleTier.EDITOR,
    )
    assert alice_principal.roles == frozenset({"editor"})

    # DB membership role intersection prevents escalation to admin
    with pytest.raises(AuthError) as exc_role:
        guard.authenticate_and_authorize(
            {"Authorization": f"Bearer {bearer}"},
            required_tier=RoleTier.ADMIN,
        )
    assert exc_role.value.status_code == 403
    assert exc_role.value.code == "FORBIDDEN_ROLE"

    # Suspending membership in DB rejects with 403 MEMBERSHIP_SUSPENDED
    repo.upsert_membership(
        tenant_id="tenant-alpha",
        actor_id="alice",
        roles=["editor"],
        status="suspended",
    )
    with pytest.raises(AuthError) as exc_suspended:
        guard.authenticate_and_authorize(
            {"Authorization": f"Bearer {bearer}"},
            required_tier=RoleTier.VIEWER,
        )
    assert exc_suspended.value.status_code == 403
    assert exc_suspended.value.code == "MEMBERSHIP_SUSPENDED"


def test_cloudevent_circuit_breaker_and_token_bucket_isolation() -> None:
    """CloudEvents envelope, per-tenant circuit breaker, and token bucket isolate tenants cleanly."""
    event = build_cloudevent(
        event_type="live_call.turn.committed",
        source="/api/v2/live_call/turn_taking",
        subject="session-001",
        tenant_id="tenant-a",
        data={"status": "committed", "latency_ms": 42},
        event_id="evt-fixed-001",
    )
    assert event["specversion"] == "1.0"
    assert event["id"] == "evt-fixed-001"
    assert event["source"] == "/api/v2/live_call/turn_taking"
    assert event["type"] == "live_call.turn.committed"
    assert event["subject"] == "session-001"
    assert event["datacontenttype"] == "application/json"
    assert event["tenantid"] == "tenant-a"
    assert event["data"] == {"status": "committed", "latency_ms": 42}
    assert isinstance(event["time"], str) and len(event["time"]) > 0

    breaker = SlidingWindowCircuitBreaker(
        failure_threshold=5,
        window_seconds=30.0,
        open_seconds=15.0,
    )
    base_ts = 1000.0
    for idx in range(4):
        opened = breaker.record_failure("tenant-a", now=base_ts + idx)
        assert opened is False
        assert breaker.is_open("tenant-a", now=base_ts + idx) is False

    # 5th failure opens circuit for tenant-a only
    assert breaker.record_failure("tenant-a", now=base_ts + 4.0) is True
    assert breaker.is_open("tenant-a", now=base_ts + 5.0) is True
    assert breaker.is_open("tenant-b", now=base_ts + 5.0) is False

    # Circuit closes automatically after open_seconds elapse
    assert breaker.is_open("tenant-a", now=base_ts + 20.0) is False

    # record_success clears failures and open state
    for idx in range(5):
        breaker.record_failure("tenant-a", now=base_ts + 30.0 + idx)
    assert breaker.is_open("tenant-a", now=base_ts + 35.0) is True
    breaker.record_success("tenant-a")
    assert breaker.is_open("tenant-a", now=base_ts + 35.0) is False

    # Token bucket exhausting burst blocks tenant-a only; tenant-b unaffected
    limiter = TenantTokenBucketLimiter(rate_rps=2.0, burst=3.0)
    t0 = 2000.0
    assert limiter.allow("tenant-a", now=t0) is True
    assert limiter.allow("tenant-a", now=t0) is True
    assert limiter.allow("tenant-a", now=t0) is True
    assert limiter.allow("tenant-a", now=t0) is False
    assert limiter.allow("tenant-b", now=t0) is True

    # Advancing clock refills tokens for tenant-a
    assert limiter.allow("tenant-a", now=t0 + 1.0) is True
