"""Unit tests for the centralized fail-closed LiveCallAuthGuard."""

from __future__ import annotations

import pytest

from core.auth.live_call_auth import (
    SESSION_COOKIE_NAME,
    AuthenticatedPrincipal,
    AuthError,
    LiveCallAuthGuard,
    RoleTier,
    auth_error_response,
    mint_hmac_token,
)

TEST_SECRET = "unit-test-hmac-sha256-secret-32bytes!"


def _make_guard(now_ref: list[float] | None = None) -> LiveCallAuthGuard:
    clock_val = now_ref or [1_700_000_000.0]
    guard = LiveCallAuthGuard(
        signing_secret=TEST_SECRET,
        wall_clock=lambda: clock_val[0],
        monotonic_clock=lambda: clock_val[0],
    )
    guard.register_api_key(
        "lc_live_valid_key_001",
        AuthenticatedPrincipal(
            tenant_id="tenant-alpha",
            actor_id="svc-alpha",
            roles=frozenset({"editor"}),
            auth_method="api_key",
        ),
    )
    return guard


def test_positive_bearer_api_key_and_session_cookie_auth() -> None:
    """Valid Bearer JWT, API key, and signed session cookie authenticate and authorize."""
    now = [1_700_000_000.0]
    guard = _make_guard(now)

    bearer = mint_hmac_token(
        secret=TEST_SECRET,
        tenant_id="tenant-alpha",
        actor_id="alice",
        roles=["editor"],
        now=now[0],
    )
    p1 = guard.authenticate_and_authorize(
        {"Authorization": f"Bearer {bearer}", "X-Tenant-Id": "tenant-alpha"},
        required_tier=RoleTier.EDITOR,
        requested_tenant_id="tenant-alpha",
    )
    assert p1.tenant_id == "tenant-alpha"
    assert p1.actor_id == "alice"
    assert p1.auth_method == "bearer"

    p2 = guard.authenticate_and_authorize(
        {"X-API-Key": "lc_live_valid_key_001"},
        required_tier=RoleTier.VIEWER,
        requested_tenant_id="tenant-alpha",
    )
    assert p2.auth_method == "api_key"
    assert p2.tenant_id == "tenant-alpha"

    cookie_tok = mint_hmac_token(
        secret=TEST_SECRET,
        tenant_id="tenant-alpha",
        actor_id="bob",
        roles=["admin"],
        now=now[0],
    )
    p3 = guard.authenticate_and_authorize(
        {},
        cookies={SESSION_COOKIE_NAME: cookie_tok},
        required_tier=RoleTier.ADMIN,
    )
    assert p3.auth_method == "session_cookie"
    assert p3.actor_id == "bob"


def test_negative_spoofed_headers_without_credentials_fail_401() -> None:
    """Raw spoofable headers without real credentials MUST fail with 401 UNAUTHENTICATED."""
    guard = _make_guard()
    with pytest.raises(AuthError) as exc_info:
        guard.authenticate_and_authorize(
            {
                "X-Tenant-Id": "tenant-alpha",
                "X-Actor-Id": "admin",
                "X-Actor-Roles": "admin,owner",
                "X-Actor-Permissions": "turn_taking:write,admin",
            },
            required_tier=RoleTier.VIEWER,
        )
    assert exc_info.value.status_code == 401
    assert exc_info.value.code == "UNAUTHENTICATED"

    resp = auth_error_response(exc_info.value, correlation_id="corr-401")
    assert resp.status_code == 401
    assert resp.headers["cache-control"] == "no-store"


def test_negative_tampered_and_expired_tokens_fail_401() -> None:
    """Tampered signature, wrong secret, wrong issuer/aud, or expired token MUST fail 401."""
    now = [1_700_000_000.0]
    guard = _make_guard(now)

    valid = mint_hmac_token(
        secret=TEST_SECRET,
        tenant_id="tenant-alpha",
        actor_id="alice",
        roles=["admin"],
        ttl_seconds=60,
        now=now[0],
    )
    tampered = valid[:-2] + ("AA" if not valid.endswith("AA") else "BB")
    with pytest.raises(AuthError) as exc_tamper:
        guard.authenticate_and_authorize(
            {"Authorization": f"Bearer {tampered}"},
            required_tier=RoleTier.VIEWER,
        )
    assert exc_tamper.value.status_code == 401

    wrong_aud = mint_hmac_token(
        secret=TEST_SECRET,
        tenant_id="tenant-alpha",
        actor_id="alice",
        roles=["admin"],
        audience="wrong-audience",
        now=now[0],
    )
    with pytest.raises(AuthError) as exc_aud:
        guard.authenticate_and_authorize(
            {"Authorization": f"Bearer {wrong_aud}"},
            required_tier=RoleTier.VIEWER,
        )
    assert exc_aud.value.status_code == 401

    now[0] += 120.0
    with pytest.raises(AuthError) as exc_exp:
        guard.authenticate_and_authorize(
            {"Authorization": f"Bearer {valid}"},
            required_tier=RoleTier.VIEWER,
        )
    assert exc_exp.value.status_code == 401


def test_negative_tenant_mismatch_and_header_mismatch_fail_403() -> None:
    """Contradictory X-Tenant-Id header or requested tenant_id MUST fail with 403."""
    now = [1_700_000_000.0]
    guard = _make_guard(now)
    bearer = mint_hmac_token(
        secret=TEST_SECRET,
        tenant_id="tenant-alpha",
        actor_id="alice",
        roles=["admin"],
        now=now[0],
    )

    with pytest.raises(AuthError) as exc_hdr:
        guard.authenticate_and_authorize(
            {"Authorization": f"Bearer {bearer}", "X-Tenant-Id": "tenant-beta"},
            required_tier=RoleTier.VIEWER,
        )
    assert exc_hdr.value.status_code == 403
    assert exc_hdr.value.code == "TENANT_HEADER_MISMATCH"

    with pytest.raises(AuthError) as exc_req:
        guard.authenticate_and_authorize(
            {"Authorization": f"Bearer {bearer}"},
            required_tier=RoleTier.VIEWER,
            requested_tenant_id="tenant-beta",
        )
    assert exc_req.value.status_code == 403
    assert exc_req.value.code == "TENANT_MISMATCH"


def test_negative_empty_roles_and_viewer_write_downgrade_fail_403() -> None:
    """Empty roles and viewer attempting editor/admin writes MUST fail with 403 FORBIDDEN_ROLE."""
    now = [1_700_000_000.0]
    guard = _make_guard(now)

    empty_roles_tok = mint_hmac_token(
        secret=TEST_SECRET,
        tenant_id="tenant-alpha",
        actor_id="ghost",
        roles=[],
        now=now[0],
    )
    with pytest.raises(AuthError) as exc_empty:
        guard.authenticate_and_authorize(
            {"Authorization": f"Bearer {empty_roles_tok}"},
            required_tier=RoleTier.VIEWER,
        )
    assert exc_empty.value.status_code == 403
    assert exc_empty.value.code == "FORBIDDEN_ROLE"

    viewer_tok = mint_hmac_token(
        secret=TEST_SECRET,
        tenant_id="tenant-alpha",
        actor_id="readonly",
        roles=["viewer"],
        now=now[0],
    )
    with pytest.raises(AuthError) as exc_write:
        guard.authenticate_and_authorize(
            {"Authorization": f"Bearer {viewer_tok}"},
            required_tier=RoleTier.EDITOR,
        )
    assert exc_write.value.status_code == 403
    assert exc_write.value.code == "FORBIDDEN_ROLE"
