"""Centralized fail-closed server-side authentication, tenant isolation, and RBAC guard.

Enforces real credential extraction ONLY:
- ``Authorization: Bearer <hmac-sha256-signed-token>``
- ``X-API-Key: <registered-api-key>``
- ``Cookie: live_call_session=<hmac-sha256-signed-token>``

NEVER trusts raw spoofable identity or role headers (``X-Tenant-Id``, ``X-Actor-Id``,
``X-Actor-Roles``, ``X-Actor-Permissions``). If ``X-Tenant-Id`` is supplied alongside valid
credentials, it is cross-checked against the authenticated principal's ``tenant_id`` and
rejected with ``403 TENANT_HEADER_MISMATCH`` on contradiction.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

from fastapi.responses import JSONResponse

from .env_config import require_secret

SESSION_COOKIE_NAME: str = "live_call_session"
DEFAULT_ISSUER: str = "live-call-auth"
DEFAULT_AUDIENCE: str = "live-call-api-v2"

VIEWER_ROLES: frozenset[str] = frozenset(
    {"viewer", "editor", "admin", "owner", "turn_taking:read", "turn_taking:write"}
)
EDITOR_ROLES: frozenset[str] = frozenset(
    {"editor", "admin", "owner", "turn_taking:write"}
)
ADMIN_ROLES: frozenset[str] = frozenset({"admin", "owner"})


class RoleTier(str, Enum):
    """Canonical RBAC access tiers enforced by the centralized auth guard."""

    VIEWER = "viewer"
    EDITOR = "editor"
    ADMIN = "admin"


TIER_ALLOWED_ROLES: dict[RoleTier, frozenset[str]] = {
    RoleTier.VIEWER: VIEWER_ROLES,
    RoleTier.EDITOR: EDITOR_ROLES,
    RoleTier.ADMIN: ADMIN_ROLES,
}


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified server-side caller identity extracted solely from cryptographic credentials."""

    tenant_id: str
    actor_id: str
    roles: frozenset[str]
    auth_method: str
    token_id: str | None = None


class AuthError(Exception):
    """Structured fail-closed authentication or authorization failure."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def auth_error_response(error: AuthError, correlation_id: str = "") -> JSONResponse:
    """Serialize an AuthError as a no-store JSON response."""
    return JSONResponse(
        status_code=error.status_code,
        content={
            "code": error.code,
            "message": error.message,
            "retryable": False,
            "degraded_fallback_used": False,
            "correlation_id": correlation_id,
            "details": {},
        },
        headers={"Cache-Control": "no-store"},
    )


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def mint_hmac_token(
    *,
    secret: str | bytes,
    tenant_id: str,
    actor_id: str,
    roles: list[str] | frozenset[str],
    ttl_seconds: int = 3600,
    issuer: str = DEFAULT_ISSUER,
    audience: str = DEFAULT_AUDIENCE,
    now: float | None = None,
    token_id: str | None = None,
) -> str:
    """Mint a compact HMAC-SHA256 signed JWT-style token (HS256)."""
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    issued_at = int(time.time() if now is None else now)
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": actor_id,
        "tenant_id": tenant_id,
        "roles": sorted(set(roles)),
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
    }
    if token_id:
        payload["jti"] = token_id

    header_b64 = _b64url_encode(
        json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    )
    payload_b64 = _b64url_encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(key, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


class _BoundedAuthCache:
    """Thread-safe bounded 60s TTL cache for verified principals."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 60.0,
        max_entries: int = 1024,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[float, AuthenticatedPrincipal]] = (
            OrderedDict()
        )

    def get(self, key: str) -> AuthenticatedPrincipal | None:
        now = self._clock()
        with self._lock:
            item = self._entries.get(key)
            if item is None:
                return None
            expires_at, principal = item
            if now >= expires_at:
                self._entries.pop(key, None)
                return None
            self._entries.move_to_end(key)
            return principal

    def set(self, key: str, principal: AuthenticatedPrincipal) -> None:
        expires_at = self._clock() + self._ttl
        with self._lock:
            self._entries[key] = (expires_at, principal)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)


class AuthRepositoryProtocol(Protocol):
    """Protocol for DB-backed API key and tenant membership lookup."""

    def lookup_api_key_by_hash(
        self, key_digest: str
    ) -> AuthenticatedPrincipal | None: ...

    def get_membership(
        self, tenant_id: str, actor_id: str
    ) -> tuple[str, frozenset[str]] | None: ...


class LiveCallAuthGuard:
    """Centralized fail-closed server-side authentication and RBAC guard."""

    def __init__(
        self,
        *,
        signing_secret: str | bytes | None = None,
        issuer: str = DEFAULT_ISSUER,
        audience: str = DEFAULT_AUDIENCE,
        api_keys: dict[str, AuthenticatedPrincipal] | None = None,
        auth_repo: AuthRepositoryProtocol | None = None,
        cache_ttl_seconds: float = 60.0,
        wall_clock: Callable[[], float] | None = None,
        monotonic_clock: Callable[[], float] | None = None,
    ) -> None:
        self._secret = require_secret(
            "LIVE_CALL_AUTH_SECRET", explicit_value=signing_secret
        )
        self._auth_repo = auth_repo
        self._issuer = issuer
        self._audience = audience
        self._wall_clock = wall_clock or time.time
        self._lock = threading.RLock()
        self._api_key_hashes: dict[str, AuthenticatedPrincipal] = {}
        self._cache = _BoundedAuthCache(
            ttl_seconds=cache_ttl_seconds,
            clock=monotonic_clock,
        )
        if api_keys:
            for key, principal in api_keys.items():
                self.register_api_key(key, principal)

    def register_api_key(
        self, raw_api_key: str, principal: AuthenticatedPrincipal
    ) -> None:
        """Register an API key stored strictly as a SHA-256 digest (never plaintext)."""
        cleaned = raw_api_key.strip()
        if not cleaned:
            raise ValueError("API key must be non-empty.")
        digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
        with self._lock:
            self._api_key_hashes[digest] = principal

    def _verify_hmac_token(
        self, token: str, auth_method: str
    ) -> AuthenticatedPrincipal:
        parts = token.split(".")
        if len(parts) != 3:
            raise AuthError(401, "UNAUTHENTICATED", "Malformed signed token.")

        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise AuthError(
                401, "UNAUTHENTICATED", "Invalid token signature encoding."
            ) from exc

        if not hmac.compare_digest(expected_sig, provided_sig):
            raise AuthError(
                401, "UNAUTHENTICATED", "Token signature verification failed."
            )

        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception as exc:
            raise AuthError(401, "UNAUTHENTICATED", "Corrupted token payload.") from exc

        if header.get("alg") != "HS256":
            raise AuthError(401, "UNAUTHENTICATED", "Unsupported token algorithm.")
        if payload.get("iss") != self._issuer or payload.get("aud") != self._audience:
            raise AuthError(
                401, "UNAUTHENTICATED", "Token issuer or audience mismatch."
            )

        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or self._wall_clock() >= float(exp):
            raise AuthError(401, "UNAUTHENTICATED", "Token has expired.")

        tenant_id = str(payload.get("tenant_id") or "").strip()
        actor_id = str(payload.get("sub") or "").strip()
        raw_roles = payload.get("roles")
        if not tenant_id or not actor_id or not isinstance(raw_roles, list):
            raise AuthError(
                401, "UNAUTHENTICATED", "Token missing required identity claims."
            )

        roles = frozenset(str(r).strip() for r in raw_roles if str(r).strip())
        return AuthenticatedPrincipal(
            tenant_id=tenant_id,
            actor_id=actor_id,
            roles=roles,
            auth_method=auth_method,
            token_id=str(payload["jti"]) if payload.get("jti") else None,
        )

    def _extract_principal(
        self,
        headers: Mapping[str, str],
        cookies: Mapping[str, str] | None = None,
    ) -> AuthenticatedPrincipal:
        normalized = {k.lower(): v for k, v in headers.items()}

        # 1. Authorization: Bearer <token>
        auth_header = normalized.get("authorization", "").strip()
        if auth_header:
            if not auth_header.lower().startswith("bearer "):
                raise AuthError(
                    401, "UNAUTHENTICATED", "Unsupported Authorization scheme."
                )
            token = auth_header[7:].strip()
            if not token:
                raise AuthError(401, "UNAUTHENTICATED", "Empty Bearer token.")
            cache_key = f"bearer:{hashlib.sha256(token.encode('utf-8')).hexdigest()}"
            cached = self._cache.get(cache_key)
            if cached is not None:
                return cached
            principal = self._verify_hmac_token(token, "bearer")
            self._cache.set(cache_key, principal)
            return principal

        # 2. X-API-Key: <key> (live DB lookup first, then optional registered keys)
        api_key = normalized.get("x-api-key", "").strip()
        if api_key:
            digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
            api_principal: AuthenticatedPrincipal | None = None
            if self._auth_repo is not None:
                api_principal = self._auth_repo.lookup_api_key_by_hash(digest)
            if api_principal is None:
                with self._lock:
                    api_principal = self._api_key_hashes.get(digest)
            if api_principal is None:
                raise AuthError(401, "UNAUTHENTICATED", "Invalid or revoked API key.")
            return api_principal

        # 3. Signed session cookie
        session_token = (cookies or {}).get(SESSION_COOKIE_NAME, "").strip()
        if session_token:
            cache_key = (
                f"cookie:{hashlib.sha256(session_token.encode('utf-8')).hexdigest()}"
            )
            cached = self._cache.get(cache_key)
            if cached is not None:
                return cached
            principal = self._verify_hmac_token(session_token, "session_cookie")
            self._cache.set(cache_key, principal)
            return principal

        # Fail closed even if raw spoofable headers (x-tenant-id, x-actor-id,
        # x-actor-roles, x-actor-permissions) are present.
        raise AuthError(
            401,
            "UNAUTHENTICATED",
            "Missing verifiable credentials (Bearer token, X-API-Key, or signed session cookie).",
        )

    def authenticate_and_authorize(
        self,
        headers: Mapping[str, str],
        *,
        required_tier: RoleTier,
        requested_tenant_id: str | None = None,
        cookies: Mapping[str, str] | None = None,
    ) -> AuthenticatedPrincipal:
        """Verify credentials, cross-check tenant isolation, and enforce RBAC fail-closed."""
        principal = self._extract_principal(headers, cookies=cookies)
        normalized = {k.lower(): v for k, v in headers.items()}

        # Cross-check X-Tenant-Id header if supplied
        header_tenant = normalized.get("x-tenant-id", "").strip()
        if header_tenant and header_tenant != principal.tenant_id:
            raise AuthError(
                403,
                "TENANT_HEADER_MISMATCH",
                "X-Tenant-Id header contradicts authenticated principal tenant.",
            )

        # Cross-check explicit requested tenant_id (path/body/query) if supplied
        if requested_tenant_id is not None:
            cleaned_req_tenant = requested_tenant_id.strip()
            if not cleaned_req_tenant or cleaned_req_tenant != principal.tenant_id:
                raise AuthError(
                    403,
                    "TENANT_MISMATCH",
                    "Requested tenant does not match authenticated principal tenant.",
                )

        # Cross-check live DB tenant membership when auth_repo is configured
        if self._auth_repo is not None and principal.auth_method in {
            "bearer",
            "session_cookie",
        }:
            membership = self._auth_repo.get_membership(
                principal.tenant_id, principal.actor_id
            )
            if membership is not None:
                status, db_roles = membership
                if status != "active":
                    raise AuthError(
                        403,
                        "MEMBERSHIP_SUSPENDED",
                        "Tenant membership is suspended or inactive.",
                    )
                principal = AuthenticatedPrincipal(
                    tenant_id=principal.tenant_id,
                    actor_id=principal.actor_id,
                    roles=principal.roles & db_roles if db_roles else frozenset(),
                    auth_method=principal.auth_method,
                    token_id=principal.token_id,
                )

        # Fail-closed RBAC: empty roles MUST always fail with 403 FORBIDDEN_ROLE
        allowed = TIER_ALLOWED_ROLES[required_tier]
        if not principal.roles or not (principal.roles & allowed):
            raise AuthError(
                403,
                "FORBIDDEN_ROLE",
                f"Operation requires role tier '{required_tier.value}'.",
            )

        return principal
