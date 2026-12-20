"""Centralized fail-closed authentication, tenant isolation, and RBAC guard."""

from __future__ import annotations

from .live_call_auth import (
    ADMIN_ROLES,
    EDITOR_ROLES,
    SESSION_COOKIE_NAME,
    VIEWER_ROLES,
    AuthenticatedPrincipal,
    AuthError,
    LiveCallAuthGuard,
    RoleTier,
    auth_error_response,
    mint_hmac_token,
)

__all__ = [
    "ADMIN_ROLES",
    "EDITOR_ROLES",
    "SESSION_COOKIE_NAME",
    "VIEWER_ROLES",
    "AuthError",
    "AuthenticatedPrincipal",
    "LiveCallAuthGuard",
    "RoleTier",
    "auth_error_response",
    "mint_hmac_token",
]
