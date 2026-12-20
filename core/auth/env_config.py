"""Validated fail-closed environment configuration for Live Call production services.

Zero hardcoded fallback secrets are permitted in production runtime. Both
``LIVE_CALL_AUTH_SECRET`` and ``LIVE_CALL_SEAL_SECRET`` must be explicitly supplied
with at least 32 characters (256-bit minimum entropy floor).
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

MIN_SECRET_LENGTH: int = 32


class ConfigValidationError(RuntimeError):
    """Raised fail-closed when required runtime environment configuration is missing or weak."""


def require_secret(
    env_var: str,
    *,
    explicit_value: str | bytes | None = None,
    environ: Mapping[str, str] | None = None,
    min_length: int = MIN_SECRET_LENGTH,
) -> bytes:
    """Resolve and validate a cryptographic secret fail-closed (zero hardcoded defaults)."""
    if explicit_value is not None:
        raw_bytes = (
            explicit_value.encode("utf-8")
            if isinstance(explicit_value, str)
            else bytes(explicit_value)
        )
        if len(raw_bytes.strip()) < min_length:
            raise ConfigValidationError(
                f"Secret for {env_var} must be at least {min_length} bytes."
            )
        return raw_bytes

    source = os.environ if environ is None else environ
    value = source.get(env_var, "").strip()
    if not value:
        raise ConfigValidationError(
            f"Missing required environment variable {env_var}; hardcoded fallback secrets are forbidden."
        )
    encoded = value.encode("utf-8")
    if len(encoded) < min_length:
        raise ConfigValidationError(
            f"Environment variable {env_var} must be at least {min_length} bytes."
        )
    return encoded


@dataclass(frozen=True)
class LiveCallEnvConfig:
    """Validated runtime composition-root configuration."""

    auth_secret: bytes
    seal_secret: bytes
    data_dir: Path
    issuer: str = "live-call-auth"
    audience: str = "live-call-api-v2"

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> LiveCallEnvConfig:
        source = os.environ if environ is None else environ
        auth_secret = require_secret("LIVE_CALL_AUTH_SECRET", environ=source)
        seal_secret = require_secret("LIVE_CALL_SEAL_SECRET", environ=source)
        raw_data_dir = source.get("LIVE_CALL_DATA_DIR", "").strip()
        if not raw_data_dir:
            raise ConfigValidationError(
                "Missing required environment variable LIVE_CALL_DATA_DIR."
            )
        return cls(
            auth_secret=auth_secret,
            seal_secret=seal_secret,
            data_dir=Path(raw_data_dir),
            issuer=source.get("LIVE_CALL_AUTH_ISSUER", "live-call-auth").strip()
            or "live-call-auth",
            audience=source.get("LIVE_CALL_AUTH_AUDIENCE", "live-call-api-v2").strip()
            or "live-call-api-v2",
        )
