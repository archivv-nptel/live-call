"""Positive and negative regression tests for R27-F23 Embedded Analytics."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f23_embedded_analytics import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_embedded_analytics_app,
)
from core.r27_f23_embedded_analytics.service import verify_embed_jwt

_AUTH_SECRET = "test-f23-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f23-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> tuple[TestClient, Path]:
    db_path = tmp_path / "r27_f23.sqlite3"
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_embedded_analytics_app(
        db_path=db_path,
        auth_guard=guard,
        seal_secret=_SEAL_SECRET,
    )
    return TestClient(app), db_path


def _headers(tenant: str, tier: RoleTier) -> dict[str, str]:
    token = mint_hmac_token(
        secret=_AUTH_SECRET,
        actor_id=f"user-{tenant}",
        tenant_id=tenant,
        roles=[tier.value],
    )
    return {"Authorization": f"Bearer {token}"}


def test_f23_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_embedded_analytics_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f23_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/dashboards").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f23_crud_embed_token_isolation_and_cascade(tmp_path: Path) -> None:
    client, db_path = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/dashboards",
        headers={**ed_a, "Idempotency-Key": "idem-f23-1"},
        json={
            "dashboard_name": "exec-overview",
            "cron_expr": "0 * * * *",
            "widget_ids": ["calls-total", "sla-pct"],
            "embed_ttl_sec": 900,
        },
    )
    assert r1.status_code == 201
    dash_id = r1.json()["item"]["id"]

    # Idempotency deduplication
    r1_dup = client.post(
        f"{API_BASE_PATH}/dashboards",
        headers={**ed_a, "Idempotency-Key": "idem-f23-1"},
        json={"dashboard_name": "exec-overview"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == dash_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/dashboards/{dash_id}", headers=ed_b).status_code
        == 404
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/dashboards/{dash_id}/embed-token",
            headers=ed_b,
            json={"issued_to": "evil-portal"},
        ).status_code
        == 404
    )

    # TTL bounds validation (60..3600s)
    assert (
        client.post(
            f"{API_BASE_PATH}/dashboards/{dash_id}/embed-token",
            headers=ed_a,
            json={"issued_to": "portal", "ttl_sec": 30},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/dashboards/{dash_id}/embed-token",
            headers=ed_a,
            json={"issued_to": "portal", "ttl_sec": 7200},
        ).status_code
        == 422
    )

    # Signed embed token minting, constant-time verification & hashed storage
    tok_res = client.post(
        f"{API_BASE_PATH}/dashboards/{dash_id}/embed-token",
        headers=ed_a,
        json={"issued_to": "exec-portal", "ttl_sec": 600},
    )
    assert tok_res.status_code == 201
    emb = tok_res.json()["embed_token"]
    raw_token = emb["token"]
    expected_sha = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    assert emb["token_sha256"] == expected_sha

    claims = verify_embed_jwt(raw_token, secret=_SEAL_SECRET.encode("utf-8"))
    assert claims["tenant_id"] == "tenant-a"
    assert claims["schedule_id"] == dash_id
    assert claims["sub"] == "exec-portal"

    # Tampered signature rejected
    tampered = raw_token[:-1] + ("A" if raw_token[-1] != "A" else "B")
    with pytest.raises(ValueError, match="INVALID_JWT_SIGNATURE"):
        verify_embed_jwt(tampered, secret=_SEAL_SECRET.encode("utf-8"))

    # Expired token rejected
    with pytest.raises(ValueError, match="JWT_EXPIRED"):
        verify_embed_jwt(
            raw_token,
            secret=_SEAL_SECRET.encode("utf-8"),
            now_epoch=emb["expires_at_epoch"] + 1,
        )

    # Raw token is never stored in DB, only token_sha256
    with sqlite3.connect(str(db_path)) as conn:
        row = conn.execute(
            "SELECT token_sha256 FROM live_call_embed_tokens_f23 WHERE id = ?",
            (emb["id"],),
        ).fetchone()
    assert row is not None
    assert row[0] == expected_sha
    assert row[0] != raw_token

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/dashboards/{dash_id}",
            headers=ed_a,
            json={"expected_version": 99, "dashboard_name": "stale-write"},
        ).status_code
        == 409
    )
    ok_upd = client.patch(
        f"{API_BASE_PATH}/dashboards/{dash_id}",
        headers=ed_a,
        json={"expected_version": 1, "dashboard_name": "exec-overview-v2"},
    )
    assert ok_upd.status_code == 200
    assert ok_upd.json()["item"]["dashboard_name"] == "exec-overview-v2"
    assert ok_upd.json()["item"]["version"] == 2

    # Per-tenant degraded mode isolation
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

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/dashboards/{dash_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/dashboards/{dash_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/dashboards/{dash_id}", headers=ed_a).status_code
        == 404
    )
    with sqlite3.connect(str(db_path)) as conn:
        cnt = conn.execute(
            "SELECT COUNT(*) FROM live_call_embed_tokens_f23 WHERE schedule_id = ?",
            (dash_id,),
        ).fetchone()[0]
    assert cnt == 0


def test_f23_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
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
