"""Regression tests for R27-F71 Offline Air-Gapped Tactical LAN SFU Mode."""

from __future__ import annotations

import secrets
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f71_airgapped_tactical_lan_sfu import (
    API_BASE_PATH,
    UI_BASE_PATH,
    AirGappedLanSfuRepository,
    create_f71_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, str, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32)
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f71.sqlite3"
    app = create_f71_app(db_path=db_path, auth_guard=guard, seal_secret=seal_secret)
    return TestClient(app), auth_repo, seal_secret, db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f71_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f71_zero_wan_crud_degraded_and_isolation(tmp_path: Path) -> None:
    client, auth_repo, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(auth_repo, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(auth_repo, "tenant-b", RoleTier.ADMIN)

    # Unauthenticated rejected
    assert client.get(f"{API_BASE_PATH}/rooms").status_code == 401

    # Public WAN CIDR rejected (403 ZERO_WAN_EGRESS_VIOLATION)
    bad_cidr = client.post(
        f"{API_BASE_PATH}/rooms",
        json={"name": "bad-wan", "lan_subnet_cidr": "8.8.8.0/24"},
        headers=admin_a,
    )
    assert bad_cidr.status_code == 403
    assert bad_cidr.json()["code"] == "ZERO_WAN_EGRESS_VIOLATION"
    assert bad_cidr.headers.get("cache-control") == "no-store"

    # Public external STT hostname rejected (403 ZERO_WAN_EGRESS_VIOLATION)
    bad_stt = client.post(
        f"{API_BASE_PATH}/rooms",
        json={"name": "bad-stt", "local_stt_endpoint": "https://api.example.com/stt"},
        headers=admin_a,
    )
    assert bad_stt.status_code == 403
    assert bad_stt.json()["code"] == "ZERO_WAN_EGRESS_VIOLATION"

    # Public external TTS IP rejected (403 ZERO_WAN_EGRESS_VIOLATION)
    bad_tts = client.post(
        f"{API_BASE_PATH}/rooms",
        json={"name": "bad-tts", "local_tts_endpoint": "http://1.1.1.1:8082"},
        headers=admin_a,
    )
    assert bad_tts.status_code == 403
    assert bad_tts.json()["code"] == "ZERO_WAN_EGRESS_VIOLATION"

    # Disabling external_egress_blocked rejected (403 ZERO_WAN_EGRESS_VIOLATION)
    bad_egress = client.post(
        f"{API_BASE_PATH}/rooms",
        json={"name": "bad-egress", "external_egress_blocked": False},
        headers=admin_a,
    )
    assert bad_egress.status_code == 403
    assert bad_egress.json()["code"] == "ZERO_WAN_EGRESS_VIOLATION"

    # Impossible NTP mode when ntp_available=False rejected (400)
    bad_clock = client.post(
        f"{API_BASE_PATH}/rooms",
        json={
            "name": "bad-clock",
            "ntp_available": False,
            "clock_sync_mode": "lan_ntp_sync",
        },
        headers=admin_a,
    )
    assert bad_clock.status_code == 400
    assert bad_clock.json()["code"] == "INVALID_CLOCK_SYNC_MODE"

    # Minimal payload succeeds using air-gapped defaults + local_monotonic_clock_sync
    created = client.post(
        f"{API_BASE_PATH}/rooms",
        json={"name": "cmd-alpha"},
        headers={**admin_a, "Idempotency-Key": "idem-f71-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    item = created.json()["item"]
    room_id = item["id"]
    assert item["lan_subnet_cidr"] == "10.42.0.0/24"
    assert item["mdns_service_name"] == "_livecall-sfu._udp.local"
    assert item["local_stt_endpoint"] == "http://10.42.0.10:8081"
    assert item["local_tts_endpoint"] == "http://10.42.0.11:8082"
    assert item["ntp_available"] is False
    assert item["clock_sync_mode"] == "local_monotonic_clock_sync"
    assert item["max_lan_peers"] == 32
    assert item["external_egress_blocked"] is True
    assert created.json()["degraded_mode"] is False
    assert created.json()["effective_mode"] == "normal"

    # Idempotent replay returns identical room
    replay = client.post(
        f"{API_BASE_PATH}/rooms",
        json={"name": "cmd-alpha"},
        headers={**admin_a, "Idempotency-Key": "idem-f71-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == room_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/rooms/{room_id}", headers=admin_b).status_code
        == 404
    )

    # Register LAN peer (private OK, WAN rejected 403)
    bad_peer = client.post(
        f"{API_BASE_PATH}/rooms/{room_id}/peers",
        json={"callsign": "ROGUE", "peer_ip": "203.0.113.5"},
        headers=admin_a,
    )
    assert bad_peer.status_code == 403
    assert bad_peer.json()["code"] == "ZERO_WAN_EGRESS_VIOLATION"

    peer_ok = client.post(
        f"{API_BASE_PATH}/rooms/{room_id}/peers",
        json={"callsign": "ALPHA-1", "peer_ip": "10.42.0.25"},
        headers=admin_a,
    )
    assert peer_ok.status_code == 201
    assert peer_ok.json()["clock_sync_mode"] == "local_monotonic_clock_sync"
    assert peer_ok.json()["degraded_mode"] is False
    assert peer_ok.json()["effective_mode"] == "normal"

    # Enable degraded mode -> persists across restart & sets lan_monotonic_clock_hold
    tog = client.post(
        f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
    )
    assert tog.status_code == 200
    assert tog.json()["degraded_mode"] is True
    assert tog.json()["effective_mode"] == "lan_monotonic_clock_hold"

    restarted = AirGappedLanSfuRepository(db_path, seal_secret.encode("utf-8"))
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    peer_deg = client.post(
        f"{API_BASE_PATH}/rooms/{room_id}/peers",
        json={"callsign": "ALPHA-2", "peer_ip": "192.168.10.12"},
        headers=admin_a,
    )
    assert peer_deg.status_code == 201
    assert peer_deg.json()["degraded_mode"] is True
    assert peer_deg.json()["effective_mode"] == "lan_monotonic_clock_hold"

    # Optimistic locking PATCH -> enable ntp_available switches to lan_ntp_sync; stale -> 409
    patched = client.patch(
        f"{API_BASE_PATH}/rooms/{room_id}",
        json={
            "expected_version": item["version"],
            "ntp_available": True,
            "local_stt_endpoint": "http://stt-box.local:8081",
        },
        headers=admin_a,
    )
    assert patched.status_code == 200
    assert patched.json()["item"]["clock_sync_mode"] == "lan_ntp_sync"
    assert patched.json()["item"]["local_stt_endpoint"] == "http://stt-box.local:8081"
    assert patched.json()["effective_mode"] == "lan_monotonic_clock_hold"

    stale = client.patch(
        f"{API_BASE_PATH}/rooms/{room_id}",
        json={"expected_version": item["version"], "name": "stale"},
        headers=admin_a,
    )
    assert stale.status_code == 409
    assert stale.json()["code"] == "VERSION_CONFLICT"

    # PATCH zero-WAN violation rejected
    patch_wan = client.patch(
        f"{API_BASE_PATH}/rooms/{room_id}",
        json={
            "expected_version": patched.json()["item"]["version"],
            "external_egress_blocked": False,
        },
        headers=admin_a,
    )
    assert patch_wan.status_code == 403
    assert patch_wan.json()["code"] == "ZERO_WAN_EGRESS_VIOLATION"

    # List pagination, health, degraded GET, UI, SSE, ledger & ledger/verify
    listing = client.get(f"{API_BASE_PATH}/rooms?limit=1&offset=0", headers=admin_a)
    assert listing.status_code == 200
    assert listing.headers.get("cache-control") == "no-store"
    assert len(listing.json()["items"]) == 1
    assert listing.json()["effective_mode"] == "lan_monotonic_clock_hold"

    health = client.get(f"{API_BASE_PATH}/health", headers=admin_a)
    assert health.status_code == 200
    assert health.json()["degraded_mode"] is True
    assert health.json()["effective_mode"] == "lan_monotonic_clock_hold"

    degraded_get = client.get(f"{API_BASE_PATH}/degraded-mode", headers=admin_a)
    assert degraded_get.status_code == 200
    assert degraded_get.json()["degraded_mode"] is True
    assert degraded_get.json()["effective_mode"] == "lan_monotonic_clock_hold"

    ui = client.get(UI_BASE_PATH, headers=admin_a)
    assert ui.status_code == 200
    assert "PATCH" in ui.text and "DELETE" in ui.text

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=admin_a)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=admin_a)
    assert ledger.status_code == 200
    assert len(ledger.json()["entries"]) >= 4

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=admin_a)
    assert verify.status_code == 200
    assert verify.json()["verified"] is True

    # Delete cascades f71_lan_peers while preserving f71_usage_ledger
    assert (
        client.delete(f"{API_BASE_PATH}/rooms/{room_id}", headers=admin_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/rooms/{room_id}", headers=admin_a).status_code
        == 404
    )
    with sqlite3.connect(db_path) as conn:
        remaining_peers = conn.execute(
            "SELECT COUNT(*) FROM f71_lan_peers WHERE room_id = ?",
            (room_id,),
        ).fetchone()[0]
        ledger_count = conn.execute(
            "SELECT COUNT(*) FROM f71_usage_ledger WHERE tenant_id = ?",
            ("tenant-a",),
        ).fetchone()[0]
    assert remaining_peers == 0
    assert ledger_count >= 5


def test_f71_link_local_and_mdns_happy_path(tmp_path: Path) -> None:
    client, auth_repo, _seal_secret, _db_path = _setup(tmp_path)
    editor = _headers(auth_repo, "tenant-ll", RoleTier.EDITOR)

    created = client.post(
        f"{API_BASE_PATH}/rooms",
        json={
            "name": "field-kit-02",
            "lan_subnet_cidr": "169.254.10.0/24",
            "mdns_service_name": "_tactical-sfu._udp.local",
            "local_stt_endpoint": "http://whisper-node.local:8081",
            "local_tts_endpoint": "ws://piper-node.local:8082",
            "ntp_available": True,
        },
        headers=editor,
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["clock_sync_mode"] == "lan_ntp_sync"
    assert item["lan_subnet_cidr"] == "169.254.10.0/24"
