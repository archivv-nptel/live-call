"""Positive and negative regression tests for R27-F16 OpenAPI/gRPC & Typed Client SDKs."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f16_openapi_sdks import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_openapi_sdks_app,
)

_AUTH_SECRET = "test-f16-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f16-seal-signing-secret-0123456789abcdef"

_SAMPLE_OPENAPI: dict[str, Any] = {
    "openapi": "3.1.0",
    "info": {"title": "Live Call Core API", "version": "1.0.0"},
    "paths": {
        "/v1/calls": {
            "get": {"operationId": "listCalls"},
            "post": {"operationId": "createCall"},
        },
        "/v1/calls/{id}": {
            "get": {"operationId": "getCall"},
        },
    },
}

_SAMPLE_PROTO = (
    'syntax = "proto3";\n'
    "package sonora.livecall.v1;\n"
    "service LiveCallService {\n"
    "  rpc GetCall (GetCallRequest) returns (GetCallResponse);\n"
    "}\n"
)


def _make_client(tmp_path: Path) -> tuple[TestClient, LiveCallAuthGuard]:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_openapi_sdks_app(
        db_path=tmp_path / "r27_f16.sqlite3",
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


def test_f16_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_openapi_sdks_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f16_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/contracts").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f16_contract_freeze_sdk_codegen_and_isolation(tmp_path: Path) -> None:
    client, guard = _make_client(tmp_path)
    ed_a = _headers(guard, "tenant-a", RoleTier.EDITOR)
    adm_a = _headers(guard, "tenant-a", RoleTier.ADMIN)
    ed_b = _headers(guard, "tenant-b", RoleTier.EDITOR)

    # Create frozen contract with idempotency
    r1 = client.post(
        f"{API_BASE_PATH}/contracts",
        headers={**ed_a, "Idempotency-Key": "idem-f16-1"},
        json={
            "contract_name": "live-call-core",
            "semver": "1.0.0",
            "openapi_spec": _SAMPLE_OPENAPI,
            "grpc_proto_idl": _SAMPLE_PROTO,
            "scopes": ["calls:read", "calls:write"],
        },
    )
    assert r1.status_code == 201
    assert r1.headers["cache-control"] == "no-store"
    item = r1.json()["item"]
    contract_id = item["id"]
    assert len(item["frozen_sha256"]) == 64

    # Idempotent replay returns identical contract ID
    r1_dup = client.post(
        f"{API_BASE_PATH}/contracts",
        headers={**ed_a, "Idempotency-Key": "idem-f16-1"},
        json={
            "contract_name": "live-call-core",
            "semver": "1.0.0",
            "openapi_spec": _SAMPLE_OPENAPI,
            "grpc_proto_idl": _SAMPLE_PROTO,
        },
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == contract_id

    # Cross-tenant isolation (404)
    assert (
        client.get(f"{API_BASE_PATH}/contracts/{contract_id}", headers=ed_b).status_code
        == 404
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/contracts/{contract_id}/sdks", headers=ed_b
        ).status_code
        == 404
    )

    # Deterministic typed SDK generation across Python, TypeScript, and Go
    py_sdk = client.post(
        f"{API_BASE_PATH}/contracts/{contract_id}/sdks",
        headers=ed_a,
        json={"target_lang": "python"},
    )
    assert py_sdk.status_code == 201
    py_data = py_sdk.json()["sdk"]
    assert "class LiveCallCoreClient:" in py_data["generated_code"]
    assert "def list_calls(" in py_data["generated_code"]
    assert item["frozen_sha256"] in py_data["generated_code"]
    assert (
        py_data["sha256_digest"]
        == hashlib.sha256(py_data["generated_code"].encode("utf-8")).hexdigest()
    )

    ts_sdk = client.post(
        f"{API_BASE_PATH}/contracts/{contract_id}/sdks",
        headers=ed_a,
        json={"target_lang": "typescript"},
    )
    assert ts_sdk.status_code == 201
    assert "export class LiveCallCoreClient" in ts_sdk.json()["sdk"]["generated_code"]
    assert "listCalls(" in ts_sdk.json()["sdk"]["generated_code"]

    go_sdk = client.post(
        f"{API_BASE_PATH}/contracts/{contract_id}/sdks",
        headers=ed_a,
        json={"target_lang": "go"},
    )
    assert go_sdk.status_code == 201
    assert "type LiveCallCoreClient struct" in go_sdk.json()["sdk"]["generated_code"]
    assert "ListCalls()" in go_sdk.json()["sdk"]["generated_code"]

    listed_sdks = client.get(
        f"{API_BASE_PATH}/contracts/{contract_id}/sdks", headers=ed_a
    )
    assert listed_sdks.status_code == 200
    assert len(listed_sdks.json()["items"]) == 3

    # Reject breaking removal of frozen OpenAPI paths with 409
    breaking_patch = client.patch(
        f"{API_BASE_PATH}/contracts/{contract_id}",
        headers=ed_a,
        json={
            "expected_version": 1,
            "openapi_spec": {
                "openapi": "3.1.0",
                "paths": {"/v1/calls": {"get": {"operationId": "listCalls"}}},
            },
        },
    )
    assert breaking_patch.status_code == 409
    assert breaking_patch.json()["code"] == "BREAKING_CONTRACT_CHANGE"

    # Optimistic lock conflict (409)
    stale_patch = client.patch(
        f"{API_BASE_PATH}/contracts/{contract_id}",
        headers=ed_a,
        json={"expected_version": 99, "semver": "1.1.0"},
    )
    assert stale_patch.status_code == 409
    assert stale_patch.json()["code"] == "OPTIMISTIC_LOCK_CONFLICT"

    # Non-breaking additive contract update succeeds and bumps version
    additive_spec = {
        **_SAMPLE_OPENAPI,
        "paths": {
            **_SAMPLE_OPENAPI["paths"],
            "/v1/calls/{id}/recordings": {"get": {"operationId": "listCallRecordings"}},
        },
    }
    ok_patch = client.patch(
        f"{API_BASE_PATH}/contracts/{contract_id}",
        headers=ed_a,
        json={
            "expected_version": 1,
            "semver": "1.1.0",
            "openapi_spec": additive_spec,
        },
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["semver"] == "1.1.0"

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

    # Cascading delete without resurrection (404)
    assert (
        client.delete(
            f"{API_BASE_PATH}/contracts/{contract_id}", headers=ed_a
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/contracts/{contract_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/contracts/{contract_id}/sdks", headers=ed_a
        ).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/contracts/{contract_id}", headers=ed_a
        ).status_code
        == 404
    )


def test_f16_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
