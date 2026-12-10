"""HTTP API server and agent client for Live Call per-minute credit billing."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from billing.providers import (
    handle_razorpay_event,
    handle_stripe_event,
    verify_razorpay_signature,
    verify_stripe_signature,
)
from billing.wallet import CreditWallet, PLANS


def create_billing_server(
    wallet: CreditWallet,
    host: str = "127.0.0.1",
    port: int = 8095,
    admin_api_key: str = "",
    stripe_webhook_secret: str = "",
    razorpay_webhook_secret: str = "",
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer exposing wallet and webhook routes."""

    class BillingHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or "0")
            return self.rfile.read(length) if length > 0 else b""

        def _check_admin_auth(self) -> bool:
            if not admin_api_key:
                return True
            auth = self.headers.get("Authorization", "")
            return auth == f"Bearer {admin_api_key}"

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path == "/health":
                self._send_json(HTTPStatus.OK, {"status": "ok"})
                return
            if path == "/v1/plans":
                self._send_json(
                    HTTPStatus.OK,
                    {"plans": [asdict(spec) for spec in PLANS.values()]},
                )
                return
            if not self._check_admin_auth():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return
            parts = path.strip("/").split("/")
            if len(parts) == 4 and parts[0] == "v1" and parts[1] == "accounts" and parts[3] == "balance":
                acct = wallet.get_account(parts[2])
                if acct is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "account_not_found"})
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "account": acct,
                        "ledger": wallet.list_ledger(parts[2], limit=20),
                    },
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/")
            raw = self._read_body()

            if path == "/v1/webhooks/stripe":
                sig = self.headers.get("Stripe-Signature", "")
                if not verify_stripe_signature(raw, sig, stripe_webhook_secret):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_signature"})
                    return
                try:
                    result = handle_stripe_event(wallet, json.loads(raw.decode("utf-8")))
                except (ValueError, json.JSONDecodeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/v1/webhooks/razorpay":
                sig = self.headers.get("X-Razorpay-Signature", "")
                if not verify_razorpay_signature(raw, sig, razorpay_webhook_secret):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_signature"})
                    return
                try:
                    result = handle_razorpay_event(wallet, json.loads(raw.decode("utf-8")))
                except (ValueError, json.JSONDecodeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, result)
                return

            if not self._check_admin_auth():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return

            try:
                data = json.loads(raw.decode("utf-8")) if raw else {}
            except json.JSONDecodeError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            try:
                if path == "/v1/accounts":
                    acct = wallet.get_or_create_account(
                        account_id=str(data["account_id"]),
                        email=str(data.get("email", "")),
                        plan_id=str(data.get("plan_id", "free")),
                        initial_credits_cents=data.get("initial_credits_cents"),
                    )
                    self._send_json(HTTPStatus.CREATED, {"account": acct})
                elif path == "/v1/credits/topup":
                    res = wallet.credit_account(
                        account_id=str(data["account_id"]),
                        amount_cents=int(data["amount_cents"]),
                        reason=str(data.get("reason", "manual_topup")),
                        idempotency_key=data.get("idempotency_key"),
                    )
                    self._send_json(HTTPStatus.OK, res)
                elif path == "/v1/calls/authorize":
                    res = wallet.authorize_call(str(data["account_id"]))
                    code = HTTPStatus.OK if res["allowed"] else HTTPStatus.PAYMENT_REQUIRED
                    self._send_json(code, res)
                elif path == "/v1/calls/start":
                    res = wallet.start_call(
                        call_id=str(data["call_id"]),
                        account_id=str(data["account_id"]),
                        room_name=str(data["room_name"]),
                    )
                    code = HTTPStatus.OK if res["started"] else HTTPStatus.PAYMENT_REQUIRED
                    self._send_json(code, res)
                elif path == "/v1/calls/heartbeat":
                    res = wallet.heartbeat_call(
                        call_id=str(data["call_id"]),
                        elapsed_seconds=int(data["elapsed_seconds"]),
                    )
                    self._send_json(HTTPStatus.OK, res)
                elif path == "/v1/calls/end":
                    res = wallet.end_call(
                        call_id=str(data["call_id"]),
                        duration_seconds=int(data["duration_seconds"]),
                    )
                    self._send_json(HTTPStatus.OK, res)
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            except (KeyError, ValueError, TypeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    return ThreadingHTTPServer((host, port), BillingHandler)


class BillingClient:
    """Minimal stdlib client for deploy/starter_agent.py to meter calls and enforce zero-balance cutoffs."""

    def __init__(self, base_url: str, admin_api_key: str = "") -> None:
        self.base_url = base_url.rstrip("/")
        self.admin_api_key = admin_api_key

    def _post(self, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        headers = {"Content-Type": "application/json"}
        if self.admin_api_key:
            headers["Authorization"] = f"Bearer {self.admin_api_key}"
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def start_call(self, call_id: str, account_id: str, room_name: str) -> dict[str, Any]:
        _, body = self._post(
            "/v1/calls/start",
            {"call_id": call_id, "account_id": account_id, "room_name": room_name},
        )
        return body

    def heartbeat_call(self, call_id: str, elapsed_seconds: int) -> dict[str, Any]:
        _, body = self._post(
            "/v1/calls/heartbeat",
            {"call_id": call_id, "elapsed_seconds": elapsed_seconds},
        )
        return body

    def end_call(self, call_id: str, duration_seconds: int) -> dict[str, Any]:
        _, body = self._post(
            "/v1/calls/end",
            {"call_id": call_id, "duration_seconds": duration_seconds},
        )
        return body


if __name__ == "__main__":
    db_path = os.getenv("BILLING_DB_PATH", "live_call_billing.db")
    host = os.getenv("BILLING_HOST", "0.0.0.0")
    port = int(os.getenv("BILLING_PORT", "8095"))
    srv = create_billing_server(
        wallet=CreditWallet(db_path),
        host=host,
        port=port,
        admin_api_key=os.getenv("BILLING_ADMIN_KEY", ""),
        stripe_webhook_secret=os.getenv("STRIPE_WEBHOOK_SECRET", ""),
        razorpay_webhook_secret=os.getenv("RAZORPAY_WEBHOOK_SECRET", ""),
    )
    print(f"Live Call billing server listening on http://{host}:{port}")
    srv.serve_forever()
