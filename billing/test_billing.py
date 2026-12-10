"""Focused unit and HTTP integration tests for the Live Call billing module."""

from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

from billing.providers import (
    handle_razorpay_event,
    handle_stripe_event,
    verify_razorpay_signature,
    verify_stripe_signature,
)
from billing.server import BillingClient, create_billing_server
from billing.wallet import CreditWallet


def _sign_stripe(payload: bytes, signing_key: str, ts: int | None = None) -> str:
    timestamp = int(time.time()) if ts is None else ts
    sig = hmac.new(
        signing_key.encode("utf-8"),
        f"{timestamp}.".encode("utf-8") + payload,
        hashlib.sha256,
    ).hexdigest()
    return f"t={timestamp},v1={sig}"


def _sign_razorpay(payload: bytes, signing_key: str) -> str:
    return hmac.new(signing_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


class TestCreditWallet(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.wallet = CreditWallet(Path(self.tmpdir.name) / "billing.db")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_account_credit_topup_and_idempotency(self) -> None:
        acct = self.wallet.get_or_create_account("acct_1")
        self.assertEqual(acct["balance_cents"], 100)
        first = self.wallet.credit_account(
            "acct_1", 500, "topup", idempotency_key="tx_001"
        )
        self.assertFalse(first["duplicate"])
        self.assertEqual(first["account"]["balance_cents"], 600)
        second = self.wallet.credit_account(
            "acct_1", 500, "topup", idempotency_key="tx_001"
        )
        self.assertTrue(second["duplicate"])
        self.assertEqual(second["account"]["balance_cents"], 600)

    def test_call_metering_zero_balance_and_concurrency(self) -> None:
        self.wallet.get_or_create_account(
            "acct_low", plan_id="free", initial_credits_cents=40
        )
        started = self.wallet.start_call("call_1", "acct_low", "room_1")
        self.assertTrue(started["started"])

        blocked = self.wallet.start_call("call_2", "acct_low", "room_2")
        self.assertFalse(blocked["started"])
        self.assertEqual(blocked["reason"], "concurrency_limit_reached")

        hb = self.wallet.heartbeat_call("call_1", elapsed_seconds=61)
        self.assertTrue(hb["should_terminate"])
        self.assertEqual(hb["reason"], "zero_balance")

        ended = self.wallet.end_call("call_1", duration_seconds=61)
        self.assertEqual(ended["billed_cents"], 40)
        self.assertEqual(ended["balance_cents"], 0)

        dup = self.wallet.end_call("call_1", duration_seconds=61)
        self.assertTrue(dup["duplicate"])
        self.assertEqual(dup["balance_cents"], 0)

        denied = self.wallet.authorize_call("acct_low")
        self.assertFalse(denied["allowed"])
        self.assertEqual(denied["reason"], "insufficient_credits")

    def test_stripe_and_razorpay_webhooks(self) -> None:
        k1 = "k1"
        stripe_event = {
            "id": "evt_stripe_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "amount_total": 4900,
                    "metadata": {"account_id": "acct_s", "plan_id": "starter"},
                }
            },
        }
        raw_s = json.dumps(stripe_event).encode("utf-8")
        sig_s = _sign_stripe(raw_s, k1)
        self.assertTrue(verify_stripe_signature(raw_s, sig_s, k1))
        self.assertFalse(verify_stripe_signature(raw_s, "t=1,v1=bad", k1))

        res_s = handle_stripe_event(self.wallet, stripe_event)
        self.assertTrue(res_s["processed"])
        self.assertEqual(res_s["plan_id"], "starter")
        self.assertEqual(res_s["balance_cents"], 5000)

        dup_s = handle_stripe_event(self.wallet, stripe_event)
        self.assertTrue(dup_s["duplicate"])

        k2 = "k2"
        rzp_event = {
            "id": "evt_rzp_1",
            "event": "payment.captured",
            "payload": {
                "payment": {
                    "entity": {
                        "id": "pay_123",
                        "amount": 2500,
                        "notes": {"account_id": "acct_s", "credits_cents": 2500},
                    }
                }
            },
        }
        raw_r = json.dumps(rzp_event).encode("utf-8")
        sig_r = _sign_razorpay(raw_r, k2)
        self.assertTrue(verify_razorpay_signature(raw_r, sig_r, k2))
        self.assertFalse(verify_razorpay_signature(raw_r, "bad_sig", k2))

        res_r = handle_razorpay_event(self.wallet, rzp_event)
        self.assertTrue(res_r["processed"])
        self.assertEqual(res_r["balance_cents"], 7500)


class TestBillingHTTPServer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.wallet = CreditWallet(Path(self.tmpdir.name) / "http_billing.db")
        host = "127.0.0.1"
        self.server = create_billing_server(
            wallet=self.wallet,
            host=host,
            port=0,
            admin_api_key="t1",
            stripe_webhook_secret="k1",
            razorpay_webhook_secret="k2",
        )
        self.port = self.server.server_address[1]
        self.base_url = f"http://{host}:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmpdir.cleanup()

    def test_end_to_end_http_flow(self) -> None:
        with urllib.request.urlopen(f"{self.base_url}/health") as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.read()), {"status": "ok"})

        evt = {
            "id": "evt_http_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "amount_total": 4900,
                    "metadata": {"account_id": "biz_1", "plan_id": "starter"},
                }
            },
        }
        raw = json.dumps(evt).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/v1/webhooks/stripe",
            data=raw,
            headers={
                "Content-Type": "application/json",
                "Stripe-Signature": _sign_stripe(raw, "k1"),
            },
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            body = json.loads(resp.read())
            self.assertEqual(body["balance_cents"], 5000)

        client = BillingClient(self.base_url, admin_api_key="t1")
        started = client.start_call("call_http_1", "biz_1", "room_http_1")
        self.assertTrue(started["started"])
        hb = client.heartbeat_call("call_http_1", 90)
        self.assertFalse(hb["should_terminate"])
        ended = client.end_call("call_http_1", 90)
        self.assertEqual(ended["billed_cents"], 30)
        self.assertEqual(ended["balance_cents"], 4970)


if __name__ == "__main__":
    unittest.main()
