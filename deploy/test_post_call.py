"""Keyless persistence, SDK enrichment, webhook, and CRM/Sheets delivery tests."""

import asyncio
import json
import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import aiohttp
from aiohttp import web
from post_call import Config, Outbox, PostCallHooks, build_event, enrich
from post_call_sync import DeliveryError, Integrations, signature, verify_signature

from livekit.agents import llm


def sample_context():
    """Build a completed call with SDK chat items and explicit caller metadata."""
    history = llm.ChatContext()
    history.add_message(role="system", content="Private system configuration")
    history.add_message(
        role="user", content="I'm Zoë. Please call me about an appointment."
    )
    history.add_message(role="assistant", content="Our team will call you tomorrow.")
    report = SimpleNamespace(
        timestamp=1700000010,
        duration=10,
        chat_history=history,
        audio_recording_path=Path("private-recording.ogg"),
        to_dict=lambda **kwargs: {"close_reason": "CR_PARTICIPANT_DISCONNECTED"},
    )
    ctx = SimpleNamespace(
        job=SimpleNamespace(
            id="AJ_test",
            room=SimpleNamespace(sid="RM_test", name="customer-room"),
            participant=SimpleNamespace(attributes={"sip.phoneNumber": "+15551234567"}),
        ),
        room=SimpleNamespace(
            metadata=json.dumps(
                {"recording_url": "https://recordings.example/call.ogg"}
            )
        ),
        make_session_report=Mock(return_value=report),
    )
    return ctx, report


def event():
    """Return a complete immutable input event without requiring a live call."""
    ctx, report = sample_context()
    return build_event(ctx, report)


class FakeStream:
    """A model stream supporting the same async context/iteration API as the SDK."""

    def __init__(self, text):
        self.text = text

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def __aiter__(self):
        yield SimpleNamespace(delta=SimpleNamespace(content=self.text))


def model_factory(text=None):
    """Return a test model and its factory with an observable close operation."""
    if text is None:
        text = json.dumps(
            {
                "summary": "Zoë requests an appointment callback.",
                "sentiment": "positive",
                "lead": {
                    "name": "Zoë",
                    "email": "zoe@example.com",
                    "phone": None,
                    "intent": "appointment",
                    "outcome": "callback requested",
                },
            }
        )
    model = SimpleNamespace(
        chat=Mock(return_value=FakeStream(text)), aclose=AsyncMock()
    )
    return model, Mock(return_value=model)


class PayloadTests(unittest.TestCase):
    def test_public_payload_preserves_transcript_without_prompts_or_local_paths(self):
        ctx, report = sample_context()
        result = build_event(ctx, report)
        self.assertEqual(result["data"]["duration_seconds"], 10)
        self.assertEqual(result["data"]["lead"]["phone"], "+15551234567")
        self.assertEqual(
            [t["role"] for t in result["data"]["transcript"]], ["user", "assistant"]
        )
        self.assertNotIn("Private system", json.dumps(result))
        self.assertNotIn("private-recording.ogg", json.dumps(result))
        self.assertEqual(
            result["data"]["recording_url"], "https://recordings.example/call.ogg"
        )
        self.assertEqual(result["id"], build_event(ctx, report)["id"])

    def test_missing_session_or_malformed_metadata_still_emits_a_minimal_event(self):
        ctx, _ = sample_context()
        for metadata in [
            "invalid",
            "[]",
            '{"recording_url":"file:private.ogg"}',
            '{"recording_url":"http://[invalid"}',
        ]:
            with self.subTest(metadata=metadata):
                ctx.room.metadata = metadata
                result = build_event(ctx, None, timestamp=1700000000)
                self.assertIsNone(result["data"]["recording_url"])
                self.assertEqual(result["data"]["analysis_status"], "empty")
                self.assertEqual(result["data"]["close_reason"], "session_unavailable")

    def test_signatures_use_exact_bytes_and_reject_stale_or_tampered_requests(self):
        body = json.dumps(event(), ensure_ascii=False).encode()
        signed = signature("test-secret", "1700000000", body)
        self.assertTrue(
            verify_signature("test-secret", "1700000000", signed, body, now=1700000001)
        )
        self.assertFalse(
            verify_signature(
                "test-secret", "1700000000", signed, body + b" ", now=1700000001
            )
        )
        self.assertFalse(
            verify_signature("wrong", "1700000000", signed, body, now=1700000001)
        )
        self.assertFalse(
            verify_signature("test-secret", "1700000000", signed, body, now=1700000400)
        )
        self.assertFalse(
            verify_signature("test-secret", "invalid", signed, body, now=1700000001)
        )

    def test_destinations_are_optional_and_signing_secret_is_required_when_enabled(
        self,
    ):
        settings = {
            "POST_CALL_WEBHOOK_URL": "",
            "POST_CALL_HUBSPOT_TOKEN": "",
            "POST_CALL_GOOGLE_SHEET_ID": "",
        }
        with patch.dict(os.environ, settings):
            self.assertIsNone(Config.from_env())
            with patch.dict(
                os.environ,
                {
                    "POST_CALL_WEBHOOK_URL": "https://hooks.example/calls",
                    "POST_CALL_WEBHOOK_SECRET": "",
                },
            ):
                with self.assertRaises(ValueError):
                    Config.from_env()
            with patch.dict(
                os.environ,
                {
                    "POST_CALL_WEBHOOK_URL": "https://user:password@hooks.example/calls",
                    "POST_CALL_WEBHOOK_SECRET": "key",
                },
            ):
                with self.assertRaises(ValueError):
                    Config.from_env()


class OutboxTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = str(Path(self.directory.name) / "outbox.db")
        self.outbox = Outbox(self.path)
        self.routes = [
            ("webhook", {"url": "https://hooks.example/calls"}),
            ("sheets", {"id": "sheet", "sheet": "Calls"}),
        ]

    def test_concurrent_enqueue_is_atomic_and_idempotent(self):
        item = event()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(
                pool.map(lambda _: self.outbox.enqueue(item, self.routes), range(24))
            )
        self.assertEqual(sum(results), 1)
        self.assertEqual(
            self.outbox.status(), {"pending": 2, "delivered": 0, "dead": 0}
        )
        self.assertEqual(Path(self.path).stat().st_mode & 0o777, 0o600)

    def test_concurrent_workers_never_lease_the_same_event(self):
        for number in range(4):
            item = event()
            item["id"] = str(number)
            self.outbox.enqueue(item, self.routes)
        with ThreadPoolExecutor(max_workers=8) as pool:
            claimed = list(pool.map(lambda _: self.outbox.claim(now=100), range(16)))
        leases = [item for item in claimed if item is not None]
        self.assertEqual(len(leases), 4)
        self.assertEqual(len({item["event_id"] for item in leases}), 4)

    def test_restart_reclaims_expired_work_and_rejects_stale_acknowledgments(self):
        self.outbox.enqueue(event(), self.routes)
        old = self.outbox.claim(now=100)
        self.assertIsNone(Outbox(self.path).claim(now=101))
        current = Outbox(self.path).claim(now=281)
        self.assertNotEqual(old["lease_id"], current["lease_id"])
        self.outbox.complete(old)
        self.assertEqual(self.outbox.status()["delivered"], 0)
        self.assertFalse(self.outbox.save_body(old, event()))
        self.outbox.complete(current)
        self.assertEqual(self.outbox.status()["delivered"], 1)
        next_destination = self.outbox.claim(now=282)
        self.assertNotEqual(current["kind"], next_destination["kind"])

    def test_retry_backoff_dead_letters_and_replay_keep_event_ids(self):
        item = event()
        self.outbox.enqueue(item, self.routes[:1])
        now = 100
        for _ in range(12):
            lease = self.outbox.claim(now=now)
            self.assertIsNotNone(lease)
            self.outbox.fail(lease, DeliveryError("HTTP 503", retry_after=20), now=now)
            self.assertIsNone(self.outbox.claim(now=now + 1))
            now += 4000
        self.assertEqual(self.outbox.status()["dead"], 1)
        self.outbox.replay_dead()
        replay = self.outbox.claim(now=now)
        self.assertEqual(replay["event_id"], item["id"])
        self.assertEqual(replay["attempts"], 1)

    def test_permanent_rejection_is_retained_without_retrying_other_destinations(self):
        self.outbox.enqueue(event(), self.routes)
        first = self.outbox.claim(now=100)
        self.outbox.fail(first, DeliveryError("HTTP 400", permanent=True), now=100)
        second = self.outbox.claim(now=100)
        self.assertNotEqual(first["kind"], second["kind"])
        self.outbox.complete(second)
        self.assertEqual(
            self.outbox.status(), {"pending": 0, "dead": 1, "delivered": 1}
        )


class AnalysisTests(unittest.IsolatedAsyncioTestCase):
    async def test_analysis_timeout_keeps_a_deliverable_transcript(self):
        class WaitingStream(FakeStream):
            async def __aiter__(self):
                await asyncio.Future()
                yield None

        model = SimpleNamespace(
            chat=Mock(return_value=WaitingStream("")), aclose=AsyncMock()
        )
        original_timeout = asyncio.timeout
        item = event()
        with patch(
            "post_call.asyncio.timeout", side_effect=lambda _: original_timeout(0.001)
        ):
            await enrich(item, lambda: model)
        self.assertEqual(item["data"]["analysis_status"], "unavailable")
        self.assertTrue(item["data"]["transcript"])
        model.aclose.assert_awaited_once()

    async def test_model_facts_are_validated_and_caller_phone_is_preserved(self):
        item = event()
        model, factory = model_factory()
        await enrich(item, factory)
        self.assertEqual(item["data"]["analysis_status"], "generated")
        self.assertEqual(item["data"]["lead"]["name"], "Zoë")
        self.assertEqual(item["data"]["lead"]["phone"], "+15551234567")
        model.aclose.assert_awaited_once()

    async def test_invalid_or_failed_analysis_preserves_the_original_transcript(self):
        for response in [
            "not JSON",
            '{"summary":5}',
            '{"summary":"x","sentiment":"invented","lead":{}}',
            "x" * 12001,
        ]:
            with self.subTest(response=response[:30]):
                item = event()
                original = list(item["data"]["transcript"])
                model, factory = model_factory(response)
                await enrich(item, factory)
                self.assertEqual(item["data"]["analysis_status"], "unavailable")
                self.assertEqual(item["data"]["transcript"], original)
                model.aclose.assert_awaited_once()

    async def test_large_transcripts_are_preserved_with_bounded_analysis_input(self):
        item = event()
        item["data"]["transcript"][0]["text"] = "x" * 50000
        _, factory = model_factory()
        await enrich(item, factory)
        self.assertTrue(item["data"]["analysis_truncated"])
        self.assertEqual(len(item["data"]["transcript"][0]["text"]), 50000)


class DeliveryHTTPTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = str(Path(self.directory.name) / "outbox.db")
        self.requests = []
        self.webhook_status = 200
        self.contact = None
        self.note = None
        self.rows = []
        self.note_creates = 0

        async def receive(request):
            raw = await request.read()
            body = json.loads(raw) if raw else {}
            self.requests.append(
                (
                    request.method,
                    request.path,
                    dict(request.headers),
                    body,
                    raw,
                    dict(request.query),
                )
            )
            if request.path == "/webhook":
                return web.Response(
                    status=self.webhook_status, headers={"Retry-After": "10"}
                )
            if request.path.endswith("/contacts/search"):
                return web.json_response(
                    {"results": [{"id": self.contact}] if self.contact else []}
                )
            if request.path.endswith("/contacts") and request.method == "POST":
                self.contact = "contact-1"
                return web.json_response({"id": self.contact})
            if "/contacts/" in request.path and request.method == "PATCH":
                return web.json_response({"id": self.contact})
            if request.path.endswith("/notes/search"):
                return web.json_response(
                    {"results": [{"id": self.note}] if self.note else []}
                )
            if request.path.endswith("/notes") and request.method == "POST":
                self.note_creates += 1
                self.note = "note-1"
                return web.json_response({"id": self.note})
            if "/associations/default/contacts/" in request.path:
                return web.json_response({})
            if "/values/" in request.path and request.method == "GET":
                return web.json_response(
                    {"values": [["event_id"], *[[row[0]] for row in self.rows]]}
                )
            if request.path.endswith(":append"):
                self.rows.extend(body["values"])
                return web.json_response({"updates": {"updatedRows": 1}})
            raise web.HTTPNotFound()

        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", receive)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        await web.TCPSite(self.runner, "127.0.0.1", 0).start()
        self.base = f"http://127.0.0.1:{self.runner.addresses[0][1]}"
        self.session = aiohttp.ClientSession()
        self.integrations = Integrations(
            self.session,
            signing_secret="local-signing-key",
            hubspot_token="hubspot-test-token",
            hubspot_base=self.base,
            sheets_base=self.base,
        )
        self.integrations._google_token = Mock(return_value="google-test-token")

    async def asyncTearDown(self):
        await self.session.close()
        await self.runner.cleanup()
        self.directory.cleanup()

    def hooks(self):
        _, factory = model_factory()
        return PostCallHooks(
            Config(
                webhook_url=self.base + "/webhook",
                signing_secret="local-signing-key",
                outbox_path=self.path,
            ),
            factory,
        )

    async def test_capture_to_signed_webhook_including_summary_and_lead(self):
        hooks = self.hooks()
        ctx, _ = sample_context()
        await hooks.capture(ctx)
        await hooks.capture(ctx)
        self.assertTrue(await hooks.deliver_one(self.integrations))
        self.assertFalse(await hooks.deliver_one(self.integrations))
        self.assertEqual(len(self.requests), 1)
        _, _, headers, body, raw, _ = self.requests[0]
        self.assertTrue(
            verify_signature(
                "local-signing-key",
                headers["X-Live-Call-Timestamp"],
                headers["X-Live-Call-Signature"],
                raw,
            )
        )
        self.assertEqual(headers["X-Live-Call-Event-Id"], body["id"])
        self.assertNotIn("Authorization", headers)
        self.assertEqual(body["data"]["lead"]["name"], "Zoë")
        self.assertEqual(body["data"]["analysis_status"], "generated")
        self.assertEqual(hooks.outbox.status()["delivered"], 1)

    async def test_each_destination_is_acknowledged_independently(self):
        _, factory = model_factory()
        hooks = PostCallHooks(
            Config(
                webhook_url=self.base + "/webhook",
                signing_secret="local-signing-key",
                hubspot_token="hubspot-test-token",
                sheet_id="sheet-1",
                outbox_path=self.path,
            ),
            factory,
        )
        ctx, _ = sample_context()
        await hooks.capture(ctx)
        self.webhook_status = 503
        while await hooks.deliver_one(self.integrations):
            pass
        self.assertEqual(
            hooks.outbox.status(), {"delivered": 2, "pending": 1, "dead": 0}
        )
        self.webhook_status = 200
        with patch("post_call.time.time", return_value=time.time() + 20):
            await hooks.deliver_one(self.integrations)
        self.assertEqual(hooks.outbox.status()["delivered"], 3)
        self.assertEqual(self.note_creates, 1)
        self.assertEqual(len(self.rows), 1)
        factory.assert_called_once()

    async def test_early_job_failure_is_persisted_without_a_session_report(self):
        hooks = self.hooks()
        ctx, _ = sample_context()
        ctx.make_session_report.side_effect = RuntimeError("no session")
        await hooks.capture(ctx)
        await hooks.deliver_one(self.integrations)
        self.assertEqual(self.requests[0][3]["data"]["analysis_status"], "empty")
        hooks.model_factory.assert_not_called()

    async def test_delivery_worker_start_is_idempotent_and_cancellable(self):
        hooks = self.hooks()
        hooks.start()
        first = hooks.task
        hooks.start()
        self.assertIs(hooks.task, first)
        await asyncio.sleep(0)
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first

    async def test_google_credentials_refresh_uses_the_sheets_scope_and_bounded_transport(
        self,
    ):
        credentials = SimpleNamespace(valid=False, token="google-test-token")
        transport = Mock()

        def refresh(request):
            request(
                url="https://oauth2.googleapis.com/token", method="POST", timeout=120
            )
            credentials.valid = True

        credentials.refresh = Mock(side_effect=refresh)
        with (
            patch(
                "google.auth.default", return_value=(credentials, "project")
            ) as default,
            patch("google.auth.transport.requests.Request", return_value=transport),
        ):
            native = Integrations(self.session)
            self.assertEqual(native._google_token(), "google-test-token")
            self.assertEqual(native._google_token(), "google-test-token")
        default.assert_called_once_with(
            scopes=["https://www.googleapis.com/auth/spreadsheets"]
        )
        credentials.refresh.assert_called_once()
        self.assertEqual(transport.call_args.kwargs["timeout"], 5)

    async def test_failed_webhook_retries_identical_payload_without_repeating_analysis(
        self,
    ):
        hooks = self.hooks()
        ctx, _ = sample_context()
        await hooks.capture(ctx)
        self.webhook_status = 503
        await hooks.deliver_one(self.integrations)
        self.assertEqual(hooks.outbox.status()["pending"], 1)
        self.assertFalse(await hooks.deliver_one(self.integrations))
        self.webhook_status = 200
        with patch("post_call.time.time", return_value=time.time() + 20):
            await hooks.deliver_one(self.integrations)
        self.assertEqual(self.requests[0][4], self.requests[1][4])
        hooks.model_factory.assert_called_once()
        self.assertEqual(hooks.outbox.status()["delivered"], 1)

    async def test_rate_limits_are_retryable_and_bad_requests_are_dead_letters(self):
        hooks = self.hooks()
        ctx, _ = sample_context()
        await hooks.capture(ctx)
        self.webhook_status = 429
        await hooks.deliver_one(self.integrations)
        self.assertEqual(hooks.outbox.status()["dead"], 0)
        self.webhook_status = 400
        with patch("post_call.time.time", return_value=time.time() + 20):
            await hooks.deliver_one(self.integrations)
        self.assertEqual(hooks.outbox.status()["dead"], 1)

    async def test_redirects_do_not_forward_call_payloads(self):
        self.webhook_status = 302
        item = event()
        with self.assertRaises(DeliveryError):
            await self.integrations.deliver(
                "webhook",
                {"url": self.base + "/webhook"},
                item,
                json.dumps(item).encode(),
            )
        self.assertEqual(len(self.requests), 1)

    async def test_hubspot_upserts_contact_and_reuses_note_on_retry(self):
        item = event()
        _, factory = model_factory()
        await enrich(item, factory)
        for _ in range(2):
            await self.integrations.deliver("hubspot", {}, item, b"")
        self.assertEqual(self.note_creates, 1)
        creates = [
            r for r in self.requests if r[0] == "POST" and r[1].endswith("/contacts")
        ]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][3]["properties"]["email"], "zoe@example.com")
        note_searches = [r for r in self.requests if r[1].endswith("/notes/search")]
        self.assertEqual(note_searches[0][3]["query"], item["id"])
        for request in self.requests:
            self.assertEqual(request[2]["Authorization"], "Bearer hubspot-test-token")
        associations = [r for r in self.requests if r[0] == "PUT"]
        self.assertEqual(len(associations), 2)

    async def test_sheets_uses_raw_values_and_skips_existing_event_ids(self):
        item = event()
        item["data"]["transcript"][0]["text"] = "=IMPORTXML(unsafe)"
        target = {"id": "sheet-1", "sheet": "Sales Calls"}
        await self.integrations.deliver("sheets", target, item, b"")
        await self.integrations.deliver("sheets", target, item, b"")
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0][0], item["id"])
        appends = [r for r in self.requests if r[1].endswith(":append")]
        self.assertEqual(appends[0][5]["valueInputOption"], "RAW")
        self.assertIn("=IMPORTXML", self.rows[0][-1])
        self.assertEqual(appends[0][2]["Authorization"], "Bearer google-test-token")

    async def test_sheets_caps_large_cells_without_losing_the_event_transcript(self):
        item = event()
        original = "📞" * 30000
        item["data"]["transcript"][0]["text"] = original
        await self.integrations.deliver(
            "sheets", {"id": "sheet-1", "sheet": "Calls"}, item, b""
        )
        cell = self.rows[0][-1]
        self.assertLess(len(cell.encode("utf-16-le")), 100000)
        self.assertIn("[Truncated; full transcript retained", cell)
        self.assertEqual(item["data"]["transcript"][0]["text"], original)

    async def test_real_openai_plugin_can_enrich_from_the_worker_loop(self):
        from livekit.plugins import openai

        response = json.dumps(
            {
                "summary": "A callback was requested",
                "sentiment": "neutral",
                "lead": {"intent": "callback"},
            }
        )

        async def chat(request):
            await request.json()
            chunk = {
                "id": "test",
                "object": "chat.completion.chunk",
                "created": 1,
                "model": "local-test",
                "choices": [
                    {
                        "index": 0,
                        "delta": {"role": "assistant", "content": response},
                        "finish_reason": None,
                    }
                ],
            }
            return web.Response(
                text="data: " + json.dumps(chunk) + "\n\ndata: [DONE]\n\n",
                content_type="text/event-stream",
            )

        app = web.Application()
        app.router.add_post("/v1/chat/completions", chat)
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        try:
            base = f"http://127.0.0.1:{runner.addresses[0][1]}/v1"
            item = event()
            await enrich(
                item,
                lambda: openai.LLM(
                    model="local-test", base_url=base, api_key="test-key"
                ),
            )
            self.assertEqual(item["data"]["analysis_status"], "generated")
            self.assertEqual(item["data"]["summary"], "A callback was requested")
        finally:
            await runner.cleanup()


if __name__ == "__main__":
    unittest.main()
