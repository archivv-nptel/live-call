"""Keyless calendar, booking coordination, confirmations, DST, and SDK tests."""

import ast
import asyncio
import base64
import contextlib
import copy
import io
import json
import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from zoneinfo import ZoneInfo

from aiohttp import web
from appointment_tools import appointment_tools
from appointments import (
    BookingService,
    BookingWorker,
    Config,
    Store,
    candidates,
    instant,
    main,
    provider_busy,
)
from booking_api import BookingAPI, ProviderError

UTC = timezone.utc
NOW = datetime(2030, 1, 7, 8, tzinfo=UTC)
SLOT = "2030-01-07T09:00:00+00:00"


class FakeAPI:
    def __init__(self):
        self.events = {}
        self.intervals = []
        self.inserts = 0
        self.messages = []
        self.lost_response = False
        self.get_error = None
        self.message_error = None
        self.closed = False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        self.closed = True

    async def get_event(self, calendar, event_id):
        if self.get_error:
            raise self.get_error
        return copy.deepcopy(self.events.get(event_id))

    async def busy(self, calendar, start, end):
        return copy.deepcopy(self.intervals)

    async def insert_event(self, calendar, event):
        self.inserts += 1
        self.events[event["id"]] = {**copy.deepcopy(event), "status": "confirmed"}
        if self.lost_response:
            raise ProviderError("Provider returned HTTP 503")
        return copy.deepcopy(self.events[event["id"]])

    async def send_message(self, notice):
        if self.message_error:
            raise self.message_error
        self.messages.append(notice)
        return "SM_test"


def config(path, **kwargs):
    return Config(
        calendar="business@example.org", path=str(path), notice_hours=0, **kwargs
    )


def payload(number="a", *, start=1000, end=2000):
    return {
        "id": number * 64,
        "calendar": "business@example.org",
        "start": start,
        "end": end,
        "name": "Sam",
        "email": "",
        "phone": "",
        "notify": False,
        "channel": "none",
        "sender": "",
        "business": "Live Call",
        "timezone": "UTC",
    }


class RulesTests(unittest.TestCase):
    def test_optional_configuration_and_invalid_settings(self):
        with patch.dict(os.environ, {"BOOKING_ENABLED": "false"}):
            self.assertIsNone(Config.from_env())
        with patch.dict(
            os.environ, {"BOOKING_ENABLED": "true", "GOOGLE_CALENDAR_ID": ""}
        ):
            with self.assertRaises(ValueError):
                Config.from_env()
        for settings in (
            {"timezone": "Not/AZone"},
            {"minutes": 0},
            {"days": (7,)},
            {"opens": "18:00"},
            {"channel": "sms"},
            {"horizon_days": 100},
        ):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                Config(calendar="test", **settings)

    def test_business_hours_notice_weekends_and_horizon(self):
        cfg = Config(calendar="test", notice_hours=2)
        slots = candidates(cfg, "2030-01-07", NOW)
        self.assertEqual(slots[0].hour, 10)
        self.assertEqual(slots[-1].hour, 16)
        self.assertEqual(slots[-1].minute, 30)
        self.assertEqual(candidates(cfg, "2030-01-12", NOW), [])
        for day in ("2029-12-31", "2031-01-01", "not-a-date"):
            with self.assertRaises(ValueError):
                candidates(cfg, day, NOW)
        with self.assertRaises(ValueError):
            instant("2030-01-07T09:00:00")
        self.assertEqual(instant("2030-01-07T10:00:00+01:00"), instant(SLOT))

    def test_dst_fold_has_distinct_offsets_and_spring_gap_has_no_nonexistent_times(
        self,
    ):
        cfg = Config(
            calendar="test",
            timezone="America/New_York",
            days=(6,),
            opens="00:00",
            closes="04:00",
            notice_hours=0,
        )
        fold = candidates(cfg, "2026-11-01", datetime(2026, 10, 31, tzinfo=UTC))
        local = [value.astimezone(ZoneInfo(cfg.timezone)).isoformat() for value in fold]
        self.assertIn("2026-11-01T01:00:00-04:00", local)
        self.assertIn("2026-11-01T01:00:00-05:00", local)
        spring = candidates(cfg, "2026-03-08", datetime(2026, 3, 7, tzinfo=UTC))
        self.assertFalse(
            any(value.astimezone(ZoneInfo(cfg.timezone)).hour == 2 for value in spring)
        )
        self.assertTrue(
            all((b - a).total_seconds() == 1800 for a, b in zip(fold, fold[1:]))
        )

    def test_malformed_provider_availability_fails_closed(self):
        for value in (
            [{"start": "bad", "end": SLOT}],
            [{"start": SLOT, "end": SLOT}],
            [{}],
        ):
            with self.assertRaises(ProviderError):
                provider_busy(value)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "bookings.db"
        self.store = Store(self.path)

    def test_concurrent_reservations_reject_double_booking(self):
        def reserve(number):
            try:
                return self.store.reserve(payload(str(number)))
            except ValueError:
                return None

        with ThreadPoolExecutor(max_workers=8) as pool:
            rows = list(pool.map(reserve, range(8)))
        self.assertEqual(sum(row is not None for row in rows), 1)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_same_request_is_idempotent_and_changed_details_are_rejected(self):
        item = payload()
        self.store.reserve(item)
        self.store.reserve(item)
        self.assertEqual(self.store.status()["bookings"], {"pending": 1})
        with self.assertRaises(ValueError):
            self.store.reserve({**item, "name": "Different person"})
        self.store.reserve(payload("b", start=2000, end=3000))
        self.assertEqual(len(self.store.local_busy(item["calendar"], 0, 4000)), 2)

    def test_in_call_reservation_is_leased_until_recovered_by_worker(self):
        lease = self.store.reserve(payload(), claim=True)
        worker = Store(self.path)
        self.assertIsNone(worker.claim("bookings"))
        self.assertIsNone(worker.reserve(payload(), claim=True))
        recovered = worker.claim("bookings", now=lease["lease_until"] + 1)
        self.assertNotEqual(lease["lease"], recovered["lease"])
        self.assertEqual(recovered["attempts"], 2)

    def test_expired_leases_recover_and_stale_acknowledgments_cannot_queue_notices(
        self,
    ):
        self.store.reserve(payload())
        old = self.store.claim("bookings", now=100)
        self.assertIsNone(Store(self.path).claim("bookings", now=101))
        current = Store(self.path).claim("bookings", now=281)
        self.store.finish(old, "confirmed", {"body": "stale"})
        self.assertEqual(self.store.status()["notices"], {})
        self.store.finish(current, "confirmed", {"body": "current"})
        self.assertEqual(self.store.status()["notices"], {"pending": 1})

    def test_retry_limits_hold_ambiguous_bookings_for_operator_review(self):
        self.store.reserve(payload())
        for attempt in range(6):
            row = self.store.claim("bookings", now=100 + attempt * 5000)
            self.store.failure(
                "bookings",
                row,
                ProviderError("HTTP 503", retry_after=60),
                now=100 + attempt * 5000,
            )
            self.assertIsNone(self.store.claim("bookings", now=101 + attempt * 5000))
        self.assertEqual(self.store.status()["bookings"], {"review": 1})
        with self.assertRaises(ValueError):
            self.store.reserve(payload("b"))
        self.store.retry("a" * 64)
        self.assertEqual(self.store.claim("bookings", now=99999)["attempts"], 1)

    def test_notice_stale_ack_retry_and_canceled_release(self):
        self.store.reserve(payload())
        booking = self.store.claim("bookings", now=100)
        self.store.finish(booking, "confirmed", {"body": "test"})
        old = self.store.claim("notices", now=100)
        current = self.store.claim("notices", now=281)
        self.store.sent(old, "SM_stale")
        self.assertEqual(self.store.status()["notices"], {"pending": 1})
        self.store.failure(
            "notices", current, ProviderError("HTTP 400", permanent=True), now=281
        )
        self.assertEqual(self.store.status()["notices"], {"dead": 1})
        self.store.retry("a" * 64)
        self.store.release_canceled("a" * 64)
        self.store.retry("a" * 64)
        self.assertEqual(self.store.local_busy("business@example.org", 0, 4000), [])
        self.assertEqual(self.store.status()["notices"], {"cancelled": 1})
        self.assertIsNone(self.store.claim("notices"))
        self.assertEqual(self.store.find("a" * 12)["state"], "cancelled")


class BookingFixture(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "bookings.db"
        self.cfg = config(self.path)
        self.service = BookingService(self.cfg)
        self.api = FakeAPI()

    async def asyncTearDown(self):
        self.directory.cleanup()

    async def book(self, **kwargs):
        values = {
            "call_id": "AJ_test",
            "start_time": SLOT,
            "name": "Sam",
            "email": "sam@example.org",
            "phone": "",
            "confirmed": True,
            "send_confirmation": False,
            "api": self.api,
            "now": NOW,
        }
        values.update(kwargs)
        return await self.service.book(**values)


class ServiceTests(BookingFixture):
    async def test_later_pages_include_every_available_time_once(self):
        service = BookingService(replace(self.cfg, minutes=10, timezone="Asia/Kolkata"))
        day = "2030-01-08"
        self.api.intervals = [
            {"start": "2030-01-08T07:00:00Z", "end": "2030-01-08T07:10:00Z"}
        ]
        first = await service.available(day, self.api, NOW)
        self.assertEqual(len(first["slots"]), 24)
        second = await service.available(day, self.api, NOW, after=first["next_cursor"])
        slots = first["slots"] + second["slots"]
        self.assertEqual(len(slots), 47)
        self.assertEqual(slots, sorted(set(slots)))
        self.assertNotIn(day + "T12:30:00+05:30", slots)
        self.assertEqual(slots[-1], day + "T16:50:00+05:30")
        self.assertIsNone(second["next_cursor"])
        empty = await service.available(day, self.api, NOW, after=slots[-1])
        self.assertEqual(empty["slots"], [])
        self.assertIsNone(empty["next_cursor"])

    async def test_booking_confirmation_is_idempotent_even_after_notice_window_passes(
        self,
    ):
        first = await self.book()
        second = await self.book(now=instant(SLOT) + timedelta(hours=1))
        self.assertEqual(first, second)
        self.assertEqual(first["status"], "confirmed")
        self.assertEqual(self.api.inserts, 1)
        event = next(iter(self.api.events.values()))
        self.assertEqual(event["transparency"], "opaque")
        self.assertIn(first["reference"], event["description"])
        self.assertNotIn("attendees", event)

    async def test_caller_confirmation_and_contact_validation_precede_provider_writes(
        self,
    ):
        for values in (
            {"confirmed": False},
            {"send_confirmation": True},
            {"phone": "555-1234"},
            {"email": "bad"},
            {"start_time": "2030-01-07T09:15:00Z"},
            {"name": ""},
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                await self.book(**values)
        self.assertEqual(self.api.inserts, 0)

    async def test_external_busy_and_local_reservations_are_filtered(self):
        self.api.intervals = [{"start": SLOT, "end": "2030-01-07T09:30:00Z"}]
        available = await self.service.available("2030-01-07", self.api, NOW)
        self.assertNotIn(SLOT, available["slots"])
        result = await self.book()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(self.api.inserts, 0)
        self.api.intervals = []
        self.service.store.reserve(
            payload(
                start=instant(SLOT).timestamp(), end=instant(SLOT).timestamp() + 1800
            )
        )
        self.assertNotIn(
            SLOT, (await self.service.available("2030-01-07", self.api, NOW))["slots"]
        )

    async def test_lost_insert_response_recovers_existing_event_without_duplicate(self):
        self.api.lost_response = True
        pending = await self.book()
        self.assertEqual(pending["status"], "pending")
        self.assertEqual(self.api.inserts, 1)
        self.api.lost_response = False
        await BookingService(self.cfg).tick(self.api, now=time.time() + 100)
        self.assertEqual(self.service.store.status()["bookings"], {"confirmed": 1})
        self.assertEqual(self.api.inserts, 1)

    async def test_concurrent_jobs_cannot_create_two_events_for_one_slot(self):
        results = await asyncio.gather(
            self.book(call_id="one"), self.book(call_id="two"), return_exceptions=True
        )
        self.assertEqual(sum(isinstance(result, ValueError) for result in results), 1)
        self.assertEqual(self.api.inserts, 1)

    async def test_sms_failure_and_retry_never_rebooks_the_calendar(self):
        self.cfg = replace(
            self.cfg,
            channel="sms",
            sender="+15550100001",
            twilio_sid="AC_test",
            twilio_token="test-token",
        )
        self.service = BookingService(self.cfg)
        result = await self.book(phone="+15550100002", send_confirmation=True)
        self.assertEqual(result["confirmation"], "pending")
        self.api.message_error = ProviderError("HTTP 429", retry_after=60)
        await self.service.tick(self.api)
        self.assertEqual(self.service.store.status()["notices"], {"pending": 1})
        self.api.message_error = None
        await self.service.tick(self.api, now=time.time() + 100)
        self.assertEqual(self.service.store.status()["notices"], {"accepted": 1})
        self.assertIn("09:00 UTC", self.api.messages[0]["body"])
        self.assertEqual(self.api.inserts, 1)
        self.assertEqual(
            (await self.book(phone="+15550100002", send_confirmation=True))[
                "confirmation"
            ],
            "accepted",
        )

    async def test_permanent_provider_failure_needs_review_and_can_be_retried(self):
        self.api.get_error = ProviderError("HTTP 403", permanent=True)
        self.assertEqual((await self.book())["status"], "review")
        row = self.service.store.find((await self.book())["reference"])
        self.service.store.retry(row["id"])
        self.api.get_error = None
        await self.service.tick(self.api)
        self.assertEqual(self.service.store.result(row["id"])["status"], "confirmed")

    async def test_delayed_text_is_withheld_when_google_event_changes(self):
        self.cfg = replace(
            self.cfg,
            channel="sms",
            sender="+15550100001",
            twilio_sid="AC_test",
            twilio_token="test-token",
        )
        self.service = BookingService(self.cfg)
        for hour, state in ((9, "cancelled"), (10, "rescheduled")):
            result = await self.book(
                start_time=f"2030-01-07T{hour:02d}:00:00Z",
                phone="+15550100002",
                send_confirmation=True,
            )
            event = self.api.events[self.service.store.find(result["reference"])["id"]]
            if state == "cancelled":
                event["status"] = "cancelled"
            else:
                event["start"]["dateTime"] = "2030-01-07T12:30:00Z"
            await self.service.tick(self.api)
        self.assertEqual(self.api.messages, [])
        self.assertEqual(
            self.service.store.status()["notices"], {"cancelled": 1, "dead": 1}
        )

    async def test_conflicting_existing_remote_event_is_never_reported_confirmed(self):
        self.api.lost_response = True
        result = await self.book()
        row = self.service.store.find(result["reference"])
        self.api.events[row["id"]]["start"]["dateTime"] = "2030-01-07T12:00:00Z"
        await self.service.tick(self.api, now=time.time() + 100)
        self.assertEqual(self.service.store.result(row["id"])["status"], "review")

    async def test_cancelled_remote_event_releases_reservation(self):
        self.api.lost_response = True
        result = await self.book()
        row = self.service.store.find(result["reference"])
        self.api.events[row["id"]]["status"] = "cancelled"
        await self.service.tick(self.api, now=time.time() + 100)
        self.assertEqual(self.service.store.result(row["id"])["status"], "failed")

    async def test_worker_start_is_idempotent_and_cancel_closes_api(self):
        worker = BookingWorker(self.cfg)
        with patch("appointments.BookingAPI", return_value=self.api):
            worker.start()
            task = worker.task
            worker.start()
            self.assertIs(task, worker.task)
            await asyncio.sleep(0.02)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertTrue(self.api.closed)

    async def test_whatsapp_notice_snapshots_approved_template_variables(self):
        self.cfg = replace(
            self.cfg,
            channel="whatsapp",
            sender="+15550100001",
            twilio_sid="AC_test",
            twilio_token="test-token",
            whatsapp_template="HX_test",
        )
        self.service = BookingService(self.cfg)
        await self.book(phone="+15550100002", send_confirmation=True)
        await self.service.tick(self.api)
        notice = self.api.messages[0]
        self.assertEqual(notice["template_sid"], "HX_test")
        self.assertEqual(notice["variables"]["1"], "Live Call")
        self.assertIn("09:00 UTC", notice["variables"]["2"])
        self.assertEqual(len(notice["variables"]["3"]), 12)

    async def test_cancelled_event_returned_during_insert_recovery_is_not_confirmed(
        self,
    ):
        async def canceled(calendar, event):
            return {"status": "cancelled"}

        with patch.object(self.api, "insert_event", side_effect=canceled):
            result = await self.book()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(self.service.store.status()["notices"], {})


class HTTPTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.requests = []
        self.event = None
        self.status = 200
        self.busy_error = False

        async def handler(request):
            raw = await request.read()
            body = (
                json.loads(raw)
                if request.content_type == "application/json" and raw
                else dict(await request.post())
            )
            self.requests.append(
                (request.method, request.raw_path, dict(request.headers), body)
            )
            if self.status != 200:
                return web.json_response(
                    {}, status=self.status, headers={"Retry-After": "60"}
                )
            if request.path.endswith("/freeBusy"):
                return web.json_response(
                    {
                        "calendars": {
                            "business@example.org": {"errors": [{"reason": "notFound"}]}
                            if self.busy_error
                            else {"busy": []}
                        }
                    }
                )
            if request.path.endswith("/Messages.json"):
                return web.json_response({"sid": "SM_test"}, status=201)
            if request.method == "GET":
                return web.json_response(
                    self.event or {}, status=200 if self.event else 404
                )
            if self.event:
                return web.json_response({}, status=409)
            self.event = body
            return web.json_response(body, status=201)

        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", handler)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        await web.TCPSite(self.runner, "127.0.0.1", 0).start()
        self.base = f"http://127.0.0.1:{self.runner.addresses[0][1]}"
        self.cfg = Config(
            calendar="business@example.org",
            channel="sms",
            twilio_sid="AC_test",
            twilio_token="twilio-test",
            sender="+15550100001",
        )
        self.api = await BookingAPI(
            self.cfg, calendar_base=self.base, twilio_base=self.base
        ).__aenter__()
        self.api.token = Mock(return_value="google-test")

    async def asyncTearDown(self):
        await self.api.__aexit__()
        await self.runner.cleanup()

    async def test_google_freebusy_event_contract_and_insert_conflict_recovery(self):
        self.assertEqual(
            await self.api.busy(self.cfg.calendar, SLOT, "2030-01-07T10:00:00Z"), []
        )
        self.assertIsNone(
            await self.api.get_event("business/shared@example.org", "a" * 64)
        )
        event = {"id": "a" * 64, "summary": "Appointment"}
        self.assertEqual(await self.api.insert_event(self.cfg.calendar, event), event)
        self.assertEqual(await self.api.insert_event(self.cfg.calendar, event), event)
        self.assertIn("business%2Fshared@example.org", self.requests[1][1])
        self.assertEqual(self.requests[0][3]["items"], [{"id": self.cfg.calendar}])
        self.assertTrue(
            all(r[2]["Authorization"] == "Bearer google-test" for r in self.requests)
        )
        self.assertIn("sendUpdates=none", self.requests[2][1])

    async def test_twilio_sms_and_whatsapp_use_basic_auth_form_fields(self):
        for channel in ("sms", "whatsapp"):
            notice = {
                "channel": channel,
                "sender": "+15550100001",
                "phone": "+15550100002",
                "body": "Appointment confirmed",
                "template_sid": "HX_test",
                "variables": {"1": "Live Call", "2": "Monday 9am", "3": "a123456789ab"},
            }
            self.assertEqual(await self.api.send_message(notice), "SM_test")
            request = self.requests[-1]
            prefix = "whatsapp:" if channel == "whatsapp" else ""
            self.assertEqual(request[3]["To"], prefix + notice["phone"])
            self.assertEqual(request[3]["From"], prefix + notice["sender"])
            if channel == "whatsapp":
                self.assertEqual(request[3]["ContentSid"], "HX_test")
                self.assertEqual(
                    json.loads(request[3]["ContentVariables"]), notice["variables"]
                )
                self.assertNotIn("Body", request[3])
            else:
                self.assertEqual(request[3]["Body"], notice["body"])
            self.assertEqual(
                request[2]["Authorization"],
                "Basic " + base64.b64encode(b"AC_test:twilio-test").decode(),
            )

    async def test_rate_limits_permanent_errors_and_deleted_events(self):
        for status, permanent in (
            (429, False),
            (403, True),
            (503, False),
            (302, False),
        ):
            self.status = status
            with self.assertRaises(ProviderError) as error:
                await self.api.busy(self.cfg.calendar, SLOT, SLOT)
            self.assertEqual(error.exception.permanent, permanent)
            self.assertEqual(error.exception.retry_after, 60)
        self.status = 410
        self.assertEqual(
            (await self.api.get_event(self.cfg.calendar, "a" * 64))["status"],
            "cancelled",
        )
        self.status = 200
        self.busy_error = True
        with self.assertRaises(ProviderError):
            await self.api.busy(self.cfg.calendar, SLOT, SLOT)

    async def test_google_adc_scopes_cached_refresh_and_timeout(self):
        credentials = SimpleNamespace(valid=False, token="adc-test")
        transport = Mock()

        def refresh(request):
            request(url="https://oauth2.googleapis.com/token", timeout=120)
            credentials.valid = True

        credentials.refresh = Mock(side_effect=refresh)
        with (
            patch(
                "google.auth.default", return_value=(credentials, "project")
            ) as default,
            patch("google.auth.transport.requests.Request", return_value=transport),
        ):
            api = BookingAPI(self.cfg)
            self.assertEqual(api.token(), "adc-test")
            self.assertEqual(api.token(), "adc-test")
        self.assertIn(
            "https://www.googleapis.com/auth/calendar.events",
            default.call_args.kwargs["scopes"],
        )
        self.assertIn(
            "https://www.googleapis.com/auth/calendar.freebusy",
            default.call_args.kwargs["scopes"],
        )
        credentials.refresh.assert_called_once()
        self.assertEqual(transport.call_args.kwargs["timeout"], 5)


class ToolTests(BookingFixture):
    async def test_actual_starter_schema_consent_and_worker_registration(self):
        import starter_agent
        from livekit.agents import ToolError
        from livekit.agents.llm.utils import build_legacy_openai_schema

        with patch.object(starter_agent, "booking_config", self.cfg):
            agent = starter_agent.build_agent("AJ_test")
        schemas = [build_legacy_openai_schema(tool) for tool in agent.tools]
        self.assertEqual(
            [s["function"]["name"] for s in schemas],
            ["check_appointment_slots", "book_appointment"],
        )
        self.assertIn("confirmed", schemas[1]["function"]["parameters"]["required"])
        self.assertIn("explicit caller confirmation", agent.instructions)
        with patch("appointment_tools.BookingAPI", return_value=self.api):
            with self.assertRaises(ToolError):
                await agent.tools[1](None, SLOT, "Sam", False)
        self.assertEqual(self.api.inserts, 0)
        self.assertEqual(appointment_tools(None, "test"), [])
        worker = Mock()
        with patch.object(starter_agent, "booking_worker", worker):
            starter_agent.server.emit("worker_started")
        worker.start.assert_called_once()

    async def test_cli_status_and_retry_require_a_specific_reference(self):
        self.api.get_error = ProviderError("403", permanent=True)
        result = await self.book()
        with patch.dict(os.environ, {"BOOKING_DB_PATH": str(self.path)}):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                await main(["status"])
            self.assertEqual(json.loads(output.getvalue())["bookings"], {"review": 1})
            self.assertEqual(
                json.loads(output.getvalue())["needs_attention"],
                [{"reference": result["reference"], "kind": "booking", "error": "403"}],
            )
            self.assertNotIn("sam@example.org", output.getvalue())
            with contextlib.redirect_stdout(io.StringIO()):
                await main(["retry", "--reference", result["reference"]])
            self.assertEqual(self.service.store.status()["bookings"], {"pending": 1})
            with (
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                await main(["retry"])

    async def test_tool_rejects_an_unoffered_time_and_same_turn_booking(self):
        from livekit.agents import ToolError

        history = SimpleNamespace(
            items=[SimpleNamespace(type="message", role="user", id="ask")]
        )
        ctx = SimpleNamespace(session=SimpleNamespace(history=history))
        check, book = appointment_tools(self.cfg, "AJ_test")
        target = datetime.now(UTC).date() + timedelta(days=1)
        while target.weekday() not in self.cfg.days:
            target += timedelta(days=1)
        with patch("appointment_tools.BookingAPI", return_value=self.api):
            slot = (await check(ctx, target.isoformat()))["slots"][0]
            with self.assertRaisesRegex(ToolError, "wait"):
                await book(ctx, slot, "Sam", True)
            history.items.append(
                SimpleNamespace(type="message", role="user", id="reply")
            )
            with self.assertRaisesRegex(ToolError, "offer"):
                await book(ctx, "2031-05-12T10:00:00Z", "Sam", True)
            with self.assertRaisesRegex(ToolError, "explicitly confirm"):
                await book(ctx, slot, "Sam", False)
        self.assertEqual(self.api.inserts, 0)

    async def test_real_sdk_session_checks_slots_books_and_receives_confirmation(self):
        import starter_agent
        from livekit.agents import AgentSession
        from livekit.plugins import openai

        now = datetime.now(UTC)
        target = now.date() + timedelta(days=1)
        while target.weekday() not in self.cfg.days:
            target += timedelta(days=1)
        calls = []

        async def chat(request):
            body = await request.json()
            calls.append(body)
            if len(calls) == 1:
                name, arguments = (
                    "check_appointment_slots",
                    {"date": target.isoformat()},
                )
            elif len(calls) == 2:
                name = None
            elif len(calls) == 3:
                result = ast.literal_eval(
                    [m["content"] for m in body["messages"] if m["role"] == "tool"][-1]
                )
                name, arguments = (
                    "book_appointment",
                    {
                        "start_time": result["slots"][0],
                        "customer_name": "Sam",
                        "confirmed": True,
                    },
                )
            else:
                result = ast.literal_eval(
                    [m["content"] for m in body["messages"] if m["role"] == "tool"][-1]
                )
                self.assertEqual(result["status"], "confirmed")
                name = None
            delta = (
                {
                    "content": "Can you confirm 9am UTC for Sam?"
                    if len(calls) == 2
                    else "Your appointment is confirmed."
                }
                if name is None
                else {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": f"tool_{len(calls)}",
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": json.dumps(arguments),
                            },
                        }
                    ],
                }
            )
            chunk = {
                "id": "booking-test",
                "object": "chat.completion.chunk",
                "created": 1,
                "model": "local-test",
                "choices": [
                    {
                        "index": 0,
                        "delta": delta,
                        "finish_reason": "stop" if name is None else "tool_calls",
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
        model = openai.LLM(
            model="local-test",
            base_url=f"http://127.0.0.1:{runner.addresses[0][1]}/v1",
            api_key="local-test-key",
        )
        try:
            with (
                patch.object(starter_agent, "booking_config", self.cfg),
                patch("appointment_tools.BookingAPI", return_value=self.api),
            ):
                async with AgentSession(
                    llm=model,
                    turn_handling={"turn_detection": None},
                    user_away_timeout=None,
                ) as session:
                    await session.start(
                        starter_agent.build_agent("AJ_sdk"), record=False
                    )
                    await asyncio.wait_for(
                        session.run(
                            user_input=f"Is 9am UTC on {target} available for Sam?"
                        ),
                        timeout=10,
                    )
                    self.assertEqual(self.api.inserts, 0)
                    await asyncio.wait_for(
                        session.run(
                            user_input="Yes, I confirm 9am for Sam. No text please."
                        ),
                        timeout=10,
                    )
                    self.assertIn(
                        "confirmed",
                        " ".join(
                            item.text_content or ""
                            for item in session.history.items
                            if item.type == "message" and item.role == "assistant"
                        ),
                    )
            self.assertEqual(self.api.inserts, 1)
            self.assertEqual(len(calls), 4)
        finally:
            await model.aclose()
            await runner.cleanup()

    async def test_cli_refresh_releases_a_canceled_calendar_booking(self):
        result = await self.book()
        row = self.service.store.find(result["reference"])
        self.api.events[row["id"]]["status"] = "cancelled"
        with (
            patch.dict(os.environ, {"BOOKING_DB_PATH": str(self.path)}),
            patch("appointments.Config.from_env", return_value=self.cfg),
            patch("appointments.BookingAPI", return_value=self.api),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            await main(["refresh", "--reference", result["reference"]])
        self.assertEqual(self.service.store.result(row["id"])["status"], "cancelled")
        self.assertIn(
            SLOT, (await self.service.available("2030-01-07", self.api, NOW))["slots"]
        )


if __name__ == "__main__":
    unittest.main()
