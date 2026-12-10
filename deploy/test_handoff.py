"""Keyless tests for the standalone human handoff tool and its LiveKit API calls."""

import asyncio
import os
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import aiohttp
import jwt
from aiohttp import web
from handoff import BASE_INSTRUCTIONS, HumanHandoff, create_agent

from livekit import api, rtc
from livekit.agents.llm import ToolError
from livekit.agents.llm.utils import function_arguments_to_pydantic_model


def call_context():
    """Create one SIP caller's room, API client, and voice-tool context."""
    participant = SimpleNamespace(
        identity="caller-1", kind=rtc.ParticipantKind.PARTICIPANT_KIND_SIP
    )
    session = SimpleNamespace(
        room_io=SimpleNamespace(linked_participant=participant),
        say=AsyncMock(),
        shutdown=Mock(),
    )
    context = SimpleNamespace(
        session=session,
        disallow_interruptions=Mock(),
        wait_for_playout=AsyncMock(),
    )
    job = SimpleNamespace(
        room=SimpleNamespace(name="customer-room"),
        api=SimpleNamespace(
            sip=SimpleNamespace(
                transfer_sip_participant=AsyncMock(
                    return_value=api.TransferSIPParticipantResponse(
                        transfer_id="TR_test", status=api.STS_TRANSFER_SUCCESSFUL
                    )
                )
            )
        ),
    )
    return job, context


class HandoffTests(unittest.IsolatedAsyncioTestCase):
    """Exercise caller selection, confirmation, transfer outcomes, and retries."""

    async def test_success_announces_before_refer_and_shuts_down_after_success(self):
        job, context = call_context()
        events = []

        async def playout():
            events.append("prior-speech")

        async def announce(*args, **kwargs):
            events.append("announcement")

        async def transfer(request):
            events.append("refer")
            self.assertEqual(request.room_name, "customer-room")
            self.assertEqual(request.participant_identity, "caller-1")
            self.assertEqual(request.transfer_to, "tel:+15551234567")
            self.assertTrue(request.play_dialtone)
            self.assertEqual(request.ringing_timeout.seconds, 20)
            return api.TransferSIPParticipantResponse(
                status=api.STS_TRANSFER_SUCCESSFUL
            )

        context.wait_for_playout.side_effect = playout
        context.session.say.side_effect = announce
        job.api.sip.transfer_sip_participant.side_effect = transfer
        context.session.shutdown.side_effect = lambda **kwargs: events.append(
            "shutdown"
        )
        handoff = HumanHandoff(job, "+15551234567", ringing_seconds=20)
        result = await handoff.transfer_to_human(context, caller_confirmed=True)
        self.assertFalse(result.reply_required)
        self.assertEqual(events, ["prior-speech", "announcement", "refer", "shutdown"])
        context.disallow_interruptions.assert_called_once()
        context.session.say.assert_awaited_once_with(
            "Please hold while I connect you to a member of our team.",
            allow_interruptions=False,
        )
        context.session.shutdown.assert_called_once_with(drain=False)
        with self.assertRaises(ToolError):
            await handoff.transfer_to_human(context, caller_confirmed=True)
        job.api.sip.transfer_sip_participant.assert_awaited_once()

    async def test_requires_caller_agreement(self):
        job, context = call_context()
        handoff = HumanHandoff(job, "+15551234567")
        with self.assertRaisesRegex(ToolError, "Ask the caller"):
            await handoff.transfer_to_human(context, caller_confirmed=False)
        context.session.say.assert_not_awaited()
        job.api.sip.transfer_sip_participant.assert_not_awaited()

    async def test_rejects_browser_or_missing_caller(self):
        for participant in [None, SimpleNamespace(identity="browser", kind=0)]:
            with self.subTest(participant=participant):
                job, context = call_context()
                context.session.room_io.linked_participant = participant
                with self.assertRaisesRegex(ToolError, "SIP phone callers"):
                    await HumanHandoff(job, "+15551234567").transfer_to_human(
                        context, caller_confirmed=True
                    )
                job.api.sip.transfer_sip_participant.assert_not_awaited()

    async def test_uses_linked_caller_in_a_multi_participant_room(self):
        job, context = call_context()
        job.room.remote_participants = {
            "other-caller": SimpleNamespace(identity="other")
        }
        await HumanHandoff(job, "sip:staff@pbx.example").transfer_to_human(
            context, caller_confirmed=True
        )
        request = job.api.sip.transfer_sip_participant.call_args.args[0]
        self.assertEqual(request.participant_identity, "caller-1")
        self.assertEqual(request.transfer_to, "sip:staff@pbx.example")

    async def test_rejected_transfer_keeps_caller_connected_and_allows_retry(self):
        job, context = call_context()
        job.api.sip.transfer_sip_participant.side_effect = [
            api.TransferSIPParticipantResponse(status=api.STS_TRANSFER_FAILED),
            api.TransferSIPParticipantResponse(status=api.STS_TRANSFER_SUCCESSFUL),
        ]
        handoff = HumanHandoff(job, "+15551234567")
        with self.assertRaisesRegex(ToolError, "Staff could not be reached"):
            await handoff.transfer_to_human(context, caller_confirmed=True)
        context.session.shutdown.assert_not_called()
        await handoff.transfer_to_human(context, caller_confirmed=True)
        self.assertEqual(job.api.sip.transfer_sip_participant.await_count, 2)

    async def test_definite_api_rejection_allows_retry(self):
        job, context = call_context()
        job.api.sip.transfer_sip_participant.side_effect = [
            api.TwirpError("failed_precondition", "private provider error", status=412),
            api.TransferSIPParticipantResponse(status=api.STS_TRANSFER_SUCCESSFUL),
        ]
        handoff = HumanHandoff(job, "+15551234567")
        with self.assertRaisesRegex(ToolError, "request was rejected") as caught:
            await handoff.transfer_to_human(context, caller_confirmed=True)
        self.assertNotIn("private provider error", str(caught.exception))
        context.session.shutdown.assert_not_called()
        await handoff.transfer_to_human(context, caller_confirmed=True)

    async def test_uncertain_network_outcome_blocks_repeated_transfers(self):
        for error in [
            asyncio.TimeoutError(),
            aiohttp.ClientConnectionError(),
            api.TwirpError("unavailable", "private provider error", status=503),
        ]:
            with self.subTest(error=type(error).__name__):
                job, context = call_context()
                job.api.sip.transfer_sip_participant.side_effect = error
                handoff = HumanHandoff(job, "+15551234567")
                with self.assertRaisesRegex(ToolError, "outcome is unknown"):
                    await handoff.transfer_to_human(context, caller_confirmed=True)
                with self.assertRaisesRegex(ToolError, "already started"):
                    await handoff.transfer_to_human(context, caller_confirmed=True)
                job.api.sip.transfer_sip_participant.assert_awaited_once()
                context.session.shutdown.assert_not_called()

    async def test_ongoing_response_is_not_reported_as_success(self):
        job, context = call_context()
        job.api.sip.transfer_sip_participant.return_value = (
            api.TransferSIPParticipantResponse(status=api.STS_TRANSFER_ONGOING)
        )
        handoff = HumanHandoff(job, "+15551234567")
        with self.assertRaisesRegex(ToolError, "outcome is unknown"):
            await handoff.transfer_to_human(context, caller_confirmed=True)
        with self.assertRaises(ToolError):
            await handoff.transfer_to_human(context, caller_confirmed=True)
        context.session.shutdown.assert_not_called()
        job.api.sip.transfer_sip_participant.assert_awaited_once()

    async def test_parallel_tool_calls_issue_one_request(self):
        job, context = call_context()
        announced = asyncio.Event()
        release = asyncio.Event()

        async def say(*args, **kwargs):
            announced.set()
            await release.wait()

        context.session.say.side_effect = say
        handoff = HumanHandoff(job, "+15551234567")
        first = asyncio.create_task(
            handoff.transfer_to_human(context, caller_confirmed=True)
        )
        await announced.wait()
        try:
            with self.assertRaises(ToolError):
                await handoff.transfer_to_human(context, caller_confirmed=True)
        finally:
            release.set()
            await first
        job.api.sip.transfer_sip_participant.assert_awaited_once()

    async def test_cancellation_after_request_does_not_allow_duplicate(self):
        job, context = call_context()
        started = asyncio.Event()

        async def transfer(request):
            started.set()
            await asyncio.Future()

        job.api.sip.transfer_sip_participant.side_effect = transfer
        handoff = HumanHandoff(job, "+15551234567")
        task = asyncio.create_task(
            handoff.transfer_to_human(context, caller_confirmed=True)
        )
        await started.wait()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        with self.assertRaises(ToolError):
            await handoff.transfer_to_human(context, caller_confirmed=True)
        job.api.sip.transfer_sip_participant.assert_awaited_once()

    async def test_announcement_failure_does_not_send_refer(self):
        job, context = call_context()
        context.session.say.side_effect = RuntimeError("speech unavailable")
        handoff = HumanHandoff(job, "+15551234567")
        with self.assertRaises(RuntimeError):
            await handoff.transfer_to_human(context, caller_confirmed=True)
        job.api.sip.transfer_sip_participant.assert_not_awaited()
        context.session.say.side_effect = None
        await handoff.transfer_to_human(context, caller_confirmed=True)
        job.api.sip.transfer_sip_participant.assert_awaited_once()

    async def test_announcement_timeout_can_be_retried_without_an_uncertain_refer(self):
        job, context = call_context()
        context.session.say.side_effect = asyncio.TimeoutError()
        handoff = HumanHandoff(job, "+15551234567")
        with self.assertRaisesRegex(ToolError, "No transfer was started"):
            await handoff.transfer_to_human(context, caller_confirmed=True)
        job.api.sip.transfer_sip_participant.assert_not_awaited()
        context.session.say.side_effect = None
        await handoff.transfer_to_human(context, caller_confirmed=True)
        job.api.sip.transfer_sip_participant.assert_awaited_once()

    async def test_optional_tool_registration_and_configuration(self):
        job, _ = call_context()
        with patch.dict(os.environ, {"HUMAN_TRANSFER_TO": ""}):
            agent = create_agent(job)
            self.assertEqual(agent.tools, [])
            self.assertEqual(agent.instructions, BASE_INSTRUCTIONS)
        with patch.dict(os.environ, {"HUMAN_TRANSFER_TO": "+15551234567"}):
            agent = create_agent(job)
            self.assertEqual(
                [tool.info.name for tool in agent.tools], ["transfer_to_human"]
            )
            self.assertIn("qualified", agent.instructions)
            schema = function_arguments_to_pydantic_model(
                agent.tools[0]
            ).model_json_schema()
            self.assertEqual(set(schema["properties"]), {"caller_confirmed"})
            self.assertEqual(schema["required"], ["caller_confirmed"])

    async def test_invalid_targets_and_ring_windows_fail_configuration(self):
        job, _ = call_context()
        for target in [
            "",
            "12345",
            "https://example.com",
            "tel:+0123",
            "sip:a@b\r\nX: y",
        ]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                HumanHandoff(job, target)
        for timeout in [0, -1, 121]:
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                HumanHandoff(job, "+15551234567", timeout)


class HandoffHTTPTests(unittest.IsolatedAsyncioTestCase):
    """Exercise the tool against an actual local LiveKit SDK HTTP request."""

    async def asyncSetUp(self):
        self.requests = []
        self.response_status = api.STS_TRANSFER_SUCCESSFUL
        self.key = "test-key"
        self.secret = "local-test-signing-secret-32-characters"

        async def transfer(request):
            token = request.headers["Authorization"].removeprefix("Bearer ")
            claims = jwt.decode(token, self.secret, algorithms=["HS256"])
            self.assertEqual(claims["iss"], self.key)
            self.assertEqual(claims["video"]["room"], "customer-room")
            self.assertTrue(claims["video"]["roomAdmin"])
            self.assertTrue(claims["sip"]["call"])
            self.assertEqual(request.content_type, "application/protobuf")
            payload = api.TransferSIPParticipantRequest.FromString(await request.read())
            self.requests.append(payload)
            return web.Response(
                body=api.TransferSIPParticipantResponse(
                    transfer_id="TR_local", status=self.response_status
                ).SerializeToString(),
                content_type="application/protobuf",
            )

        app = web.Application()
        app.router.add_post("/twirp/livekit.SIP/TransferSIPParticipant", transfer)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        port = self.runner.addresses[0][1]
        self.client = api.LiveKitAPI(
            f"http://127.0.0.1:{port}", api_key=self.key, api_secret=self.secret
        )

    async def asyncTearDown(self):
        await self.client.aclose()
        await self.runner.cleanup()

    async def test_authenticated_self_hosted_transfer(self):
        job, context = call_context()
        job.api = self.client
        await HumanHandoff(job, "+15551234567").transfer_to_human(
            context, caller_confirmed=True
        )
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.requests[0].participant_identity, "caller-1")
        self.assertEqual(self.requests[0].transfer_to, "tel:+15551234567")
        context.session.shutdown.assert_called_once()

    async def test_failed_http_result_keeps_agent_running(self):
        self.response_status = api.STS_TRANSFER_FAILED
        job, context = call_context()
        job.api = self.client
        with self.assertRaisesRegex(ToolError, "Staff could not be reached"):
            await HumanHandoff(job, "+15551234567").transfer_to_human(
                context, caller_confirmed=True
            )
        self.assertEqual(len(self.requests), 1)
        context.session.shutdown.assert_not_called()


if __name__ == "__main__":
    unittest.main()
