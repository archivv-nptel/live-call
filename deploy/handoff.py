"""Human handoff tools for the standalone Live Call agent."""

from __future__ import annotations

import asyncio
import logging
import os
import re

import aiohttp
from google.protobuf.duration_pb2 import Duration

from livekit import api, rtc
from livekit.agents import Agent, JobContext, RunContext
from livekit.agents.llm import ToolError, ToolResult, function_tool

logger = logging.getLogger("live-call.handoff")

BASE_INSTRUCTIONS = "You are the Live Call assistant. Give concise spoken responses."
HANDOFF_INSTRUCTIONS = (
    " Offer a human handoff when the caller requests staff, needs escalation, or a qualified "
    "lead wants staff follow-up. Obtain the caller's agreement before using transfer_to_human. "
    "An explicit request to speak to a person counts as agreement. Never invent a destination "
    "or claim that a transfer completed unless the tool confirms it. If staff are unavailable, "
    "continue helping the caller. If the outcome is unknown, explain that uncertainty and "
    "avoid repeating the transfer."
)


class HumanHandoff:
    """Transfer one session's linked SIP caller to a configured staff destination."""

    def __init__(self, job: JobContext, target: str, ringing_seconds: int = 30) -> None:
        target = target.strip()
        if re.fullmatch(r"\+[1-9][0-9]{6,14}", target):
            target = f"tel:{target}"
        if not re.fullmatch(
            r"tel:\+[1-9][0-9]{6,14}|sips?:[^@\s<>]+@[^@\s<>]+", target
        ):
            raise ValueError("HUMAN_TRANSFER_TO must be an E.164 number or SIP address")
        if not 1 <= ringing_seconds <= 120:
            raise ValueError("HUMAN_TRANSFER_RINGING_SECONDS must be between 1 and 120")
        self._job = job
        self._target = target
        self._ringing_seconds = ringing_seconds
        self._state = "ready"

    @function_tool
    async def transfer_to_human(
        self, context: RunContext, caller_confirmed: bool
    ) -> ToolResult:
        """Connect the current phone caller to the configured human staff destination.

        Use after the caller requests a person or agrees to a suggested escalation,
        including follow-up for a qualified lead. The destination is configured by
        the operator and cannot be changed by the caller or the model.

        Args:
            caller_confirmed: True only when the caller has agreed to the handoff.
        """
        if not caller_confirmed:
            raise ToolError("Ask the caller whether they want to speak to staff first.")
        if self._state != "ready":
            raise ToolError(
                "A handoff has already started or its outcome is unknown. "
                "Do not start another transfer for this call."
            )
        try:
            participant = context.session.room_io.linked_participant
        except RuntimeError as exc:
            raise ToolError(
                "Human handoff requires a connected SIP phone caller."
            ) from exc
        if (
            participant is None
            or participant.kind != rtc.ParticipantKind.PARTICIPANT_KIND_SIP
        ):
            raise ToolError("Human handoff is available for SIP phone callers only.")

        # Set before awaiting so concurrent tool calls cannot issue duplicate REFERs.
        self._state = "preparing"
        try:
            context.disallow_interruptions()
            await context.wait_for_playout()
            await context.session.say(
                "Please hold while I connect you to a member of our team.",
                allow_interruptions=False,
            )
            request = api.TransferSIPParticipantRequest(
                room_name=self._job.room.name,
                participant_identity=participant.identity,
                transfer_to=self._target,
                play_dialtone=True,
                ringing_timeout=Duration(seconds=self._ringing_seconds),
            )
            self._state = "transferring"
            response = await self._job.api.sip.transfer_sip_participant(request)
            if response.status == api.STS_TRANSFER_SUCCESSFUL:
                self._state = "transferred"
                logger.info("Human handoff completed")
                context.session.shutdown(drain=False)
                return ToolResult("Human handoff completed.", reply_required=False)
            if response.status == api.STS_TRANSFER_FAILED:
                self._state = "ready"
                raise ToolError(
                    "Staff could not be reached. Continue assisting the caller. "
                    "You may retry if the caller asks."
                )
            raise ToolError(
                "The handoff may still be in progress. Its outcome is unknown. "
                "Do not claim success or retry the transfer."
            )
        except api.TwirpError as exc:
            # These errors confirm the request was rejected. Transport errors and
            # timeouts can occur after a REFER was sent, so their outcome is unknown.
            if exc.code in {
                "invalid_argument",
                "not_found",
                "permission_denied",
                "unauthenticated",
                "failed_precondition",
                "unimplemented",
                "resource_exhausted",
            }:
                self._state = "ready"
                raise ToolError(
                    "The handoff request was rejected. Continue assisting the caller."
                ) from exc
            logger.warning(
                "Handoff API returned an uncertain outcome", extra={"code": exc.code}
            )
            raise ToolError(
                "The handoff outcome is unknown. Continue helping if the caller is still "
                "connected. Do not claim success or repeat the transfer."
            ) from exc
        except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
            if self._state == "preparing":
                raise ToolError(
                    "The handoff announcement could not finish. No transfer was started. "
                    "Continue assisting the caller."
                ) from exc
            logger.warning("Handoff connection failed")
            raise ToolError(
                "The handoff connection failed and its outcome is unknown. "
                "Do not claim success or repeat the transfer."
            ) from exc
        finally:
            if self._state == "preparing":
                self._state = "ready"
            elif self._state == "transferring":
                self._state = "unknown"


def create_agent(job: JobContext) -> Agent:
    """Build a standalone assistant, enabling handoff when a target is configured."""
    target = os.getenv("HUMAN_TRANSFER_TO", "").strip()
    if not target:
        return Agent(instructions=BASE_INSTRUCTIONS)
    ringing_seconds = int(os.getenv("HUMAN_TRANSFER_RINGING_SECONDS", "30"))
    handoff = HumanHandoff(job, target, ringing_seconds)
    return Agent(
        instructions=BASE_INSTRUCTIONS + HANDOFF_INSTRUCTIONS,
        tools=[handoff.transfer_to_human],
    )
