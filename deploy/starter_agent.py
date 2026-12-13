"""Live Call voice worker with explicit provider plugins and local defaults."""

import os
from datetime import datetime
from zoneinfo import ZoneInfo

from livekit.agents import Agent, AgentServer, AgentSession, JobContext, cli
from livekit.plugins import openai, silero

if __package__:
    from .appointments import BookingWorker, Config
    from .appointment_tools import BOOKING_INSTRUCTIONS, appointment_tools
else:
    from appointments import BookingWorker, Config
    from appointment_tools import BOOKING_INSTRUCTIONS, appointment_tools

server = AgentServer(
    port=8091, num_idle_processes=1, prometheus_port=None, http_proxy=None
)


def models():
    """Resolve models explicitly, avoiding the hosted inference gateway."""
    local_key = os.getenv("LOCAL_API_KEY", "local-dev-no-auth")
    key = os.getenv("OPENAI_API_KEY") or local_key
    llm_provider = os.getenv("LLM_PROVIDER", "openai")
    stt_provider = os.getenv("STT_PROVIDER", "openai")
    tts_provider = os.getenv("TTS_PROVIDER", "openai")
    if llm_provider == "google":
        from livekit.plugins import google

        llm = google.LLM(model=os.getenv("LLM_MODEL", "gemini-2.5-flash"))
    elif llm_provider == "openai":
        llm = openai.LLM(
            model=os.getenv("LLM_MODEL", "llama3.2"),
            base_url=os.getenv("LLM_BASE_URL", "http://host.docker.internal:11434/v1"),
            api_key=key,
        )
    else:
        raise ValueError(f"Unsupported LLM_PROVIDER {llm_provider!r}")
    if stt_provider == "deepgram":
        from livekit.plugins import deepgram

        stt = deepgram.STT(model=os.getenv("STT_MODEL", "nova-3"))
    elif stt_provider == "openai":
        stt = openai.STT(
            model=os.getenv("STT_MODEL", "Systran/faster-whisper-small"),
            base_url=os.getenv("STT_BASE_URL", "http://host.docker.internal:8002/v1"),
            api_key=key,
        )
    else:
        raise ValueError(f"Unsupported STT_PROVIDER {stt_provider!r}")
    if tts_provider == "elevenlabs":
        from livekit.plugins import elevenlabs

        tts = elevenlabs.TTS(
            model=os.getenv("TTS_MODEL", "eleven_flash_v2_5"),
            voice_id=os.environ["TTS_VOICE"],
        )
    elif tts_provider == "openai":
        tts = openai.TTS(
            model=os.getenv("TTS_MODEL", "hexgrad/Kokoro-82M"),
            voice=os.getenv("TTS_VOICE", "af_heart"),
            base_url=os.getenv("TTS_BASE_URL", "http://host.docker.internal:8002/v1"),
            api_key=key,
        )
    else:
        raise ValueError(f"Unsupported TTS_PROVIDER {tts_provider!r}")
    return llm, stt, tts


booking_config = Config.from_env()
booking_worker = BookingWorker(booking_config) if booking_config else None


@server.on("worker_started")
def start_appointment_worker():
    """Recover approved bookings and send queued confirmations from the main worker."""
    if booking_worker:
        booking_worker.start()


def build_agent(call_id):
    tools = appointment_tools(booking_config, call_id)
    instructions = "You are the Live Call assistant. Give concise spoken responses."
    if tools:
        today = datetime.now(ZoneInfo(booking_config.timezone)).date()
        instructions += (
            f"\nBusiness timezone: {booking_config.timezone}. Today's business date: {today}. "
            f"Confirmation channel: {booking_config.channel}. "
            "If the channel is none, do not offer text confirmations.\n"
            + BOOKING_INSTRUCTIONS
        )
    return Agent(instructions=instructions, tools=tools)


@server.rtc_session()
async def entrypoint(ctx: JobContext):
    llm, stt, tts = models()
    session = AgentSession(llm=llm, stt=stt, tts=tts, vad=silero.VAD.load())
    await session.start(
        room=ctx.room,
        agent=build_agent(ctx.job.id),
    )
    await session.generate_reply(
        instructions="Greet the caller and ask how you can help."
    )


if __name__ == "__main__":
    cli.run_app(server)
