"""Live Call voice worker with explicit provider plugins and local defaults."""

import os

from livekit.agents import Agent, AgentServer, AgentSession, JobContext, cli
from livekit.plugins import openai, silero

if __package__:
    from .post_call import Config, PostCallHooks
else:
    from post_call import Config, PostCallHooks

server = AgentServer(
    port=8091, num_idle_processes=1, prometheus_port=None, http_proxy=None
)


def language_model():
    """Create the configured local or BYOK language model."""
    local_key = os.getenv("LOCAL_API_KEY", "local-dev-no-auth")
    key = os.getenv("OPENAI_API_KEY") or local_key
    llm_provider = os.getenv("LLM_PROVIDER", "openai")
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
    return llm


def models():
    """Resolve models explicitly, avoiding the hosted inference gateway."""
    llm = language_model()
    local_key = os.getenv("LOCAL_API_KEY", "local-dev-no-auth")
    key = os.getenv("OPENAI_API_KEY") or local_key
    stt_provider = os.getenv("STT_PROVIDER", "openai")
    tts_provider = os.getenv("TTS_PROVIDER", "openai")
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


post_call_config = Config.from_env()
post_call_hooks = (
    PostCallHooks(post_call_config, language_model) if post_call_config else None
)


@server.on("worker_started")
def start_post_call_delivery():
    """Deliver persisted post-call events from the main worker process."""
    if post_call_hooks is not None:
        post_call_hooks.start()


async def on_session_end(ctx: JobContext):
    """Persist the final report while the SDK still owns the completed job context."""
    if post_call_hooks is not None:
        await post_call_hooks.capture(ctx)


@server.rtc_session(on_session_end=on_session_end)
async def entrypoint(ctx: JobContext):
    llm, stt, tts = models()
    session = AgentSession(llm=llm, stt=stt, tts=tts, vad=silero.VAD.load())
    await session.start(
        room=ctx.room,
        agent=Agent(
            instructions="You are the Live Call assistant. Give concise spoken responses."
        ),
    )
    await session.generate_reply(
        instructions="Greet the caller and ask how you can help."
    )


if __name__ == "__main__":
    cli.run_app(server)
