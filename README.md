# Live Call

[![Standalone verification](https://github.com/archivv-nptel/live-call/actions/workflows/ci-standalone-verify.yml/badge.svg)](https://github.com/archivv-nptel/live-call/actions/workflows/ci-standalone-verify.yml)

Live Call combines a Python voice agent framework and a Go SIP bridge in a standalone monorepo. A four-service Docker Compose stack runs Redis, the self-hosted LiveKit SFU, the locally built SIP bridge, and a locally built voice agent. LiveKit Cloud accounts and inference credentials are optional.

Project repository · https://github.com/archivv-nptel/live-call

## Source and layout

| Directory | Contents | Upstream revision |
| --- | --- | --- |
| `agents/` | LiveKit Agents, provider plugins, examples, and tests | `19ca9c9737b2ce6d4d9fdeeff828d439aa1a996c` |
| `sip/` | LiveKit SIP bridge and Go tests | `2c4d597e74a96f99df5179fb11811c75c5bb21d8` |
| `deploy/` | Local server configs, agent Dockerfile, starter worker, and tree checks | Live Call integration |
| `.github/workflows/` | All 18 promoted upstream workflows and standalone verification | Adapted for this monorepo |

Agents originates from https://github.com/livekit/agents and SIP from https://github.com/livekit/sip. Both are Apache-2.0. Original copyright headers, `agents/LICENSE`, `sip/LICENSE.txt`, and all upstream NOTICE files are retained. Root `LICENSE` is an exact copy of `agents/LICENSE`. The original Python distribution/import names and Go module/import paths continue to identify their upstream packages.

The integration updates repository links, adds standalone deployment, promotes and gates workflows, replaces two temporary-path fixtures, fixes seven upstream Go vet diagnostics, and handles REFER notifications racing with call teardown. The local worker explicitly connects directly to the Compose SFU. Upstream history and tags are omitted from the single root commit. Dependencies resolve from PyPI and Go module services, with no external source repositories vendored.

## Local quickstart

Use Linux with Docker Engine and Docker Compose v2.24 or newer, Git, and Git LFS. Start from the repository root.

```sh
git clone https://github.com/archivv-nptel/live-call.git
cd live-call
git lfs install
git lfs pull
git lfs checkout
git lfs fsck
cp .env.example .env
docker compose -f docker-compose.local.yml config --quiet
docker compose -f docker-compose.local.yml up --build -d
docker compose -f docker-compose.local.yml ps
docker compose -f docker-compose.local.yml logs -f agent sip
```

The SFU listens on TCP 7880 for HTTP/WebSocket signaling, TCP 7881 and UDP 50000–50100 for WebRTC. SIP listens on TCP/UDP 5060 and UDP 10000–10100 for RTP. Redis stays on the Compose network. Agent HTTP health uses port 8091 inside its container. The stack uses no host port 8080. Inspect agent health with `docker inspect --format '{{.State.Health.Status}}' live-call-agent-1`.

The placeholders `devkey` and `secret` are public development values shared by both YAML configs and `.env.example`. The server logs a short-secret warning for this requested local configuration. Before a public deployment, replace the key and secret consistently in `deploy/livekit.yaml`, `deploy/sip-config.yaml`, and `.env` with a unique secret of at least 32 characters. Configure TLS/WSS, firewall rules, and authenticated SIP trunks before exposing the stack.

The SFU discovers SIP through their shared Redis/PSRPC bus. The current server enables this automatically and has no `enable_sip` YAML option. The SIP image builds from the upstream Dockerfile at `sip/build/sip/Dockerfile`. Its build working directory is `/src`.

```text
SIP caller -> SIP bridge -> self-hosted LiveKit room <-> Live Call agent
                   |                |
                   +----- Redis ----+
```

## Voice models and providers

Run your model servers separately on the Docker host or another reachable machine. The four-service stack supplies call infrastructure and the worker. Actual conversation requires a running LLM, STT, and TTS endpoint with the configured models installed. Default settings use Ollama/vLLM-compatible chat on host port 11434 and Speaches-compatible STT/TTS on host port 8002. These endpoints are reached through `host.docker.internal`, with Linux host-gateway mapping supplied by Compose. A model server must listen on an interface reachable from the containers. Ports and model names are editable in `.env`.

Default provider selection uses explicit `openai.LLM`, `openai.STT`, and `openai.TTS` plugins against the local URLs. `LOCAL_API_KEY=local-dev-no-auth` is a dummy bearer label for local servers that accept arbitrary authentication strings. Supply the server's actual authentication when required. Silero VAD uses the small bundled upstream ONNX resource, which is retained in Git LFS. No Hugging Face or turn-detector weights are downloaded by the standalone build.

For BYOK OpenAI, set `OPENAI_API_KEY`, change each relevant base URL to `https://api.openai.com/v1`, and set compatible model names and a voice. For Gemini chat, set `LLM_PROVIDER=google`, `GOOGLE_API_KEY`, and `LLM_MODEL`. For Deepgram transcription, set `STT_PROVIDER=deepgram`, `DEEPGRAM_API_KEY`, and `STT_MODEL`. For ElevenLabs speech, set `TTS_PROVIDER=elevenlabs`, `ELEVEN_API_KEY`, `TTS_MODEL`, and `TTS_VOICE` to your voice ID. These plugins are included in the agent image. Restart the agent after changing `.env`.

The proprietary `agents/livekit-plugins/livekit-plugins-krisp/` source is retained intact for provenance. The standalone Dockerfile and install commands select open plugins explicitly and exclude Krisp. Upstream examples and the full development workspace include additional optional integrations with their own requirements.

External OTLP export is disabled in the agent by `OTEL_SDK_DISABLED=true`. Standalone configs contain no LiveKit Cloud inference, Langfuse, or Datadog configuration. SIP exposes an internal Prometheus endpoint on 9090 as requested. It has no host port mapping or external collector. SFU and agent Prometheus export are unset.

## Connect a caller

Use the LiveKit CLI or server SDK with your self-hosted signaling URL and matching key/secret to create a SIP inbound trunk and SIP dispatch rule. Route calls to a LiveKit room. The starter worker registers for automatic dispatch, so the room receives an agent automatically. For outbound calls, configure a trunk for your chosen SIP carrier and use the self-hosted SIP API to create the participant. Carrier account values belong in private configuration.

With `use_external_ip: false`, the local configuration advertises container-network addresses. SIP clients and WebRTC peers on the same reachable Docker network can use those addresses. For host/LAN clients, configure reachable advertised addresses, including SIP `nat_1_to_1_ip` and `media_nat_1_to_1_ip`, and the SFU RTC node address as appropriate for your network. On a public VPS, set `use_external_ip: true` in the SIP and SFU RTC configs and permit the published media ports. Public SIP/PSTN routing also requires carrier trunk and dispatch provisioning. Docker Desktop and Cloud TCP previews have platform-specific UDP reachability limits.

## Human handoff (F5)

Set `HUMAN_TRANSFER_TO` in your private `.env` to an E.164 staff number such as `+15551234567`, `tel:+15551234567`, or a SIP address such as `sip:staff@your-pbx.example`. Set `HUMAN_TRANSFER_RINGING_SECONDS` to the ringing window in seconds, from 1 to 120, with a default of 30. Apply the configuration with `docker compose -f docker-compose.local.yml up -d --build agent`.

The starter agent exposes `transfer_to_human` when a destination is configured. Use a model that supports tool calling. The assistant offers handoff when the caller requests a person, needs escalation, or agrees to staff follow-up for a qualified lead. An explicit request to speak to staff counts as agreement. The tool waits for its announcement to finish, then sends `TransferSIPParticipant` through the job's self-hosted LiveKit API. It selects the session's linked SIP participant and uses the configured destination. Callers and model-generated arguments cannot choose another phone number.

The SIP provider must support REFER transfers and final NOTIFY outcomes. The bridge plays a dial tone while staff are being connected. On a confirmed successful transfer, the assistant shuts down its original session. If staff are unavailable, the assistant continues helping and can retry on the caller's request. A timeout, interrupted request, or uncertain result blocks further transfer attempts for that call to avoid duplicate handoffs. A blank destination leaves the tool disabled. Browser and console sessions receive a message explaining that the tool requires a SIP phone caller.

For a carrier smoke test, configure a staff destination and a REFER-capable trunk, start a phone call to the agent, and ask to speak to a person. Confirm that the announcement finishes, staff are dialed, and the caller reaches staff after answer. Repeat with a busy or unavailable staff endpoint and confirm that the AI conversation continues. These checks require your carrier and model endpoints. The keyless tests use the real LiveKit SDK against a local HTTP endpoint, checking the signed room/SIP grants, protobuf request, confirmed and failed outcomes, retries, cancellations, and concurrent tool calls.

```sh
../live-call-venv/bin/python -m unittest discover -s deploy -p 'test_handoff.py' -v
```

## Development and verification

Use an external virtual environment and explicit local packages for the keyless smoke workflow. `uv pip` resolves the remaining dependencies through PyPI.

```sh
uv venv ../live-call-venv
uv pip install --python ../live-call-venv/bin/python -e ./agents/livekit-agents \
  ./agents/livekit-plugins/livekit-plugins-silero \
  ./agents/livekit-plugins/livekit-plugins-openai \
  pytest pytest-asyncio pytest-asyncio-concurrent pyyaml ruff==0.15.22
../live-call-venv/bin/python -c 'import livekit.agents; print(livekit.agents.__file__)'
../live-call-venv/bin/python deploy/verify_tree.py
../live-call-venv/bin/python -m py_compile deploy/starter_agent.py
cd agents
../../live-call-venv/bin/python -m pytest --unit -q \
  tests/test_aio.py tests/test_audio_byte_stream.py \
  tests/test_api_connect_options.py tests/test_chat_ctx.py
../../live-call-venv/bin/ruff check .
../../live-call-venv/bin/ruff format --check .
```

Place another option such as `-q` immediately after `--unit` when specifying test files because the upstream category flag accepts an optional provider argument. The smoke selection exercises async primitives, PCM chunk preservation, connection-option validation, and chat context behavior. Broader provider tests require their respective extras, credentials, models, or Toxiproxy. `agents/tests/Dockerfile.toxiproxy` is test-only.

For native SIP development use the Go version from `sip/go.mod`, a C compiler, `pkg-config`, `libopus-dev`, `libopusfile-dev`, and `libsoxr-dev`. The SIP Dockerfile installs these build prerequisites automatically.

```sh
cd sip
go mod verify
go vet ./...
go test -p 1 ./pkg/...
go build -o ../../live-call-sip-local ./cmd/livekit-sip
```

Keep the optional native binary outside tracked paths and remove it after use. Docker-based integration and cloud suites under `sip/test/` are separate from the package unit tests.

The imported SIP revision exposed intermittent `TestTransfer` failures when transaction termination raced a queued response or BYE removed a call before its final REFER notification arrived. The standalone integration drains queued transaction responses and retains REFER notification handlers briefly after active-call removal. Regression tests cover both directions and media workers are joined during test cleanup. Local verification passed ten consecutive transfer runs and the full Go package suite, with five upstream skips. An unrelated 10 ms `TestDrainPort` timing assertion failed locally and passed on the full-suite rerun. Module verification, Go vet, and the SIP binary build passed. Python verification previously passed 163 core smoke tests and 131 fixture tests. Live provider and carrier calls require configured endpoints and credentials.

All promoted workflows live at the repository root with `agents-` or `sip-` prefixes. Core lint, selected Python unit tests, SIP package tests, and standalone verification run on pushes to `main` and manual dispatch using Ubuntu runners. Upstream release, tagging, publication, organization bots, and credential-dependent jobs retain their definitions behind upstream-repository guards. They skip in this repository, including manual dispatch. No push job creates tags or publishes packages/images. Artifact upload/download actions use v4. Non-core upstream job configurations remain available for maintainers to adapt deliberately.

## LFS and repository integrity

The original 12 LFS resources total approximately 6 MB. LFS attributes and resolved assets are retained. After cloning, run `git lfs pull`, `git lfs checkout`, `git lfs fsck`, and `python deploy/verify_tree.py` with PyYAML installed. The verifier rejects unresolved pointer stubs, gitlinks, submodule manifests, machine-specific temporary/workspace paths, malformed JSON/YAML/TOML, and inconsistent standalone service configuration. Dependency environments, caches, downloaded model weights, vendor directories, binaries, and private `.env` files are ignored.

Stop local services with `docker compose -f docker-compose.local.yml down`.

In managed Cloud, the saved environment installation script builds temporary Dockerfile copies with the machine CA mounted as a BuildKit secret. It uses Go's standard proxy with direct fallback when the proxy's object-storage redirect is unavailable. The saved startup instructions use the prepared images. The repository Dockerfiles use standard trust configuration for ordinary local and hosted-CI builds.
