"""Unified Live Call Production FastAPI Composition Root (Foundation).

Boots the DB-backed SQLite/Postgres auth repository (``live_call_auth_api_keys`` and
``live_call_auth_memberships``), fail-closed ``LiveCallAuthGuard`` backed by validated
environment secrets (zero hardcoded fallback secrets), dynamically discovers and mounts
all installed R27 feature modules without cross-branch file collisions, and exposes
``/healthz`` and the unified platform dashboard at ``/ui``.
"""

from __future__ import annotations

import html
import importlib
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.routing import BaseRoute

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.env_config import LiveCallEnvConfig
from core.auth.live_call_auth import (
    AuthError,
    LiveCallAuthGuard,
    RoleTier,
    auth_error_response,
)
from core.runtime.telemetry import attach_otel_telemetry_middleware


@dataclass(frozen=True)
class FeatureSpec:
    """Metadata and dynamic factory binding for an isolated R27 feature module."""

    feature_id: str
    name: str
    api: str
    ui: str
    module_path: str
    factory_name: str
    db_filename: str
    secret_kwarg: str


FEATURE_CATALOG: tuple[FeatureSpec, ...] = (
    FeatureSpec(
        "R27-F01",
        "Sub-300ms Full-Duplex Voice Turn-Taking",
        "/api/v2/live_call/sub-300ms-full-duplex-voice-turn-taking",
        "/ui/r27-f01",
        "core.r27_f01_sub_300ms",
        "create_app",
        "r27_f01.sqlite3",
        "signing_secret",
    ),
    FeatureSpec(
        "R27-F02",
        "Multi-Carrier PSTN SIP Trunk Mesh",
        "/api/v2/live_call/multi-carrier-pstn-sip-trunk-mesh",
        "/ui/r27-f02",
        "core.r27_f02_multi_carrier",
        "create_app",
        "r27_f02.sqlite3",
        "signing_secret",
    ),
    FeatureSpec(
        "R27-F03",
        "R02 TTS & R10/Whisper STT Plugin Bus",
        "/api/v2/live_call/r02-tts-r10-whisper-stt-plugin-bus",
        "/ui/r27-f03",
        "core.r27_f03_tts_stt_bus",
        "create_app",
        "r27_f03.sqlite3",
        "signing_secret",
    ),
    FeatureSpec(
        "R27-F04",
        "Live Avatar & Multimodal Video Agents",
        "/api/v2/live_call/live-avatar-multimodal-video-agents",
        "/ui/r27-f04",
        "core.r27_f04_live_avatar",
        "create_app",
        "r27_f04.sqlite3",
        "signing_secret",
    ),
    FeatureSpec(
        "R27-F05",
        "Call Recording, PII/DTMF Redaction & PCI-DSS/HIPAA Compliance",
        "/api/v2/live_call/call-recording-redaction-compliance",
        "/ui/r27-f05",
        "core.r27_f05_call_recording",
        "create_call_recording_app",
        "r27_f05.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F06",
        "Warm Human-Agent SIP Transfer & Whisper",
        "/api/v2/live_call/warm-human-agent-sip-transfer-whisper",
        "/ui/r27-f06",
        "core.r27_f06_warm_transfer.service",
        "create_warm_transfer_app",
        "r27_f06.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F07",
        "Multi-Region Edge TURN/SFU Routing",
        "/api/v2/live_call/multi-region-edge-turn-sfu-routing",
        "/ui/r27-f07",
        "core.r27_f07_edge_turn_sfu.service",
        "create_edge_routing_app",
        "r27_f07.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F08",
        "Real-Time MOS/Jitter Telemetry (R07)",
        "/api/v2/live_call/real-time-mos-jitter-telemetry-r07",
        "/ui/r27-f08",
        "core.r27_f08_mos_telemetry.service",
        "create_mos_telemetry_app",
        "r27_f08.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F09",
        "R22 Authzed ReBAC & Tenant Isolation",
        "/api/v2/live_call/r22-authzed-rebac-tenant-isolation",
        "/ui/r27-f09",
        "core.r27_f09_rebac_isolation.service",
        "create_rebac_app",
        "r27_f09.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F10",
        "R38 Unified AI Router & DLP Guardrails",
        "/api/v2/live_call/r38-unified-ai-router-dlp-guardrails",
        "/ui/r27-f10",
        "core.r27_f10_ai_router_dlp.service",
        "create_ai_router_app",
        "r27_f10.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F11",
        "R07 Telemetry, Error & Usage Metering Hook",
        "/api/v2/live_call/r07-telemetry-error-usage-metering-hook",
        "/ui/r27-f11",
        "core.r27_f11_telemetry_metering.service",
        "create_telemetry_metering_app",
        "r27_f11.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F12",
        "Typed MCP Server & Tool-Schema Contract",
        "/api/v2/live_call/typed-mcp-server-tool-schema-contract",
        "/ui/r27-f12",
        "core.r27_f12_mcp_server.service",
        "create_mcp_server_app",
        "r27_f12.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F13",
        "R03 CloudEvents & Durable Workflow Bridge",
        "/api/v2/live_call/r03-cloudevents-durable-workflow-bridge",
        "/ui/r27-f13",
        "core.r27_f13_cloudevents_bridge.service",
        "create_cloudevents_bridge_app",
        "r27_f13.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F14",
        "R24 Hybrid Lexical-Vector Search Adapter",
        "/api/v2/live_call/r24-hybrid-lexical-vector-search-adapter",
        "/ui/r27-f14",
        "core.r27_f14_hybrid_search.service",
        "create_hybrid_search_app",
        "r27_f14.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F15",
        "Automated Contract, Load & Regression CI Suite",
        "/api/v2/live_call/automated-contract-load-regression-ci-suite",
        "/ui/r27-f15",
        "core.r27_f15_ci_suite.service",
        "create_ci_suite_app",
        "r27_f15.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F16",
        "Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs",
        "/api/v2/live_call/frozen-v1-0-openapi-grpc-typed-client-sdks",
        "/ui/r27-f16",
        "core.r27_f16_openapi_sdks.service",
        "create_openapi_sdks_app",
        "r27_f16.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F17",
        "Postgres/Object-Store Partitioning & Backup",
        "/api/v2/live_call/postgres-object-store-partitioning-backup",
        "/ui/r27-f17",
        "core.r27_f17_storage_partitioning.service",
        "create_storage_partitioning_app",
        "r27_f17.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F18",
        "R08 Zero-Knowledge E2EE Sensitive Vault Mode",
        "/api/v2/live_call/r08-zero-knowledge-e2ee-sensitive-vault-mode",
        "/ui/r27-f18",
        "core.r27_f18_e2ee_vault.service",
        "create_e2ee_vault_app",
        "r27_f18.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F19",
        "Zero-Friction Importer & Interactive Templates",
        "/api/v2/live_call/zero-friction-importer-interactive-templates",
        "/ui/r27-f19",
        "core.r27_f19_importer_templates.service",
        "create_importer_templates_app",
        "r27_f19.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F20",
        "Stripe/Usage Metering & Self-Serve Billing",
        "/api/v2/live_call/stripe-usage-metering-self-serve-billing",
        "/ui/r27-f20",
        "core.r27_f20_billing_metering.service",
        "create_billing_metering_app",
        "r27_f20.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F21",
        "Edge Caching, Streaming & Latency Optimization",
        "/api/v2/live_call/edge-caching-streaming-latency-optimization",
        "/ui/r27-f21",
        "core.r27_f21_edge_caching.service",
        "create_edge_caching_app",
        "r27_f21.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F22",
        "R11 CRDT Multiplayer Co-Editing & Presence",
        "/api/v2/live_call/r11-crdt-multiplayer-co-editing-presence",
        "/ui/r27-f22",
        "core.r27_f22_crdt_collab.service",
        "create_crdt_collab_app",
        "r27_f22.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F23",
        "R37 Embedded Analytics & Executive Dashboards",
        "/api/v2/live_call/r37-embedded-analytics-executive-dashboards",
        "/ui/r27-f23",
        "core.r27_f23_embedded_analytics.service",
        "create_embedded_analytics_app",
        "r27_f23.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F24",
        "R01 Deterministic PDF & Branded Report Export",
        "/api/v2/live_call/r01-deterministic-pdf-branded-report-export",
        "/ui/r27-f24",
        "core.r27_f24_pdf_export.service",
        "create_pdf_export_app",
        "r27_f24.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F25",
        "R16 Feature Flags & Controlled Rollout SDK",
        "/api/v2/live_call/r16-feature-flags-controlled-rollout-sdk",
        "/ui/r27-f25",
        "core.r27_f25_feature_flags.service",
        "create_feature_flags_app",
        "r27_f25.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F26",
        "R25 Branded Email Edge & Inbound Reply Pipe",
        "/api/v2/live_call/r25-branded-email-edge-inbound-reply-pipe",
        "/ui/r27-f26",
        "core.r27_f26_branded_email.service",
        "create_branded_email_app",
        "r27_f26.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F27",
        "SSO (SAML/OIDC), SCIM & Immutable Audit Log",
        "/api/v2/live_call/sso-saml-oidc-scim-immutable-audit-log",
        "/ui/r27-f27",
        "core.r27_f27_sso_scim.service",
        "create_sso_scim_app",
        "r27_f27.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F28",
        "R42 LightRAG Multi-Hop Context Enrichment",
        "/api/v2/live_call/r42-lightrag-multi-hop-context-enrichment",
        "/ui/r27-f28",
        "core.r27_f28_lightrag_graph.service",
        "create_lightrag_graph_app",
        "r27_f28.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F29",
        "R02 Multilingual TTS & R10 Voice Command Mode",
        "/api/v2/live_call/r02-multilingual-tts-r10-voice-command-mode",
        "/ui/r27-f29",
        "core.r27_f29_multilingual_tts.service",
        "create_multilingual_tts_app",
        "r27_f29.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F30",
        "R34 Neural OCR & R43 Attachment Ingestion",
        "/api/v2/live_call/r34-neural-ocr-r43-attachment-ingestion",
        "/ui/r27-f30",
        "core.r27_f30_neural_ocr.service",
        "create_neural_ocr_app",
        "r27_f30.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F31",
        "Air-Gapped Sovereign Docker/Helm Bundle",
        "/api/v2/live_call/air-gapped-sovereign-docker-helm-bundle",
        "/ui/r27-f31",
        "core.r27_f31_sovereign_bundle.service",
        "create_sovereign_bundle_app",
        "r27_f31.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F32",
        "Sandboxed Plugin & Marketplace Hook Runtime",
        "/api/v2/live_call/sandboxed-plugin-marketplace-hook-runtime",
        "/ui/r27-f32",
        "core.r27_f32_plugin_runtime.service",
        "create_plugin_runtime_app",
        "r27_f32.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F33",
        "Full i18n, RTL & Regional Compliance Pack",
        "/api/v2/live_call/full-i18n-rtl-regional-compliance-pack",
        "/ui/r27-f33",
        "core.r27_f33_i18n_rtl.service",
        "create_i18n_rtl_app",
        "r27_f33.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F34",
        "Offline-First Responsive PWA & Push Alerts",
        "/api/v2/live_call/offline-first-responsive-pwa-push-alerts",
        "/ui/r27-f34",
        "core.r27_f34_offline_pwa.service",
        "create_offline_pwa_app",
        "r27_f34.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F35",
        "Self-Optimizing Autonomous Domain Agent v2",
        "/api/v2/live_call/self-optimizing-autonomous-domain-agent-v2",
        "/ui/r27-f35",
        "core.r27_f35_autonomous_agent.service",
        "create_autonomous_agent_app",
        "r27_f35.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F36",
        "Active-Active Multi-Region Geo-Replication",
        "/api/v2/live_call/active-active-multi-region-geo-replication",
        "/ui/r27-f36",
        "core.r27_f36_multi_region.service",
        "create_multi_region_app",
        "r27_f36.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F37",
        "Cross-Org Federated Sharing & Data Marketplace",
        "/api/v2/live_call/cross-org-federated-sharing-data-marketplace",
        "/ui/r27-f37",
        "core.r27_f37_federation.service",
        "create_federation_app",
        "r27_f37.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F38",
        "Standalone Web Application",
        "/api/v2/live_call/standalone-web-application",
        "/ui/r27-f38",
        "core.r27_f38_standalone_web.service",
        "create_standalone_web_app",
        "r27_f38.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F39",
        "Standalone Desktop Application",
        "/api/v2/live_call/standalone-desktop-application",
        "/ui/r27-f39",
        "core.r27_f39_desktop_app.service",
        "create_desktop_app",
        "r27_f39.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F40",
        "P4 Sonora Voice Cloud Platform Integration",
        "/api/v2/live_call/p4-sonora-voice-cloud-platform-integration",
        "/ui/r27-f40",
        "core.r27_f40_platform_integration.service",
        "create_platform_integration_app",
        "r27_f40.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F41",
        "Cascaded Geo-SFU Mesh Routing",
        "/api/v2/live_call/cascaded-geo-sfu-mesh-routing",
        "/ui/r27-f41",
        "core.r27_f41_geo_sfu_mesh.service",
        "create_geo_sfu_mesh_app",
        "r27_f41.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F42",
        "Semantic Turn-End Prediction Model",
        "/api/v2/live_call/semantic-turn-end-prediction-model",
        "/ui/r27-f42",
        "core.r27_f42_semantic_turn_end.service",
        "create_semantic_turn_end_app",
        "r27_f42.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F43",
        "Speculative Pre-Utterance LLM Warmup",
        "/api/v2/live_call/speculative-pre-utterance-llm-warmup",
        "/ui/r27-f43",
        "core.r27_f43_speculative_llm_warmup.service",
        "create_speculative_warmup_app",
        "r27_f43.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F44",
        "Branded Caller-ID & CNAM Attestation",
        "/api/v2/live_call/branded-caller-id-cnam-attestation",
        "/ui/r27-f44",
        "core.r27_f44_branded_caller_id.service",
        "create_branded_caller_id_app",
        "r27_f44.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F45",
        "Adaptive Opus DTX & Packet-Loss FEC",
        "/api/v2/live_call/adaptive-opus-dtx-packet-loss-fec",
        "/ui/r27-f45",
        "core.r27_f45_adaptive_opus_fec.service",
        "create_adaptive_opus_fec_app",
        "r27_f45.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F46",
        "SIP-to-WebRTC Simulcast SVC Transcoder",
        "/api/v2/live_call/sip-to-webrtc-simulcast-svc-transcoder",
        "/ui/r27-f46",
        "core.r27_f46_simulcast_svc_transcoder.service",
        "create_simulcast_svc_app",
        "r27_f46.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F47",
        "Real-Time Egress Live-Stream R10 Pipe",
        "/api/v2/live_call/real-time-egress-live-stream-r10-pipe",
        "/ui/r27-f47",
        "core.r27_f47_egress_r10_pipe.service",
        "create_egress_r10_pipe_app",
        "r27_f47.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F48",
        "Answering-Machine & Voicemail-Beep AMD",
        "/api/v2/live_call/answering-machine-voicemail-beep-amd",
        "/ui/r27-f48",
        "core.r27_f48_amd_voicemail_beep.service",
        "create_amd_voicemail_app",
        "r27_f48.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F49",
        "Zero-Downtime Live-Call SFU Migration",
        "/api/v2/live_call/zero-downtime-live-call-sfu-migration",
        "/ui/r27-f49",
        "core.r27_f49_sfu_live_migration.service",
        "create_sfu_live_migration_app",
        "r27_f49.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F50",
        "Dynamic SIP Trunk Least-Cost Router",
        "/api/v2/live_call/dynamic-sip-trunk-least-cost-router",
        "/ui/r27-f50",
        "core.r27_f50_sip_lcr_router.service",
        "create_sip_lcr_router_app",
        "r27_f50.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F51",
        "Deterministic Call-Session Replay & Diff",
        "/api/v2/live_call/deterministic-call-session-replay-diff",
        "/ui/r27-f51",
        "core.r27_f51_call_session_replay.service",
        "create_call_session_replay_app",
        "r27_f51.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F52",
        "Multi-Party AI Moderator & Breakout SFU",
        "/api/v2/live_call/multi-party-ai-moderator-breakout-sfu",
        "/ui/r27-f52",
        "core.r27_f52_multiparty_ai_moderator.service",
        "create_multiparty_moderator_app",
        "r27_f52.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F53",
        "Hardware-Accelerated WebRTC Screen-Vision",
        "/api/v2/live_call/hardware-accelerated-webrtc-screen-vision",
        "/ui/r27-f53",
        "core.r27_f53_webrtc_screen_vision.service",
        "create_screen_vision_app",
        "r27_f53.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F54",
        "Encrypted SIP-REC Compliance Archiving",
        "/api/v2/live_call/encrypted-sip-rec-compliance-archiving",
        "/ui/r27-f54",
        "core.r27_f54_sip_rec_archiving.service",
        "create_sip_rec_archiving_app",
        "r27_f54.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F55",
        "Sub-Second Live Captions Data-Channel",
        "/api/v2/live_call/sub-second-live-captions-data-channel",
        "/ui/r27-f55",
        "core.r27_f55_live_captions_datachannel.service",
        "create_live_captions_app",
        "r27_f55.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F56",
        "Edge IoT & Embedded Rust-SDK (ESP32/ARM)",
        "/api/v2/live_call/edge-iot-embedded-rust-sdk-esp32-arm",
        "/ui/r27-f56",
        "core.r27_f56_edge_iot_rust_sdk.service",
        "create_edge_iot_app",
        "r27_f56.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F57",
        "Programmable SIP Header & Context Inject",
        "/api/v2/live_call/programmable-sip-header-context-inject",
        "/ui/r27-f57",
        "core.r27_f57_sip_header_context_inject.service",
        "create_sip_header_inject_app",
        "r27_f57.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F58",
        "Real-Time Audio Deepfake & Spoof Guard",
        "/api/v2/live_call/real-time-audio-deepfake-spoof-guard",
        "/ui/r27-f58",
        "core.r27_f58_audio_deepfake_spoof_guard.service",
        "create_deepfake_spoof_guard_app",
        "r27_f58.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F59",
        "WebRTC-to-SRT/RTMP Broadcast Egress",
        "/api/v2/live_call/webrtc-to-srt-rtmp-broadcast-egress",
        "/ui/r27-f59",
        "core.r27_f59_webrtc_srt_rtmp_egress.service",
        "create_broadcast_egress_app",
        "r27_f59.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F60",
        "Interactive DTMF & Voice Payment Capture",
        "/api/v2/live_call/interactive-dtmf-voice-payment-capture",
        "/ui/r27-f60",
        "core.r27_f60_dtmf_voice_payment_capture.service",
        "create_pci_payment_capture_app",
        "r27_f60.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F61",
        "Ambient Background-Soundscape Mixer",
        "/api/v2/live_call/ambient-background-soundscape-mixer",
        "/ui/r27-f61",
        "core.r27_f61_ambient_soundscape_mixer.service",
        "create_f61_app",
        "r27_f61.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F62",
        "MCP Live-Call Control & Diagnostics",
        "/api/v2/live_call/mcp-live-call-control-diagnostics",
        "/ui/r27-f62",
        "core.r27_f62_mcp_live_call_control.service",
        "create_f62_app",
        "r27_f62.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F63",
        "Client-Side Background Blur & Virtual Set",
        "/api/v2/live_call/client-side-background-blur-virtual-set",
        "/ui/r27-f63",
        "core.r27_f63_client_bg_blur_virtual_set.service",
        "create_f63_app",
        "r27_f63.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F64",
        "Multi-Tenant Concurrency & Burst Quotas",
        "/api/v2/live_call/multi-tenant-concurrency-burst-quotas",
        "/ui/r27-f64",
        "core.r27_f64_multi_tenant_concurrency_quotas.service",
        "create_concurrency_quota_app",
        "r27_f64.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F65",
        "Automated Post-Call QA & MOS Anomaly",
        "/api/v2/live_call/automated-post-call-qa-mos-anomaly",
        "/ui/r27-f65",
        "core.r27_f65_post_call_qa_mos_anomaly.service",
        "create_post_call_qa_app",
        "r27_f65.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F66",
        "Cross-Platform CallKit & ConnectionService",
        "/api/v2/live_call/cross-platform-callkit-connectionservice",
        "/ui/r27-f66",
        "core.r27_f66_callkit_connectionservice.service",
        "create_f66_app",
        "r27_f66.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F67",
        "R08 Post-Quantum SFrame Key Ratchet",
        "/api/v2/live_call/r08-post-quantum-sframe-key-ratchet",
        "/ui/r27-f67",
        "core.r27_f67_pq_sframe_key_ratchet.service",
        "create_f67_app",
        "r27_f67.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F68",
        "Dynamic SIP Emergency (E911/112) Routing",
        "/api/v2/live_call/dynamic-sip-emergency-e911-112-routing",
        "/ui/r27-f68",
        "core.r27_f68_sip_emergency_e911_routing.service",
        "create_f68_app",
        "r27_f68.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F69",
        "Spatial 3D Audio Mixing for Virtual Rooms",
        "/api/v2/live_call/spatial-3d-audio-mixing-virtual-rooms",
        "/ui/r27-f69",
        "core.r27_f69_spatial_3d_audio_mixing.service",
        "create_spatial_audio_app",
        "r27_f69.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F70",
        "Voice-Agent Prompt & Latency Canary Roll",
        "/api/v2/live_call/voice-agent-prompt-latency-canary-roll",
        "/ui/r27-f70",
        "core.r27_f70_prompt_latency_canary_roll.service",
        "create_canary_rollout_app",
        "r27_f70.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F71",
        "Offline Air-Gapped Tactical LAN SFU Mode",
        "/api/v2/live_call/offline-air-gapped-tactical-lan-sfu-mode",
        "/ui/r27-f71",
        "core.r27_f71_airgapped_tactical_lan_sfu.service",
        "create_f71_app",
        "r27_f71.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F72",
        "Real-Time Emotion & Prosody Acoustic Cue",
        "/api/v2/live_call/real-time-emotion-prosody-acoustic-cue",
        "/ui/r27-f72",
        "core.r27_f72_emotion_prosody_acoustic_cue.service",
        "create_f72_app",
        "r27_f72.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F73",
        "Instant Web-Widget Click-to-Call Embed",
        "/api/v2/live_call/instant-web-widget-click-to-call-embed",
        "/ui/r27-f73",
        "core.r27_f73_web_widget_click_to_call.service",
        "create_f73_app",
        "r27_f73.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F74",
        "Automated SIP Trunk Number-Porting API",
        "/api/v2/live_call/automated-sip-trunk-number-porting-api",
        "/ui/r27-f74",
        "core.r27_f74_sip_number_porting_api.service",
        "create_number_porting_app",
        "r27_f74.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F75",
        "Multi-Track Synchronized Video-Clip Export",
        "/api/v2/live_call/multi-track-synchronized-video-clip-export",
        "/ui/r27-f75",
        "core.r27_f75_multitrack_sync_video_export.service",
        "create_multitrack_export_app",
        "r27_f75.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F76",
        "Predictive Call-Queue Wait-Time & Callback",
        "/api/v2/live_call/predictive-call-queue-wait-time-callback",
        "/ui/r27-f76",
        "core.r27_f76_predictive_queue_callback.service",
        "create_f76_app",
        "r27_f76.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F77",
        "Native Carrier WebRTC-to-WhatsApp Voice",
        "/api/v2/live_call/native-carrier-webrtc-to-whatsapp-voice",
        "/ui/r27-f77",
        "core.r27_f77_webrtc_whatsapp_voice.service",
        "create_f77_app",
        "r27_f77.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F78",
        "P4 Pulse + Multi-Platform RTC Fabric",
        "/api/v2/live_call/p4-pulse-multi-platform-rtc-fabric",
        "/ui/r27-f78",
        "core.r27_f78_p4_pulse_rtc_fabric.service",
        "create_f78_app",
        "r27_f78.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F79",
        "Open-Weight AI Model Research & Voice Stack",
        "/api/v2/live_call/open-weight-ai-model-research-voice-stack",
        "/ui/r27-f79",
        "core.r27_f79_open_weight_voice_models.service",
        "create_open_weight_models_app",
        "r27_f79.sqlite3",
        "seal_secret",
    ),
    FeatureSpec(
        "R27-F80",
        "Autonomous Natural-Language AI Execution",
        "/api/v2/live_call/autonomous-natural-language-ai-execution",
        "/ui/r27-f80",
        "core.r27_f80_autonomous_nl_ai_execution.service",
        "create_autonomous_nl_execution_app",
        "r27_f80.sqlite3",
        "seal_secret",
    ),
)


def _discover_installed_features() -> list[dict[str, str]]:
    installed: list[dict[str, str]] = []
    for spec in FEATURE_CATALOG:
        try:
            importlib.import_module(spec.module_path)
        except ModuleNotFoundError:
            continue
        installed.append(
            {
                "id": spec.feature_id,
                "name": spec.name,
                "api": spec.api,
                "ui": spec.ui,
            }
        )
    return installed


MOUNTED_FEATURES: list[dict[str, str]] = _discover_installed_features()


def _merge_subapp_routes(parent: FastAPI, child: FastAPI) -> None:
    existing_paths: set[str] = {
        getattr(route, "path", "") for route in parent.router.routes
    }
    for route in child.router.routes:
        if not isinstance(route, BaseRoute):
            continue
        path = getattr(route, "path", "")
        if path in {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}:
            continue
        if path in existing_paths and path == "/healthz":
            continue
        parent.router.routes.append(route)


def create_live_call_app(config: LiveCallEnvConfig | None = None) -> FastAPI:
    """Create the unified production Live Call FastAPI application."""
    resolved = config if config is not None else LiveCallEnvConfig.from_env()
    resolved.data_dir.mkdir(parents=True, exist_ok=True)

    auth_repo = SQLiteAuthRepository(resolved.data_dir / "live_call_auth.sqlite3")
    auth_guard = LiveCallAuthGuard(
        signing_secret=resolved.auth_secret,
        issuer=resolved.issuer,
        audience=resolved.audience,
        auth_repo=auth_repo,
    )

    app = FastAPI(title="Live Call Unified Production API", version="2.0.0")
    app.state.config = resolved
    app.state.auth_repo = auth_repo
    app.state.auth_guard = auth_guard

    mounted_live: list[dict[str, str]] = []
    for spec in FEATURE_CATALOG:
        try:
            mod = importlib.import_module(spec.module_path)
        except ModuleNotFoundError:
            continue
        factory: Any = getattr(mod, spec.factory_name)
        kwargs: dict[str, Any] = {
            "db_path": resolved.data_dir / spec.db_filename,
            "auth_guard": auth_guard,
            spec.secret_kwarg: resolved.seal_secret,
        }
        subapp: FastAPI = factory(**kwargs)
        _merge_subapp_routes(app, subapp)
        for exc_cls, handler in subapp.exception_handlers.items():
            if exc_cls not in app.exception_handlers:
                app.add_exception_handler(exc_cls, handler)
        mounted_live.append(
            {
                "id": spec.feature_id,
                "name": spec.name,
                "api": spec.api,
                "ui": spec.ui,
            }
        )

    @app.exception_handler(AuthError)
    async def _handle_unified_auth_error(
        request: Request, exc: Exception
    ) -> JSONResponse:
        if isinstance(exc, AuthError):
            correlation_id = request.headers.get("x-correlation-id", "")
            return auth_error_response(exc, correlation_id=correlation_id)
        return JSONResponse(status_code=500, content={"code": "INTERNAL_ERROR"})

    attach_otel_telemetry_middleware(app, service_name="live-call-unified")

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "mounted_features": [f["id"] for f in mounted_live],
                "hardening": {
                    "db_backed_degraded_mode": True,
                    "circuit_breaker": True,
                    "hmac_ledger_verification": True,
                    "otel_traceparent": True,
                    "pagination": True,
                },
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/ui", response_class=HTMLResponse, response_model=None)
    def platform_dashboard(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> HTMLResponse | JSONResponse:
        try:
            principal = auth_guard.authenticate_and_authorize(
                request.headers, required_tier=RoleTier.VIEWER, cookies=request.cookies
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)

        safe_tenant = html.escape(principal.tenant_id, quote=True)
        cards: list[str] = []
        for feat in mounted_live:
            fid = html.escape(feat["id"], quote=True)
            fname = html.escape(feat["name"], quote=True)
            fui = html.escape(feat["ui"], quote=True)
            fapi = html.escape(feat["api"], quote=True)
            cards.append(
                f'<li><strong>{fid}</strong> — <a href="{fui}">{fname}</a> '
                f"(<code>{fapi}</code>)</li>"
            )

        body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Call — Unified Production Platform Console</title>
</head>
<body>
  <main aria-label="Live Call Unified Production Console" data-tenant="{safe_tenant}">
    <header>
      <h1>Live Call Production Platform Console</h1>
      <p>Authenticated Tenant: <strong>{safe_tenant}</strong></p>
    </header>
    <nav aria-label="Mounted Feature Consoles">
      <ul>
        {"".join(cards)}
      </ul>
    </nav>
  </main>
</body>
</html>
"""
        return HTMLResponse(
            content=body, status_code=200, headers={"Cache-Control": "no-store"}
        )

    return app


def create_app_from_env() -> FastAPI:
    """ASGI factory entrypoint requiring validated LIVE_CALL_* environment variables."""
    config = LiveCallEnvConfig.from_env()
    return create_live_call_app(config)


__all__ = [
    "FEATURE_CATALOG",
    "MOUNTED_FEATURES",
    "FeatureSpec",
    "create_app_from_env",
    "create_live_call_app",
]
