"""R27-F04 — Live Avatar & Multimodal Video Agents."""

from __future__ import annotations

from core.r27_f04_live_avatar.service import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    DEGRADED_FALLBACK_CODE,
    FALLBACK_SLA_MS,
    AvatarFrameRecord,
    AvatarSessionError,
    CreateAvatarSessionRequest,
    DegradedModeRequest,
    LipSyncEvaluation,
    LiveAvatarRepository,
    LiveAvatarService,
    LiveAvatarSession,
    UpdateAvatarSessionRequest,
    UsageLedgerRecord,
    create_app,
    evaluate_lip_sync_and_quality,
)
from core.r27_f04_live_avatar.ui import (
    VALID_CONSOLE_STATES,
    render_live_avatar_console_html,
)

__all__ = [
    "API_BASE_PATH",
    "CLOUDEVENT_TYPE",
    "DEGRADED_FALLBACK_CODE",
    "FALLBACK_SLA_MS",
    "VALID_CONSOLE_STATES",
    "AvatarFrameRecord",
    "AvatarSessionError",
    "CreateAvatarSessionRequest",
    "DegradedModeRequest",
    "LipSyncEvaluation",
    "LiveAvatarRepository",
    "LiveAvatarService",
    "LiveAvatarSession",
    "UpdateAvatarSessionRequest",
    "UsageLedgerRecord",
    "create_app",
    "evaluate_lip_sync_and_quality",
    "render_live_avatar_console_html",
]
