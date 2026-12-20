"""R27-F77: Native Carrier WebRTC-to-WhatsApp Voice."""

from .service import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    FEATURE_SLUG,
    UI_BASE_PATH,
    WhatsAppVoiceBridgeRepository,
    create_f77_app,
)
from .ui import render_whatsapp_voice_console

__all__ = [
    "API_BASE_PATH",
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "FEATURE_SLUG",
    "UI_BASE_PATH",
    "WhatsAppVoiceBridgeRepository",
    "create_f77_app",
    "render_whatsapp_voice_console",
]
