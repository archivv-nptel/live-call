"""R27-F71: Offline Air-Gapped Tactical LAN SFU Mode."""

from .service import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    FEATURE_SLUG,
    UI_BASE_PATH,
    AirGappedLanSfuRepository,
    create_f71_app,
)
from .ui import render_tactical_lan_sfu_console

__all__ = [
    "API_BASE_PATH",
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "FEATURE_SLUG",
    "UI_BASE_PATH",
    "AirGappedLanSfuRepository",
    "create_f71_app",
    "render_tactical_lan_sfu_console",
]
