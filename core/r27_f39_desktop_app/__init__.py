"""R27-F39: Standalone Desktop Application (Tauri 2 Pro SIP Softphone & Workbench)."""

from .service import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    UI_BASE_PATH,
    create_desktop_app,
)

__all__ = [
    "API_BASE_PATH",
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "UI_BASE_PATH",
    "create_desktop_app",
]
