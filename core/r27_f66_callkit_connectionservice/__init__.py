"""R27-F66: Cross-Platform CallKit & ConnectionService."""

from .service import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    UI_BASE_PATH,
    CallKitRepository,
    create_f66_app,
)
from .ui import render_callkit_console

__all__ = [
    "API_BASE_PATH",
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "UI_BASE_PATH",
    "CallKitRepository",
    "create_f66_app",
    "render_callkit_console",
]
