"""R27-F73: Instant Web-Widget Click-to-Call Embed."""

from .service import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    FEATURE_SLUG,
    UI_BASE_PATH,
    WebWidgetEmbedRepository,
    create_f73_app,
)
from .ui import render_web_widget_console

__all__ = [
    "API_BASE_PATH",
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "FEATURE_SLUG",
    "UI_BASE_PATH",
    "WebWidgetEmbedRepository",
    "create_f73_app",
    "render_web_widget_console",
]
