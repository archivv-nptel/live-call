"""R27-F78: P4 Pulse + Multi-Platform RTC Fabric."""

from .service import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    FEATURE_SLUG,
    UI_BASE_PATH,
    P4PulseRtcFabricRepository,
    create_f78_app,
)
from .ui import render_p4_pulse_fabric_console

__all__ = [
    "API_BASE_PATH",
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "FEATURE_SLUG",
    "UI_BASE_PATH",
    "P4PulseRtcFabricRepository",
    "create_f78_app",
    "render_p4_pulse_fabric_console",
]
