"""R27-F45: Adaptive Opus DTX & Packet-Loss FEC."""

from .service import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    UI_BASE_PATH,
    create_adaptive_opus_fec_app,
)

__all__ = [
    "API_BASE_PATH",
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "UI_BASE_PATH",
    "create_adaptive_opus_fec_app",
]
