"""R27-F50: Dynamic SIP Trunk Least-Cost Router (LCR + MOS Failover)."""

from .service import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    UI_BASE_PATH,
    create_sip_lcr_router_app,
)

__all__ = [
    "API_BASE_PATH",
    "CLOUDEVENT_TYPE",
    "FEATURE_ID",
    "UI_BASE_PATH",
    "create_sip_lcr_router_app",
]
