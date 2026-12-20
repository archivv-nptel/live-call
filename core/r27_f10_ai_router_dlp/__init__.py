"""R27-F10: R38 Unified AI Router & DLP Guardrails."""

from .service import (
    API_BASE_PATH,
    FEATURE_ID,
    UI_BASE_PATH,
    AIRouterDLPService,
    AIRouterRepository,
    ModelCandidate,
    RouteDispatchRequest,
    RouterPolicyCreateRequest,
    RouterPolicyUpdateRequest,
    create_ai_router_app,
    scan_dlp,
    select_pareto_model,
)
from .ui import render_ai_router_console

__all__ = [
    "API_BASE_PATH",
    "FEATURE_ID",
    "UI_BASE_PATH",
    "AIRouterDLPService",
    "AIRouterRepository",
    "ModelCandidate",
    "RouteDispatchRequest",
    "RouterPolicyCreateRequest",
    "RouterPolicyUpdateRequest",
    "create_ai_router_app",
    "render_ai_router_console",
    "scan_dlp",
    "select_pareto_model",
]
