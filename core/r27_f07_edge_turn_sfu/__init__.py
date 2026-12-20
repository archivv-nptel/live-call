"""R27-F07: Multi-Region Edge TURN/SFU Routing."""

from .service import (
    API_BASE_PATH,
    FEATURE_ID,
    UI_BASE_PATH,
    EdgeNodeCreateRequest,
    EdgeNodeUpdateRequest,
    EdgeRoutingRepository,
    EdgeRoutingService,
    RouteSelectionRequest,
    create_edge_routing_app,
    validate_edge_uri,
)
from .ui import render_edge_routing_console

__all__ = [
    "API_BASE_PATH",
    "FEATURE_ID",
    "UI_BASE_PATH",
    "EdgeNodeCreateRequest",
    "EdgeNodeUpdateRequest",
    "EdgeRoutingRepository",
    "EdgeRoutingService",
    "RouteSelectionRequest",
    "create_edge_routing_app",
    "render_edge_routing_console",
    "validate_edge_uri",
]
