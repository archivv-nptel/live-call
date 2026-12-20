"""R27-F58: Real-Time Audio Deepfake & Spoof Guard."""

from .service import (
    API_BASE_PATH,
    FEATURE_ID,
    UI_BASE_PATH,
    DeepfakeSpoofGuardRepository,
    create_deepfake_spoof_guard_app,
)

__all__ = [
    "API_BASE_PATH",
    "FEATURE_ID",
    "UI_BASE_PATH",
    "DeepfakeSpoofGuardRepository",
    "create_deepfake_spoof_guard_app",
]
