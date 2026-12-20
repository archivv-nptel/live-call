"""R27-F05: Call Recording, PII/DTMF Redaction & PCI-DSS/HIPAA Compliance."""

from .service import (
    API_BASE_PATH,
    FEATURE_ID,
    UI_BASE_PATH,
    CallRecordingRepository,
    CallRecordingService,
    RecordingCreateRequest,
    RecordingUpdateRequest,
    RedactionSpanInput,
    create_call_recording_app,
    redact_transcript_and_spans,
)
from .ui import render_call_recording_console

__all__ = [
    "API_BASE_PATH",
    "FEATURE_ID",
    "UI_BASE_PATH",
    "CallRecordingRepository",
    "CallRecordingService",
    "RecordingCreateRequest",
    "RecordingUpdateRequest",
    "RedactionSpanInput",
    "create_call_recording_app",
    "redact_transcript_and_spans",
    "render_call_recording_console",
]
