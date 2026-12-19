"""Backward-compatible re-export for legacy imports (`from backend.services.ai_engine import ...`).

Delegates directly to the authoritative `app.services.ai_engine` package so both
root-level and `backend/`-directory test invocations execute identical logic.
"""

from app.services.ai_engine import (
    AnalyzeMessageRequest,
    AnalyzeMessageResponse,
    CategoryEnum,
    EvidenceValidator,
    ExtractedIndicators,
    IndicatorExtractor,
    LLMClient,
    MessageTypeEnum,
    ObservedIndicator,
    RiskLevelEnum,
    ScamMessageAnalyzer,
)

__all__ = [
    "AnalyzeMessageRequest",
    "AnalyzeMessageResponse",
    "CategoryEnum",
    "ExtractedIndicators",
    "MessageTypeEnum",
    "ObservedIndicator",
    "RiskLevelEnum",
    "IndicatorExtractor",
    "EvidenceValidator",
    "LLMClient",
    "ScamMessageAnalyzer",
]
