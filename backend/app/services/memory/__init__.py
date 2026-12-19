"""Threatix AI — Dedicated Geniffy Long-Term Memory Module."""

from app.services.memory.memory import (
    DEFAULT_UNKNOWN_BRIEFING,
    correct_memory,
    forget,
    format_memory_prompt,
    get_context,
    is_geniffy_configured,
    memory_status,
    recall,
    remember,
    search_memories,
    space_for,
    space_name_for,
    wait_for_source,
)

GENIFFY_INTEGRATED = True

__all__ = [
    "GENIFFY_INTEGRATED",
    "DEFAULT_UNKNOWN_BRIEFING",
    "space_for",
    "space_name_for",
    "recall",
    "remember",
    "forget",
    "get_context",
    "search_memories",
    "correct_memory",
    "wait_for_source",
    "memory_status",
    "is_geniffy_configured",
    "format_memory_prompt",
]
