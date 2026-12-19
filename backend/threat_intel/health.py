"""Thread-safe in-memory health state tracker for Threat Intelligence providers.

Records outcomes from real scan/lookup provider calls (without exposing API keys)
so `/api/v1/system/status` can report evidence-backed operational status without
issuing outbound provider HTTP requests on every status poll.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from threading import Lock
from typing import Dict, Optional


@dataclass(frozen=True)
class ProviderHealthRecord:
    """Sanitized last-known runtime outcome for an external threat-intel provider."""

    provider: str
    state: str  # 'operational' | 'auth_failed' | 'rate_limited' | 'unavailable' | 'disabled'
    reason: str
    timestamp: str
    key_fingerprint: str
    http_status: Optional[int] = None


def _fingerprint_key(api_key: Optional[str]) -> str:
    """Return a non-reversible short digest of the API key to invalidate stale records on key change."""
    normalized = (api_key or "").strip()
    if not normalized:
        return ""
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


class ProviderHealthRegistry:
    """Thread-safe store tracking last-known sanitized provider lookup outcomes."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._records: Dict[str, ProviderHealthRecord] = {}

    def record(
        self,
        provider: str,
        *,
        state: str,
        reason: str,
        api_key: Optional[str] = None,
        http_status: Optional[int] = None,
        timestamp: Optional[str] = None,
    ) -> ProviderHealthRecord:
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        rec = ProviderHealthRecord(
            provider=provider.lower(),
            state=state,
            reason=reason,
            timestamp=ts,
            key_fingerprint=_fingerprint_key(api_key),
            http_status=http_status,
        )
        with self._lock:
            self._records[rec.provider] = rec
        return rec

    def get(self, provider: str, *, current_api_key: Optional[str] = None) -> Optional[ProviderHealthRecord]:
        with self._lock:
            rec = self._records.get(provider.lower())
        if rec is None:
            return None
        # Only apply recorded evidence if it belongs to the currently configured key
        if current_api_key is not None and rec.key_fingerprint != _fingerprint_key(current_api_key):
            return None
        return rec

    def clear(self, provider: Optional[str] = None) -> None:
        with self._lock:
            if provider is None:
                self._records.clear()
            else:
                self._records.pop(provider.lower(), None)


provider_health_registry = ProviderHealthRegistry()
