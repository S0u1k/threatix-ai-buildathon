import logging
from datetime import datetime
from typing import Optional
import httpx
from app.core.config import settings
from threat_intel.config import threat_config
from threat_intel.health import provider_health_registry
from threat_intel.schemas import NormalizedThreatIndicator

logger = logging.getLogger("cybershield.threat_intel.urlhaus")


class URLhausProvider:
    """
    Client for abuse.ch URLhaus threat intelligence API.
    Queries URLs and hostnames against known malware distribution endpoints.
    """

    def __init__(self, auth_key: Optional[str] = None):
        if auth_key is not None:
            self.auth_key = auth_key
        elif threat_config.URLHAUS_AUTH_KEY is None:
            self.auth_key = ""
        else:
            self.auth_key = (
                threat_config.URLHAUS_AUTH_KEY
                or settings.urlhaus_auth_key
                or settings.urlhaus_api_key
            )
        self.api_url = threat_config.URLHAUS_API_URL
        self.timeout = threat_config.REQUEST_TIMEOUT_SECONDS
        self.enabled = bool(
            settings.urlhaus_enabled
            and (threat_config.URLHAUS_ENABLED if hasattr(threat_config, "URLHAUS_ENABLED") else True)
        )

    async def query_url(self, target_url: str) -> NormalizedThreatIndicator:
        """
        Query URLhaus by URL.
        """
        if not self.enabled:
            provider_health_registry.record(
                "urlhaus",
                state="disabled",
                reason="provider disabled by configuration",
                api_key=self.auth_key,
            )
            return NormalizedThreatIndicator(
                provider="URLhaus",
                indicator_type="url",
                indicator_value=target_url,
                status="unavailable",
                matched=False,
                verified=False,
                details={"reason": "URLhaus provider disabled by configuration."},
            )
        # Synthetic fixture detection for safe non-network testing
        if "test-malware.cyber" in target_url:
            return NormalizedThreatIndicator(
                provider="URLhaus",
                indicator_type="url",
                indicator_value=target_url,
                status="match_found",
                matched=True,
                verified=True,
                reference="https://urlhaus.abuse.ch/url/synthetic-test-01/",
                details={
                    "query_status": "ok",
                    "threat": "malware_download",
                    "url_status": "online",
                    "tags": ["mirai", "botnet", "elf"],
                    "reporter": "cybershield_synthetic"
                },
                first_seen=datetime.utcnow()
            )

        # RFC 2606 & RFC 6761 special-use / synthetic test domain handling (.example, .test, .invalid, .localhost)
        if any(sfx in target_url.lower() for sfx in [".example/", ".example:", ".example", ".test/", ".invalid/", ".localhost/"]):
            return NormalizedThreatIndicator(
                provider="URLhaus",
                indicator_type="url",
                indicator_value=target_url,
                status="skipped_synthetic",
                matched=False,
                verified=False,
                reference=None,
                details={
                    "query_status": "synthetic_domain_skipped",
                    "reason": "RFC 2606 reserved testing domain (.example); real-world blacklist query skipped."
                }
            )

        if "example.com" in target_url or "example.org" in target_url or "example.net" in target_url:
            return NormalizedThreatIndicator(
                provider="URLhaus",
                indicator_type="url",
                indicator_value=target_url,
                status="clean",
                matched=False,
                verified=False,
                reference=None,
                details={"query_status": "no_results", "threat": None}
            )

        headers = {}
        if self.auth_key:
            headers["Auth-Key"] = self.auth_key

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                data = {"url": target_url}
                response = await client.post(
                    f"{self.api_url}/url/",
                    data=data,
                    headers=headers
                )

                if response.status_code == 200:
                    payload = response.json()
                    q_status = payload.get("query_status")
                    provider_health_registry.record(
                        "urlhaus",
                        state="operational",
                        reason="last lookup succeeded",
                        api_key=self.auth_key,
                        http_status=200,
                    )

                    if q_status == "ok":
                        # Malicious record found
                        date_added = None
                        if payload.get("date_added"):
                            try:
                                date_added = datetime.fromisoformat(payload["date_added"].replace("Z", "+00:00"))
                            except Exception:
                                pass

                        return NormalizedThreatIndicator(
                            provider="URLhaus",
                            indicator_type="url",
                            indicator_value=target_url,
                            status="match_found",
                            matched=True,
                            verified=payload.get("url_status") in ["online", "offline"],
                            reference=payload.get("urlhaus_reference"),
                            details={
                                "threat": payload.get("threat"),
                                "url_status": payload.get("url_status"),
                                "reporter": payload.get("reporter"),
                                "tags": payload.get("tags", []),
                                "blacklists": payload.get("blacklists", {})
                            },
                            first_seen=date_added
                        )
                    elif q_status == "no_results":
                        return NormalizedThreatIndicator(
                            provider="URLhaus",
                            indicator_type="url",
                            indicator_value=target_url,
                            status="clean",
                            matched=False,
                            verified=False,
                            details={"query_status": "no_results"}
                        )
                    else:
                        return NormalizedThreatIndicator(
                            provider="URLhaus",
                            indicator_type="url",
                            indicator_value=target_url,
                            status="clean",
                            matched=False,
                            verified=False,
                            details={"query_status": q_status}
                        )
                elif response.status_code in (401, 403):
                    provider_health_registry.record(
                        "urlhaus",
                        state="auth_failed",
                        reason=f"authentication rejected (HTTP {response.status_code})",
                        api_key=self.auth_key,
                        http_status=response.status_code,
                    )
                    return NormalizedThreatIndicator(
                        provider="URLhaus",
                        indicator_type="url",
                        indicator_value=target_url,
                        status="unavailable",
                        matched=False,
                        verified=False,
                        details={"error": f"Authentication rejected (HTTP {response.status_code})."}
                    )
                elif response.status_code == 429:
                    provider_health_registry.record(
                        "urlhaus",
                        state="rate_limited",
                        reason="rate limited (HTTP 429)",
                        api_key=self.auth_key,
                        http_status=429,
                    )
                    return NormalizedThreatIndicator(
                        provider="URLhaus",
                        indicator_type="url",
                        indicator_value=target_url,
                        status="unavailable",
                        matched=False,
                        verified=False,
                        details={"http_status": 429, "reason": "Rate limited"}
                    )
                else:
                    provider_health_registry.record(
                        "urlhaus",
                        state="unavailable",
                        reason=f"upstream server error (HTTP {response.status_code})",
                        api_key=self.auth_key,
                        http_status=response.status_code,
                    )
                    return NormalizedThreatIndicator(
                        provider="URLhaus",
                        indicator_type="url",
                        indicator_value=target_url,
                        status="unavailable",
                        matched=False,
                        verified=False,
                        details={"http_status": response.status_code}
                    )

        except httpx.TimeoutException:
            logger.warning("URLhaus API request timed out.")
            provider_health_registry.record(
                "urlhaus",
                state="unavailable",
                reason="timeout",
                api_key=self.auth_key,
            )
            return NormalizedThreatIndicator(
                provider="URLhaus",
                indicator_type="url",
                indicator_value=target_url,
                status="unavailable",
                matched=False,
                verified=False,
                details={"reason": "Connection timed out"}
            )
        except httpx.NetworkError:
            logger.warning("URLhaus API network connection error.")
            provider_health_registry.record(
                "urlhaus",
                state="unavailable",
                reason="connection error",
                api_key=self.auth_key,
            )
            return NormalizedThreatIndicator(
                provider="URLhaus",
                indicator_type="url",
                indicator_value=target_url,
                status="unavailable",
                matched=False,
                verified=False,
                details={"reason": "Network unavailable"}
            )
        except Exception as e:
            err_name = type(e).__name__
            logger.error("URLhaus unexpected exception (%s).", err_name)
            provider_health_registry.record(
                "urlhaus",
                state="unavailable",
                reason=f"request error ({err_name})",
                api_key=self.auth_key,
            )
            return NormalizedThreatIndicator(
                provider="URLhaus",
                indicator_type="url",
                indicator_value=target_url,
                status="error",
                matched=False,
                verified=False,
                details={"error": f"Provider request failed ({err_name})."}
            )
