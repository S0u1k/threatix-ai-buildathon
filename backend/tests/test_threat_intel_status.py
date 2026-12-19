"""Regression Tests for ISS-04: Threat-Intelligence Provider Status & Health Reporting."""

import asyncio
import json
import logging
import unittest.mock as mock
import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.config import settings
from threat_intel.config import threat_config
from threat_intel.health import provider_health_registry
from threat_intel.providers.urlhaus import URLhausProvider
from threat_intel.providers.phishtank import PhishTankProvider

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_provider_health():
    """Ensure each test runs with clean recorded provider health state."""
    provider_health_registry.clear()
    yield
    provider_health_registry.clear()


def _get_ti_provider(data: dict, name_fragment: str) -> dict:
    for item in data["providers"]:
        if name_fragment.lower() in item["provider_name"].lower():
            return item
    raise AssertionError(f"Provider containing {name_fragment!r} not found in status payload.")


class TestThreatIntelProviderStatus:
    """Covers all required states, secret-redaction, zero-outbound probes, and stability."""

    def test_missing_keys_report_not_configured(self):
        """Missing credentials must report configured=False, state='not_configured', never operational."""
        with mock.patch.object(settings, "urlhaus_api_key", ""), \
             mock.patch.object(settings, "urlhaus_auth_key", ""), \
             mock.patch.object(settings, "phishtank_app_key", ""), \
             mock.patch.object(settings, "urlhaus_enabled", True), \
             mock.patch.object(settings, "phishtank_enabled", True):
            resp = client.get("/api/v1/system/status")
            assert resp.status_code == 200
            data = resp.json()
            for frag in ("URLhaus", "PhishTank"):
                item = _get_ti_provider(data, frag)
                assert item["configured"] is False
                assert item["status"] == "not_configured"
                assert item["state"] == "not_configured"
                assert item["last_checked_at"] is None
                assert item["status"] != "operational"

    def test_valid_key_without_evidence_reports_configured_unverified(self):
        """Configured key with no prior lookup evidence must report configured_unverified, never operational."""
        with mock.patch.object(settings, "urlhaus_api_key", "VALID-KEY-1"), \
             mock.patch.object(settings, "urlhaus_auth_key", "VALID-KEY-1"), \
             mock.patch.object(settings, "phishtank_app_key", "VALID-KEY-2"), \
             mock.patch.object(settings, "urlhaus_enabled", True), \
             mock.patch.object(settings, "phishtank_enabled", True):
            resp = client.get("/api/v1/system/status")
            assert resp.status_code == 200
            data = resp.json()
            for frag in ("URLhaus", "PhishTank"):
                item = _get_ti_provider(data, frag)
                assert item["configured"] is True
                assert item["status"] == "configured_unverified"
                assert item["state"] == "configured_unverified"
                assert item["status"] != "operational"
                assert item["last_checked_at"] is None

    def test_valid_key_with_recorded_success_reports_operational_with_timestamp(self):
        """Real/mocked HTTP 200 lookup records operational status with an ISO timestamp."""
        uh_req = httpx.Request("POST", "https://urlhaus-api.abuse.ch/v1/url/")
        pt_req = httpx.Request("POST", "https://checkurl.phishtank.com/checkurl/")
        with mock.patch.object(settings, "urlhaus_api_key", "OK-KEY-UH"), \
             mock.patch.object(settings, "urlhaus_auth_key", "OK-KEY-UH"), \
             mock.patch.object(settings, "phishtank_app_key", "OK-KEY-PT"), \
             mock.patch("httpx.AsyncClient.post", side_effect=[
                 httpx.Response(200, request=uh_req, json={"query_status": "no_results"}),
                 httpx.Response(200, request=pt_req, json={"results": {"in_database": False}}),
             ]):
            asyncio.run(URLhausProvider(auth_key="OK-KEY-UH").query_url("https://public-ok.org/"))
            asyncio.run(PhishTankProvider(app_key="OK-KEY-PT").query_url("https://public-ok.org/"))

            resp = client.get("/api/v1/system/status")
            assert resp.status_code == 200
            data = resp.json()
            for frag in ("URLhaus", "PhishTank"):
                item = _get_ti_provider(data, frag)
                assert item["configured"] is True
                assert item["status"] == "operational"
                assert item["state"] == "operational"
                assert item["last_checked_at"] is not None

    @pytest.mark.parametrize("http_code", [401, 403])
    def test_auth_failure_reports_auth_failed_never_operational(self, http_code: int):
        """Mocked HTTP 401/403 must record auth_failed for both URLhaus and PhishTank."""
        uh_req = httpx.Request("POST", "https://urlhaus-api.abuse.ch/v1/url/")
        pt_req = httpx.Request("POST", "https://checkurl.phishtank.com/checkurl/")
        with mock.patch.object(settings, "urlhaus_api_key", "BAD-KEY-UH"), \
             mock.patch.object(settings, "urlhaus_auth_key", "BAD-KEY-UH"), \
             mock.patch.object(settings, "phishtank_app_key", "BAD-KEY-PT"), \
             mock.patch("httpx.AsyncClient.post", side_effect=[
                 httpx.Response(http_code, request=uh_req, json={"error": "auth rejected"}),
                 httpx.Response(http_code, request=pt_req, json={"error": "auth rejected"}),
             ]):
            asyncio.run(URLhausProvider(auth_key="BAD-KEY-UH").query_url("https://public-auth.org/"))
            asyncio.run(PhishTankProvider(app_key="BAD-KEY-PT").query_url("https://public-auth.org/"))

            resp = client.get("/api/v1/system/status")
            assert resp.status_code == 200
            data = resp.json()
            for frag in ("URLhaus", "PhishTank"):
                item = _get_ti_provider(data, frag)
                assert item["status"] == "auth_failed"
                assert item["state"] == "auth_failed"
                assert str(http_code) in item["reason"]
                assert item["status"] != "operational"

    @pytest.mark.parametrize("exc_factory", [httpx.TimeoutException, httpx.ConnectError])
    def test_timeout_and_connection_error_report_unavailable(self, exc_factory):
        """Mocked timeouts and connection errors must mark providers unavailable."""
        with mock.patch.object(settings, "urlhaus_api_key", "KEY-UH"), \
             mock.patch.object(settings, "urlhaus_auth_key", "KEY-UH"), \
             mock.patch.object(settings, "phishtank_app_key", "KEY-PT"), \
             mock.patch("httpx.AsyncClient.post", side_effect=exc_factory("network issue")):
            asyncio.run(URLhausProvider(auth_key="KEY-UH").query_url("https://public-net.org/"))
            asyncio.run(PhishTankProvider(app_key="KEY-PT").query_url("https://public-net.org/"))

            resp = client.get("/api/v1/system/status")
            assert resp.status_code == 200
            data = resp.json()
            for frag in ("URLhaus", "PhishTank"):
                item = _get_ti_provider(data, frag)
                assert item["status"] == "unavailable"
                assert item["state"] == "unavailable"
                assert item["last_checked_at"] is not None

    def test_rate_limit_429_reports_unavailable_rate_limited(self):
        """Mocked HTTP 429 must map to unavailable with explicit state='rate_limited'."""
        uh_req = httpx.Request("POST", "https://urlhaus-api.abuse.ch/v1/url/")
        pt_req = httpx.Request("POST", "https://checkurl.phishtank.com/checkurl/")
        with mock.patch.object(settings, "urlhaus_api_key", "KEY-UH"), \
             mock.patch.object(settings, "urlhaus_auth_key", "KEY-UH"), \
             mock.patch.object(settings, "phishtank_app_key", "KEY-PT"), \
             mock.patch("httpx.AsyncClient.post", side_effect=[
                 httpx.Response(429, request=uh_req, text="Too Many Requests"),
                 httpx.Response(429, request=pt_req, text="Too Many Requests"),
             ]):
            asyncio.run(URLhausProvider(auth_key="KEY-UH").query_url("https://public-429.org/"))
            asyncio.run(PhishTankProvider(app_key="KEY-PT").query_url("https://public-429.org/"))

            resp = client.get("/api/v1/system/status")
            assert resp.status_code == 200
            data = resp.json()
            for frag in ("URLhaus", "PhishTank"):
                item = _get_ti_provider(data, frag)
                assert item["status"] == "unavailable"
                assert item["state"] == "rate_limited"
                assert "429" in item["reason"]

    def test_server_5xx_reports_unavailable(self):
        """Mocked HTTP 503 must map to unavailable."""
        uh_req = httpx.Request("POST", "https://urlhaus-api.abuse.ch/v1/url/")
        pt_req = httpx.Request("POST", "https://checkurl.phishtank.com/checkurl/")
        with mock.patch.object(settings, "urlhaus_api_key", "KEY-UH"), \
             mock.patch.object(settings, "urlhaus_auth_key", "KEY-UH"), \
             mock.patch.object(settings, "phishtank_app_key", "KEY-PT"), \
             mock.patch("httpx.AsyncClient.post", side_effect=[
                 httpx.Response(503, request=uh_req, text="Service Unavailable"),
                 httpx.Response(502, request=pt_req, text="Bad Gateway"),
             ]):
            asyncio.run(URLhausProvider(auth_key="KEY-UH").query_url("https://public-5xx.org/"))
            asyncio.run(PhishTankProvider(app_key="KEY-PT").query_url("https://public-5xx.org/"))

            resp = client.get("/api/v1/system/status")
            assert resp.status_code == 200
            data = resp.json()
            for frag in ("URLhaus", "PhishTank"):
                item = _get_ti_provider(data, frag)
                assert item["status"] == "unavailable"
                assert item["state"] == "unavailable"
                assert "50" in item["reason"]

    def test_disabled_providers_report_disabled_and_skip_network(self):
        """Disabled configuration flags must report 'disabled' and skip external HTTP calls."""
        with mock.patch.object(settings, "urlhaus_enabled", False), \
             mock.patch.object(settings, "phishtank_enabled", False), \
             mock.patch.object(threat_config, "URLHAUS_ENABLED", False), \
             mock.patch.object(threat_config, "PHISHTANK_ENABLED", False), \
             mock.patch("httpx.AsyncClient.post") as spy_post:
            asyncio.run(URLhausProvider(auth_key="ANY").query_url("https://public-disabled.org/"))
            asyncio.run(PhishTankProvider(app_key="ANY").query_url("https://public-disabled.org/"))
            assert spy_post.call_count == 0

            resp = client.get("/api/v1/system/status")
            assert resp.status_code == 200
            data = resp.json()
            for frag in ("URLhaus", "PhishTank"):
                item = _get_ti_provider(data, frag)
                assert item["status"] == "disabled"
                assert item["state"] == "disabled"
                assert item["enabled"] is False

    def test_secret_keys_never_exposed_in_responses_or_logs(self, caplog):
        """Test secrets like TEST-SECRET-KEY-123 must never leak in API responses, indicator details, or logs."""
        secret_uh = "TEST-SECRET-KEY-123"
        secret_pt = "TEST-SECRET-PT-456"
        caplog.set_level(logging.DEBUG)

        uh_req = httpx.Request("POST", "https://urlhaus-api.abuse.ch/v1/url/")
        with mock.patch.object(settings, "urlhaus_api_key", secret_uh), \
             mock.patch.object(settings, "urlhaus_auth_key", secret_uh), \
             mock.patch.object(settings, "phishtank_app_key", secret_pt), \
             mock.patch("httpx.AsyncClient.post", side_effect=[
                 httpx.Response(401, request=uh_req, text=f"Invalid key {secret_uh}"),
                 httpx.TimeoutException(f"Timeout for {secret_pt}"),
             ]):
            uh_ind = asyncio.run(URLhausProvider(auth_key=secret_uh).query_url("https://public-leak.org/"))
            pt_ind = asyncio.run(PhishTankProvider(app_key=secret_pt).query_url("https://public-leak.org/"))

            resp = client.get("/api/v1/system/status")
            assert resp.status_code == 200
            raw_json = json.dumps(resp.json())
            raw_inds = json.dumps(uh_ind.model_dump(mode="json")) + json.dumps(pt_ind.model_dump(mode="json"))
            assert secret_uh not in raw_json
            assert secret_pt not in raw_json
            assert secret_uh not in raw_inds
            assert secret_pt not in raw_inds
            assert secret_uh not in caplog.text
            assert secret_pt not in caplog.text

    def test_status_endpoint_makes_zero_outbound_http_calls(self):
        """Polling /api/v1/system/status must never trigger outbound network requests."""
        import httpx

        outbound_calls = []
        orig_sync_send = httpx.Client.send
        orig_async_send = httpx.AsyncClient.send

        def guarded_sync_send(self, request, *args, **kwargs):
            if request.url.host not in ("testserver", "localhost", "127.0.0.1"):
                outbound_calls.append(str(request.url))
            return orig_sync_send(self, request, *args, **kwargs)

        async def guarded_async_send(self, request, *args, **kwargs):
            if request.url.host not in ("testserver", "localhost", "127.0.0.1"):
                outbound_calls.append(str(request.url))
            return await orig_async_send(self, request, *args, **kwargs)

        with mock.patch.object(httpx.Client, "send", guarded_sync_send), \
             mock.patch.object(httpx.AsyncClient, "send", guarded_async_send):
            resp = client.get("/api/v1/system/status")
            assert resp.status_code == 200
            assert outbound_calls == []

    def test_contract_stability_existing_fields_preserved(self):
        """All pre-existing top-level and provider fields/types must remain intact for the Dashboard."""
        resp = client.get("/api/v1/system/status")
        assert resp.status_code == 200
        data = resp.json()
        for key in ("status", "database_connected", "database_type", "providers", "app_version", "environment"):
            assert key in data
        assert isinstance(data["providers"], list)
        assert len(data["providers"]) == 7
        for p in data["providers"]:
            for pkey in ("provider_name", "category", "configured", "status", "details", "env_variable"):
                assert pkey in p
            assert isinstance(p["configured"], bool)
            assert isinstance(p["status"], str)

    def test_status_endpoint_returns_200_even_on_registry_exception(self):
        """Unexpected errors while reading provider health must never break /api/v1/system/status."""
        with mock.patch.object(settings, "urlhaus_api_key", "KEY-ERR"), \
             mock.patch.object(settings, "urlhaus_auth_key", "KEY-ERR"), \
             mock.patch("threat_intel.health.provider_health_registry.get", side_effect=RuntimeError("boom")):
            resp = client.get("/api/v1/system/status")
            assert resp.status_code == 200
            data = resp.json()
            uh = _get_ti_provider(data, "URLhaus")
            assert uh["status"] == "unavailable"
            assert uh["state"] == "unavailable"
