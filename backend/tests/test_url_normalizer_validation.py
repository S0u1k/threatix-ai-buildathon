"""Regression Tests for ISS-02: Strict URLNormalizer Scheme, Host & No-Network Validation."""

import unittest.mock as mock
import pytest
from fastapi.testclient import TestClient

from app.main import app
from threat_intel.normalization import URLNormalizer
from threat_intel.schemas import NormalizedThreatIndicator

client = TestClient(app)


class TestURLNormalizerMalformedRejection:
    """Unit, API, and zero-outbound-network checks for malformed/unsupported URLs."""

    @pytest.mark.parametrize(
        "malformed_url",
        [
            "ht!tp://::not-valid",
            "ht!tp://example.com",
            "://example.com",
            "htp://example.com",
            "ftp://files.example.com",
            "javascript:alert(1)",
            "http://",
            "https://:::",
            "http://exa mple.com",
            "http://[::1",
            "http://example.com:99999",
            "",
            "   ",
        ],
    )
    def test_malformed_and_unsupported_urls_raise_value_error(self, malformed_url: str):
        """Malformed schemes, empty/invalid hosts, bad brackets, and out-of-range ports must raise ValueError."""
        with pytest.raises(ValueError):
            URLNormalizer.normalize_target(malformed_url)

    @pytest.mark.parametrize(
        "raw_input,expected_norm,expected_host,expected_domain,expected_port,expected_ip",
        [
            ("https://example.com", "https://example.com/", "example.com", "example.com", None, False),
            ("http://example.com/path?q=1", "http://example.com/path?q=1", "example.com", "example.com", None, False),
            ("https://sub.example.co.in:8443/a/b", "https://sub.example.co.in:8443/a/b", "sub.example.co.in", "example.co.in", 8443, False),
            ("example.com", "https://example.com/", "example.com", "example.com", None, False),
            ("www.example.com/login", "https://www.example.com/login", "www.example.com", "example.com", None, False),
            ("sub.example.co.in/path?x=1", "https://sub.example.co.in/path?x=1", "sub.example.co.in", "example.co.in", None, False),
            ("HTTP://EXAMPLE.COM", "http://example.com/", "example.com", "example.com", None, False),
            ("  https://example.com/trimmed  ", "https://example.com/trimmed", "example.com", "example.com", None, False),
            ("http://192.168.1.1:8080/shell", "http://192.168.1.1:8080/shell", "192.168.1.1", "192.168.1.1", 8080, True),
            ("threat-actor.org/c2/beacon", "https://threat-actor.org/c2/beacon", "threat-actor.org", "threat-actor.org", None, False),
        ],
    )
    def test_valid_and_bare_domain_urls_unchanged(
        self,
        raw_input: str,
        expected_norm: str,
        expected_host: str,
        expected_domain: str,
        expected_port,
        expected_ip: bool,
    ):
        """Supported HTTP/HTTPS URLs, uppercase schemes, trimmed whitespace, IP literals, and bare domains preserve expected normalization."""
        meta = URLNormalizer.normalize_target(raw_input)
        assert meta["normalized_url"] == expected_norm
        assert meta["hostname"] == expected_host
        assert meta["domain"] == expected_domain
        assert meta["port"] == expected_port
        assert meta["is_ip_literal"] is expected_ip

    @pytest.mark.parametrize(
        "rejected_url",
        [
            "ht!tp://::not-valid",
            "ht!tp://example.com",
            "://example.com",
            "htp://example.com",
            "http://",
            "https://:::",
            "http://exa mple.com",
            "http://[::1",
            "http://example.com:99999",
            "   ",
        ],
    )
    def test_api_returns_422_with_zero_outbound_network_or_intel_calls(self, rejected_url: str):
        """Rejected URL inputs must return HTTP 422 and never trigger technical, DNS, threat-intel, or AI calls."""
        with mock.patch("app.services.scanner.investigate_technical_website") as mock_tech, \
             mock.patch("threat_intel.providers.urlhaus.URLhausProvider.query_url") as mock_urlhaus, \
             mock.patch("threat_intel.providers.phishtank.PhishTankProvider.query_url") as mock_phishtank, \
             mock.patch("app.services.scanner.lookup_threat_intelligence") as mock_m1_ti:
            resp = client.post("/api/v1/scans/url", json={"url": rejected_url})
            assert resp.status_code == 422, f"Expected 422 for {rejected_url!r}, got {resp.status_code}: {resp.text}"
            assert mock_tech.call_count == 0
            assert mock_urlhaus.call_count == 0
            assert mock_phishtank.call_count == 0
            assert mock_m1_ti.call_count == 0

    def test_valid_url_reaches_scanner_pipeline_normally(self):
        """Valid URL normalization proceeds to technical investigation and threat-intel lookups."""
        clean_ind = NormalizedThreatIndicator(
            provider="URLhaus",
            indicator_type="url",
            indicator_value="https://example.com/",
            status="clean",
            matched=False,
            verified=False,
        )
        clean_pt = NormalizedThreatIndicator(
            provider="PhishTank",
            indicator_type="url",
            indicator_value="https://example.com/",
            status="clean",
            matched=False,
            verified=False,
        )
        with mock.patch("app.services.scanner.investigate_technical_website") as mock_tech, \
             mock.patch("threat_intel.providers.urlhaus.URLhausProvider.query_url", return_value=clean_ind) as mock_urlhaus, \
             mock.patch("threat_intel.providers.phishtank.PhishTankProvider.query_url", return_value=clean_pt) as mock_phishtank:
            mock_tech.return_value = mock.MagicMock(all_findings=[], all_limitations=[], dns=None)
            resp = client.post("/api/v1/scans/url", json={"url": "https://example.com"})
            assert resp.status_code == 200
            assert mock_tech.call_count == 1
            assert mock_urlhaus.call_count == 1
            assert mock_phishtank.call_count == 1
