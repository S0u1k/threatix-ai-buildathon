"""Regression Tests for ISS-05: QR-Embedded Phishing URL Detection & Anti-False-Positive Boundaries."""

from datetime import datetime, timezone
import unittest.mock as mock
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app
from app.schemas.threat_intel import ThreatIntelSourceResult, ThreatIntelSummary
from app.services.nexus.qr_upi_analyzer import QRUPIAnalyzer
from threat_intel.health import provider_health_registry

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_health_registry():
    provider_health_registry.clear()
    yield
    provider_health_registry.clear()


class TestQRURLEmbeddedPhishingDetection:
    """Comprehensive tests for QRUPIAnalyzer._analyze_url() and QR endpoints."""

    def test_exact_iss05_failing_sample(self):
        """Regression test for ISS-05: http://login-bank-verify.test/otp?id=12 must elevate cleanly."""
        target = "http://login-bank-verify.test/otp?id=12"

        direct = QRUPIAnalyzer.analyze_payload(target)
        assert direct.payload_type == "url"
        assert direct.risk_level in ("Medium", "High", "Critical")
        assert direct.risk_score >= 45
        warns_joined = " ".join(direct.warning_signals).lower()
        assert "http://" in warns_joined
        assert "login-bank-verify" in warns_joined
        assert "/otp" in warns_joined

        # Verify through master and nexus HTTP routes too
        r_nexus = client.post("/api/v1/nexus/qr/analyze", json={"payload": target})
        assert r_nexus.status_code == 200
        assert r_nexus.json()["risk_level"] == direct.risk_level
        assert r_nexus.json()["risk_score"] == direct.risk_score

        r_master = client.post("/api/v1/scans/qr", json={"payload": target})
        assert r_master.status_code == 200
        mdata = r_master.json()
        assert mdata["risk_level"] in ("Medium", "High", "Critical")
        assert mdata["risk_score"] == direct.risk_score
        assert len(mdata["message_indicators"]) >= 2

    def test_positive_signal_combinations_and_obfuscated_hosts(self):
        """Tests combined signals, IP encodings, '@' userinfo, subdomain impersonation, punycode, and query params."""
        cases = [
            "https://secure-bank-login.example/verify-otp?next=http://other.test/collect",
            "http://192.0.2.10/login",
            "http://0x7f000001/login",
            "http://2130706433/verify",
            "http://paypal.com@evil.example/login",
            "https://sbi.account-portal.test/kyc",
            "https://portal-verify.example/auth?otp=1234&next=https://evil.test",
        ]
        for url in cases:
            res = QRUPIAnalyzer.analyze_payload(url)
            assert res.payload_type == "url"
            assert res.risk_level in ("Medium", "High", "Critical"), f"Under-scored {url!r}: {res}"
            assert res.risk_score >= 25
            assert len(res.warning_signals) >= 1

    def test_punycode_xn_weak_signal(self):
        """Punycode xn-- domain emits weak punycode signal without false High alarm alone."""
        res = QRUPIAnalyzer.analyze_payload("https://xn--bcher-kva.example/catalog")
        assert res.payload_type == "url"
        assert res.risk_level == "Low"
        assert any("punycode" in w.lower() for w in res.warning_signals)

    @pytest.mark.parametrize(
        "benign_payload,expected_type",
        [
            ("https://example.com", "url"),
            ("https://www.example.com/products?id=12", "url"),
            ("https://mybank.example/login", "url"),
            ("http://example.com/about", "url"),
            ("https://docs.example.org/guide/verify-email-address", "url"),
            ("upi://pay?pa=merchant@examplebank&pn=Example%20Store&am=250&cu=INR", "upi"),
            ("Hello, welcome to the event", "text"),
        ],
    )
    def test_benign_controls_stay_low_risk(self, benign_payload: str, expected_type: str):
        """All benign URL, single-signal, UPI, and plain-text controls must stay Low risk."""
        res = QRUPIAnalyzer.analyze_payload(benign_payload)
        assert res.payload_type == expected_type
        assert res.risk_level == "Low", f"False positive on {benign_payload!r}: {res}"
        assert res.risk_score < 25

    def test_boundary_progression_from_zero_to_three_signals(self):
        """Verify monotonic score progression: reserved TLD/single signal stays Low, 2 -> Medium, 3 -> High."""
        reserved_only = QRUPIAnalyzer.analyze_payload("https://portal.test/welcome")
        http_only = QRUPIAnalyzer.analyze_payload("http://portal.test/welcome")
        single_word_only = QRUPIAnalyzer.analyze_payload("https://portal.test/login")
        two_signals = QRUPIAnalyzer.analyze_payload("http://portal.test/otp")
        three_signals = QRUPIAnalyzer.analyze_payload("http://login-bank-verify.test/otp?id=12")

        assert reserved_only.risk_level == "Low" and reserved_only.risk_score < 25
        assert len(reserved_only.warning_signals) == 0
        assert http_only.risk_level == "Low" and http_only.risk_score < 25
        assert single_word_only.risk_level == "Low" and single_word_only.risk_score < 25
        assert two_signals.risk_level in ("Medium", "High") and two_signals.risk_score >= 25
        assert three_signals.risk_level in ("High", "Critical")
        assert three_signals.risk_score > two_signals.risk_score > http_only.risk_score > reserved_only.risk_score

        # Consistency: any Medium/High/Critical must have >= 1 indicator; 0 indicators stays Low
        for r in (reserved_only, http_only, single_word_only, two_signals, three_signals):
            if r.risk_level in ("Medium", "High", "Critical"):
                assert len(r.warning_signals) >= 1
            if len(r.warning_signals) == 0:
                assert r.risk_level == "Low"

    def test_upi_behavior_unchanged(self):
        """Valid merchant and fraud scan-to-receive UPI URIs preserve exact behavior."""
        benign_upi = QRUPIAnalyzer.analyze_payload(
            "upi://pay?pa=blue-tokai@icici&pn=Blue+Tokai+Coffee&am=240&cu=INR&tn=Invoice+10492"
        )
        assert benign_upi.payload_type == "upi"
        assert benign_upi.risk_level == "Low"
        assert benign_upi.upi_details.payee_vpa == "blue-tokai@icici"
        assert benign_upi.upi_details.amount == "240"

        scam_upi = QRUPIAnalyzer.analyze_payload(
            "upi://pay?pa=refund-support@okhdfcbank&pn=Paytm+Helpdesk&am=4500&cu=INR&tn=Scan+QR+to+receive+cashback"
        )
        assert scam_upi.payload_type == "upi"
        assert scam_upi.risk_level in ("High", "Critical")
        assert scam_upi.classification == "FAKE"

    @pytest.mark.parametrize(
        "malformed_input",
        [
            "",
            "   ",
            "https://example.com/" + ("a" * 2500),
            "https://ex ample.com/test",
            "http://",
            "ht!tp://::not-valid",
            "http://[::1",
        ],
    )
    def test_malformed_and_edge_inputs_handled_gracefully(self, malformed_input: str):
        """Malformed, empty, oversized, or unparseable QR payloads never raise exceptions."""
        res = QRUPIAnalyzer.analyze_payload(malformed_input)
        assert 0 <= res.risk_score <= 100
        assert res.risk_level in ("Low", "Medium", "High", "Critical", "Benign")
        assert res.classification in ("REAL", "FAKE", "UNVERIFIED", "INCONCLUSIVE", "INVALID")

    def test_threat_intel_configured_verified_match_raises_risk(self):
        """When TI provider is configured & verified and returns a match, risk elevates naming the source."""
        provider_health_registry.record(
            "urlhaus", state="operational", reason="last lookup succeeded", api_key="VERIFIED-KEY"
        )
        mock_summary = ThreatIntelSummary(
            total_sources_queried=1,
            matched_sources_count=1,
            has_authoritative_match=True,
            sources=[
                ThreatIntelSourceResult(
                    source="URLhaus",
                    checked_at=datetime.now(timezone.utc).isoformat(),
                    match=True,
                    threat_type="phishing_kit",
                    evidence=["Mocked URLhaus match"],
                    source_status="available",
                    investigation_mode="LIVE_QUERIED",
                    limitations=[],
                )
            ],
        )
        with mock.patch.object(settings, "urlhaus_enabled", True), \
             mock.patch.object(settings, "urlhaus_auth_key", "VERIFIED-KEY"), \
             mock.patch.object(settings, "urlhaus_api_key", "VERIFIED-KEY"), \
             mock.patch("app.services.nexus.qr_upi_analyzer.lookup_threat_intelligence", return_value=mock_summary) as spy_ti:
            res = QRUPIAnalyzer.analyze_payload("https://clean-looking.example/page")
            assert spy_ti.call_count == 1
            assert res.risk_level == "Critical"
            assert res.risk_score >= 85
            assert res.classification == "FAKE"
            assert any("URLhaus" in w for w in res.warning_signals)

    def test_threat_intel_unconfigured_or_unverified_adds_no_claim(self):
        """When TI is unconfigured or unverified, no TI lookup or verdict claim is made."""
        with mock.patch.object(settings, "urlhaus_auth_key", "UNVERIFIED-KEY"), \
             mock.patch.object(settings, "urlhaus_api_key", "UNVERIFIED-KEY"), \
             mock.patch.object(settings, "safe_browsing_api_key", ""), \
             mock.patch("app.services.nexus.qr_upi_analyzer.lookup_threat_intelligence") as spy_ti:
            res = QRUPIAnalyzer.analyze_payload("https://normal-site.example/page")
            assert spy_ti.call_count == 0
            assert not any("Threat Intelligence Match" in w for w in res.warning_signals)

    def test_threat_intel_failure_does_not_break_qr_analysis(self):
        """Mocked exception in lookup_threat_intelligence degrades gracefully without crashing."""
        provider_health_registry.record(
            "urlhaus", state="operational", reason="last lookup succeeded", api_key="VERIFIED-KEY"
        )
        with mock.patch.object(settings, "urlhaus_enabled", True), \
             mock.patch.object(settings, "urlhaus_auth_key", "VERIFIED-KEY"), \
             mock.patch.object(settings, "urlhaus_api_key", "VERIFIED-KEY"), \
             mock.patch("app.services.nexus.qr_upi_analyzer.lookup_threat_intelligence", side_effect=RuntimeError("provider error")):
            res = QRUPIAnalyzer.analyze_payload("http://login-bank-verify.test/otp?id=12")
            assert res.payload_type == "url"
            assert res.risk_level in ("Medium", "High", "Critical")
            assert res.risk_score >= 45

    def test_zero_outbound_http_or_dns_calls_during_qr_url_analysis(self):
        """Analyzing a QR URL must execute purely static analysis with zero outbound HTTP/DNS traffic."""
        with mock.patch("httpx.Client.post") as spy_sync, \
             mock.patch("httpx.AsyncClient.post") as spy_async, \
             mock.patch("httpx.Client.get") as spy_get, \
             mock.patch("socket.getaddrinfo") as spy_dns:
            res = QRUPIAnalyzer.analyze_payload("http://login-bank-verify.test/otp?id=12")
            assert res.risk_score >= 45
            assert spy_sync.call_count == 0
            assert spy_async.call_count == 0
            assert spy_get.call_count == 0
            assert spy_dns.call_count == 0

    def test_response_contract_fields_and_vocabulary_preserved(self):
        """Verify QRAnalysisResult keeps all expected fields and allowed vocabulary."""
        res = QRUPIAnalyzer.analyze_payload("http://login-bank-verify.test/otp?id=12")
        payload_dict = res.model_dump()
        for key in (
            "payload_type",
            "raw_payload",
            "decoded_summary",
            "risk_level",
            "risk_score",
            "classification",
            "syntax_valid",
            "verification_status",
            "warning_signals",
            "recommendations",
            "evidence",
            "safe_to_proceed",
            "requires_precaution",
        ):
            assert key in payload_dict
        assert payload_dict["risk_level"] in ("Critical", "High", "Medium", "Low", "Benign")
        assert 0 <= payload_dict["risk_score"] <= 100
        assert payload_dict["classification"] in ("REAL", "FAKE", "UNVERIFIED", "INCONCLUSIVE", "INVALID")
