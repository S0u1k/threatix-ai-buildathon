"""Regression Tests for ISS-03: Hyphenated OTP Modifiers & Score/Indicator Consistency."""

import asyncio
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.ai_engine import AnalyzeMessageRequest, MessageTypeEnum, RiskLevelEnum, ScamMessageAnalyzer

client = TestClient(app)


class TestHyphenatedOTPAndBenignURLScoring:
    """Verifies hyphenated digit-modifier OTP detection and score/indicator consistency."""

    def test_exact_hyphenated_otp_solicitation(self):
        """Regression test for Issue A: 'Share your 6-digit OTP immediately' must flag OTP solicitation."""
        text = "Share your 6-digit OTP immediately"
        analyzer = ScamMessageAnalyzer()
        m2_resp, engine = asyncio.run(
            analyzer.analyze(AnalyzeMessageRequest(message=text, message_type=MessageTypeEnum.SMS))
        )
        assert engine == "offline_heuristic_engine"
        assert m2_resp.risk_level == RiskLevelEnum.HIGH_RISK
        assert (m2_resp.risk_score or 0) >= 70
        assert any(ind.indicator == "OTP solicitation" and "6-digit OTP" in ind.evidence for ind in m2_resp.observed_indicators)

        resp = client.post("/api/v1/scans/message", json={"content": text})
        assert resp.status_code == 200
        data = resp.json()
        assert data["risk_level"] in ("High", "Critical")
        assert data["risk_score"] >= 70
        assert any(ind["category"] == "OTP solicitation" for ind in data["message_indicators"])

    @pytest.mark.parametrize(
        "otp_text",
        [
            "Enter your 4-digit OTP now",
            "Send the six-digit security code to verify",
            "Provide your 8-digit verification code",
            "Share your 6 digit OTP immediately",
            "Please share your OTP to proceed",
            "Send the OTP now",
            "Enter OTP to confirm",
        ],
    )
    def test_otp_variants_detected(self, otp_text: str):
        """Hyphenated and non-hyphenated numeric/word modifiers before OTP/codes are detected consistently."""
        resp = client.post("/api/v1/scans/message", json={"content": otp_text})
        assert resp.status_code == 200
        data = resp.json()
        assert data["risk_level"] in ("High", "Critical"), f"Missed OTP variant: {otp_text}"
        assert data["risk_score"] >= 70
        assert any("otp" in ind["category"].lower() for ind in data["message_indicators"])

    def test_informational_otp_messages_remain_low_risk(self):
        """Passive OTP mentions and defensive do-not-share warnings must remain Low risk."""
        for text in [
            "123456 is your OTP for login. Do not share it with anyone.",
            "Your OTP is 123456 for login.",
        ]:
            resp = client.post("/api/v1/scans/message", json={"content": text})
            assert resp.status_code == 200
            data = resp.json()
            assert data["risk_level"] == "Low"
            assert data["risk_score"] <= 25
            assert len(data["message_indicators"]) == 0

    @pytest.mark.parametrize(
        "negative_text",
        [
            "A 6-digit pin code area is listed in your address book",
            "my 24-hour store is open now",
            "Share the 24-hour discount promo with your friends",
        ],
    )
    def test_hyphenated_non_otp_text_does_not_overmatch(self, negative_text: str):
        """Unrelated hyphenated phrases must not trigger OTP indicators."""
        resp = client.post("/api/v1/scans/message", json={"content": negative_text})
        assert resp.status_code == 200
        data = resp.json()
        assert data["risk_level"] == "Low"
        assert len(data["message_indicators"]) == 0

    @pytest.mark.parametrize(
        "benign_link_text",
        [
            "Weekend sale: Get 20% off winter jackets in-store through Sunday. Unsubscribe anytime at https://example.com/prefs.",
            "Weekend sale! Flat 20% off on all items. Manage your email preferences: https://example.com/prefs",
            "Your order #4521 has shipped. Track it at https://example.com/track/4521",
            "Monthly newsletter digest ready. Update email settings at https://newsletter.acme.test/unsubscribe",
        ],
    )
    def test_benign_url_messages_not_inflated_to_medium(self, benign_link_text: str):
        """Benign messages containing links with zero scam indicators must remain Low (< 40)."""
        resp = client.post("/api/v1/scans/message", json={"content": benign_link_text})
        assert resp.status_code == 200
        data = resp.json()
        assert data["risk_level"] == "Low", f"Expected Low, got {data['risk_level']} ({data['risk_score']}) for {benign_link_text!r}"
        assert data["risk_score"] < 40
        assert len(data["message_indicators"]) == 0

    @pytest.mark.parametrize(
        "text,expect_elevated",
        [
            ("Weekend sale! Flat 20% off on all items. Manage your email preferences: https://example.com/prefs", False),
            ("Your order #4521 has shipped. Track it at https://example.com/track/4521", False),
            ("Reminder: your appointment is tomorrow at 10 AM. Reply YES to confirm.", False),
            ("123456 is your OTP for login. Do not share it with anyone.", False),
            ("Share your 6-digit OTP immediately", True),
            ("Your account will be blocked today. Verify now: http://bit.ly/xyz and enter your OTP", True),
            ("You received a Rs. 5,000 cashback! Open UPI app and enter your UPI PIN to receive money now.", True),
        ],
    )
    def test_controls_and_score_indicator_consistency_invariant(self, text: str, expect_elevated: bool):
        """Medium/High/Critical must never appear without indicators, and all controls classify properly."""
        resp = client.post("/api/v1/scans/message", json={"content": text})
        assert resp.status_code == 200
        data = resp.json()
        indicators = data["message_indicators"]
        level = data["risk_level"]
        score = data["risk_score"]

        if level in ("Medium", "High", "Critical"):
            assert len(indicators) >= 1, f"Inconsistent elevated level {level} with 0 indicators for: {text!r}"
            assert score >= 40
        else:
            assert level == "Low"
            assert score < 40

        if expect_elevated:
            assert level in ("Medium", "High", "Critical")
            assert len(indicators) >= 1
        else:
            assert level == "Low"
            assert len(indicators) == 0
