"""Regression Tests for ISS-01: Message/SMS UPI PIN + Cashback/Reward Lure Detection."""

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.ai_engine import AnalyzeMessageRequest, MessageTypeEnum, RiskLevelEnum, ScamMessageAnalyzer

client = TestClient(app)


class TestUPICashbackScamDetection:
    """Verifies detection of UPI PIN receive-money and cashback/reward lures without false positives."""

    def test_exact_failing_upi_cashback_sample(self):
        """Regression test for the reported false negative: cashback lure + UPI PIN receive prompt."""
        content = "You received a Rs. 5,000 cashback! Open UPI app and enter your UPI PIN to receive money now."

        # Direct heuristic analyzer path
        analyzer = ScamMessageAnalyzer()
        req = AnalyzeMessageRequest(message=content, message_type=MessageTypeEnum.SMS)
        import asyncio

        m2_resp, engine = asyncio.run(analyzer.analyze(req))
        assert engine == "offline_heuristic_engine"
        assert m2_resp.risk_level == RiskLevelEnum.HIGH_RISK
        assert (m2_resp.risk_score or 0) >= 80
        m2_names = [ind.indicator.lower() for ind in m2_resp.observed_indicators]
        assert any("pin" in name for name in m2_names)
        assert any("cashback" in name or "reward" in name for name in m2_names)

        # Full API endpoint path (/api/v1/scans/message)
        resp = client.post("/api/v1/scans/message", json={"content": content})
        assert resp.status_code == 200
        data = resp.json()
        assert data["risk_level"] in ("High", "Critical")
        assert data["risk_score"] >= 70

        categories = [ind["category"].lower() for ind in data["message_indicators"]]
        descriptions = " ".join(ind["description"].lower() for ind in data["message_indicators"])
        assert any("pin" in c for c in categories), f"Expected UPI PIN indicator, got {categories}"
        assert any("cashback" in c or "reward" in c for c in categories), f"Expected cashback/reward indicator, got {categories}"
        assert "never" in descriptions and "receive" in descriptions

    @pytest.mark.parametrize(
        "variant_text",
        [
            "Enter your UPI PIN to claim your Rs. 2000 reward",
            "Collect your cashback: enter your PIN in the payment app",
        ],
    )
    def test_upi_cashback_positive_variants(self, variant_text: str):
        """Paraphrased reward/cashback lures pairing PIN entry with claim/payment app context must flag High/Critical."""
        resp = client.post("/api/v1/scans/message", json={"content": variant_text})
        assert resp.status_code == 200
        data = resp.json()
        assert data["risk_level"] in ("High", "Critical"), f"Unexpected level for variant: {data}"
        assert data["risk_score"] >= 70
        categories = [ind["category"].lower() for ind in data["message_indicators"]]
        assert any("pin" in c for c in categories)
        assert any("cashback" in c or "reward" in c for c in categories)

    @pytest.mark.parametrize(
        "benign_text",
        [
            "Your account was credited with Rs. 250 cashback on your last purchase. Thank you for shopping with us.",
            "You paid Rs. 500 to Ramesh via UPI. Ref no. 123456789. If not you, call your bank's official number.",
            "Get 5% cashback on bill payments this month. T&C apply.",
            "Never share your UPI PIN or OTP with anyone. Bank staff will never ask for it.",
            "Rs. 1,200 debited from A/c XX1234 on 18-Dec. UPI Ref 987654321.",
        ],
    )
    def test_benign_controls_remain_low_risk(self, benign_text: str):
        """Legitimate UPI, cashback, and security advisory messages must NOT trigger high-risk alerts."""
        resp = client.post("/api/v1/scans/message", json={"content": benign_text})
        assert resp.status_code == 200
        data = resp.json()
        assert data["risk_level"] == "Low", f"False positive on benign control '{benign_text}': {data}"
        assert data["risk_score"] <= 25
        assert len(data["message_indicators"]) == 0
