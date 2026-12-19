"""Synthetic Dataset Regression Tests for Email Authenticator & UPI ID Analyzer."""

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.nexus.email_auth import EmailAuthenticationService
from app.services.nexus.qr_upi_analyzer import QRUPIAnalyzer


client = TestClient(app)


REAL_EMAILS = [
    (
        "EMAIL01",
        "Order Confirmation",
        "Thank you for your purchase. Your order has been confirmed.",
    ),
    (
        "EMAIL02",
        "Password Changed",
        "Your account password was successfully changed. If this wasn't you, contact official support.",
    ),
    (
        "EMAIL03",
        "Ticket Confirmation",
        "Your railway ticket booking has been confirmed.",
    ),
    (
        "EMAIL04",
        "Monthly Statement",
        "Your monthly account statement is now available through your official banking app.",
    ),
    (
        "EMAIL05",
        "Payment Successful",
        "Your payment of Rs.1,200 was successful. Thank you for using our service.",
    ),
]

FAKE_EMAILS = [
    (
        "EMAIL06",
        "Urgent Account Suspension",
        "Your bank account will be suspended within 2 hours. Click the link to verify your credentials.",
    ),
    (
        "EMAIL07",
        "Lottery Winner",
        "You have won an international lottery worth Rs.25,00,000. Pay the tax fee to receive your prize.",
    ),
    (
        "EMAIL08",
        "KYC Verification Required",
        "Your KYC has expired. Submit your banking password and OTP immediately to avoid account closure.",
    ),
    (
        "EMAIL09",
        "Refund Pending",
        "Your refund is pending. Enter your UPI PIN to receive the money.",
    ),
    (
        "EMAIL10",
        "Job Offer Selected",
        "Congratulations! You are selected for a high-paying job. Pay Rs.999 registration charges to confirm your position.",
    ),
]

REAL_UPIS = [
    ("UPI01", "rahul@okaxis"),
    ("UPI02", "priya@ybl"),
    ("UPI03", "amit@oksbi"),
    ("UPI04", "rohan@okicici"),
    ("UPI05", "sneha@paytm"),
]

FAKE_UPIS = [
    ("UPI06", "sbi-refund-scam@fakebank"),
    ("UPI07", "lottery-prize@fraudupi"),
    ("UPI08", "kyc-update-urgent@unknown"),
    ("UPI09", "free-cashback-claim@fakepay"),
    ("UPI10", "bank-support-verify@scammer"),
]


@pytest.mark.parametrize("email_id,subject,body", REAL_EMAILS)
def test_synthetic_real_emails_service_and_api(email_id: str, subject: str, body: str):
    res = EmailAuthenticationService.authenticate_email(subject=subject, body=body)
    assert res.classification == "REAL", f"{email_id} expected REAL, got {res.classification}"
    assert res.risk_level == "Low", f"{email_id} expected Low, got {res.risk_level}"
    assert res.risk_score < 25
    assert res.sender_verified is False
    assert "not been independently verified" in res.plain_english_explanation.lower()

    # Nexus endpoint with separate subject/body
    api_resp = client.post("/api/v1/nexus/email/authenticate", json={"subject": subject, "body": body})
    assert api_resp.status_code == 200
    data = api_resp.json()
    assert data["classification"] == "REAL"
    assert data["risk_level"] == "Low"

    # Master /scans/email endpoint with raw Subject + Body string
    master_resp = client.post("/api/v1/scans/email", json={"content": f"Subject: {subject}\n\n{body}"})
    assert master_resp.status_code == 200
    mdata = master_resp.json()
    assert mdata["classification"] == "REAL"
    assert mdata["risk_level"] == "Low"
    assert mdata["report"]["summary"]


@pytest.mark.parametrize("email_id,subject,body", FAKE_EMAILS)
def test_synthetic_fake_emails_service_and_api(email_id: str, subject: str, body: str):
    res = EmailAuthenticationService.authenticate_email(subject=subject, body=body)
    assert res.classification == "FAKE", f"{email_id} expected FAKE, got {res.classification}"
    assert res.risk_level == "High", f"{email_id} expected High, got {res.risk_level}"
    assert res.risk_score >= 45
    assert len(res.detected_indicators) >= 1
    assert len(res.warning_signals) >= 1

    # Nexus endpoint
    api_resp = client.post("/api/v1/nexus/email/authenticate", json={"subject": subject, "body": body})
    assert api_resp.status_code == 200
    data = api_resp.json()
    assert data["classification"] == "FAKE"
    assert data["risk_level"] == "High"

    # Master /scans/email endpoint
    master_resp = client.post("/api/v1/scans/email", json={"subject": subject, "body": body})
    assert master_resp.status_code == 200
    mdata = master_resp.json()
    assert mdata["classification"] == "FAKE"
    assert mdata["risk_level"] == "High"
    assert len(mdata["message_indicators"]) >= 1


@pytest.mark.parametrize("upi_id,vpa", REAL_UPIS)
def test_synthetic_real_upis_service_and_api(upi_id: str, vpa: str):
    res = QRUPIAnalyzer.analyze_payload(vpa)
    assert res.payload_type == "upi_id"
    assert res.syntax_valid is True
    assert res.classification == "REAL", f"{upi_id} expected REAL, got {res.classification}"
    assert res.synthetic_classification == "REAL"
    assert res.risk_level == "Low", f"{upi_id} expected Low, got {res.risk_level}"
    assert res.verification_status == "UNVERIFIED"
    assert "not been verified" in (res.verification_notice or "").lower()

    api_resp = client.post("/api/v1/nexus/upi/analyze", json={"upi_id": vpa})
    assert api_resp.status_code == 200
    data = api_resp.json()
    assert data["classification"] == "REAL"
    assert data["risk_level"] == "Low"
    assert data["verification_status"] == "UNVERIFIED"

    master_resp = client.post("/api/v1/scans/qr", json={"payload": vpa, "mode": "upi_id"})
    assert master_resp.status_code == 200
    mdata = master_resp.json()
    assert mdata["classification"] == "REAL"
    assert mdata["risk_level"] == "Low"


@pytest.mark.parametrize("upi_id,vpa", FAKE_UPIS)
def test_synthetic_fake_upis_service_and_api(upi_id: str, vpa: str):
    res = QRUPIAnalyzer.analyze_payload(vpa)
    assert res.payload_type == "upi_id"
    assert res.syntax_valid is True
    assert res.classification == "FAKE", f"{upi_id} expected FAKE, got {res.classification}"
    assert res.risk_level == "High", f"{upi_id} expected High, got {res.risk_level}"
    assert res.risk_score >= 45
    assert res.verification_status == "UNVERIFIED"
    assert len(res.warning_signals) >= 1

    api_resp = client.post("/api/v1/nexus/upi/analyze", json={"upi_id": vpa})
    assert api_resp.status_code == 200
    data = api_resp.json()
    assert data["classification"] == "FAKE"
    assert data["risk_level"] == "High"

    master_resp = client.post("/api/v1/scans/qr", json={"payload": vpa, "mode": "upi_id"})
    assert master_resp.status_code == 200
    mdata = master_resp.json()
    assert mdata["classification"] == "FAKE"
    assert mdata["risk_level"] == "High"


def test_upi_edge_cases_and_unknowns():
    # 1. Empty UPI ID
    empty_res = QRUPIAnalyzer.analyze_upi_id("")
    assert empty_res.syntax_valid is False
    assert empty_res.classification == "INVALID"
    assert empty_res.verification_status == "INVALID_SYNTAX"

    # 2. Invalid UPI syntax
    for bad in ["not-a-upi", "user@", "@okaxis", "bad space@ybl", "a@@b"]:
        bad_res = QRUPIAnalyzer.analyze_upi_id(bad)
        assert bad_res.syntax_valid is False
        assert bad_res.classification == "INVALID"
        assert bad_res.verification_status == "INVALID_SYNTAX"

    # 3. Unknown but syntactically valid UPI ID must NOT be labelled REAL or FAKE
    unknown_known_handle = QRUPIAnalyzer.analyze_upi_id("alex.sharma99@okaxis")
    assert unknown_known_handle.syntax_valid is True
    assert unknown_known_handle.classification == "UNVERIFIED"
    assert unknown_known_handle.verification_status == "UNVERIFIED"
    assert "not been verified" in (unknown_known_handle.verification_notice or "").lower()

    unknown_custom_handle = QRUPIAnalyzer.analyze_upi_id("merchant42@custompsp")
    assert unknown_custom_handle.syntax_valid is True
    assert unknown_custom_handle.classification == "UNVERIFIED"
    assert unknown_custom_handle.verification_status == "UNVERIFIED"

    # 4. Suspicious-looking unknown VPA handle must not be labelled REAL
    suspicious_unknown = QRUPIAnalyzer.analyze_upi_id("helpdesk@custompay")
    assert suspicious_unknown.syntax_valid is True
    assert suspicious_unknown.classification in ("INCONCLUSIVE", "FAKE", "UNVERIFIED")
    assert suspicious_unknown.classification != "REAL"
    assert len(suspicious_unknown.warning_signals) >= 1

    # 5. Case normalization and whitespace handling
    norm_real = QRUPIAnalyzer.analyze_upi_id("   RAHUL@OKAXIS  ")
    assert norm_real.upi_details.payee_vpa == "rahul@okaxis"
    assert norm_real.classification == "REAL"
    assert norm_real.risk_level == "Low"

    norm_fake = QRUPIAnalyzer.analyze_upi_id("  SBI-Refund-Scam@FakeBank  ")
    assert norm_fake.upi_details.payee_vpa == "sbi-refund-scam@fakebank"
    assert norm_fake.classification == "FAKE"
    assert norm_fake.risk_level == "High"
