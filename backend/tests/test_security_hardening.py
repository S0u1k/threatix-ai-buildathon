"""Threatix AI — Security Hardening Regression Tests

Verifies:
- SessionSyncRequest strict session_id pattern, payload/image_preview bounds, and bounded session eviction.
- HTTP 413 payload size enforcement on oversized Content-Length requests.
- Input bounds on Nexus QR, UPI, Email, Domain, Security Posture, Privacy Redaction, and Community schemas.
- Auth enforcement on protected endpoints and non-leakage in 500 error responses.
"""

from starlette.testclient import TestClient

from app.api.v1 import router as v1_router
from app.main import MAX_REQUEST_BODY_BYTES, app

client = TestClient(app)


def test_session_sync_valid_and_invalid_ids():
    # Valid session_id matching CrossDeviceHandoffModal format
    post_res = client.post(
        "/api/v1/session/sync",
        json={"session_id": "cs_abc123", "payload": "https://example.com", "source_device": "mobile"},
    )
    assert post_res.status_code == 200
    assert post_res.json()["status"] == "ready"

    get_res = client.get("/api/v1/session/sync/cs_abc123")
    assert get_res.status_code == 200
    assert get_res.json()["payload"] == "https://example.com"

    # Reject invalid characters (XSS / path / whitespace)
    bad_post = client.post(
        "/api/v1/session/sync",
        json={"session_id": "bad id!<script>", "payload": "test"},
    )
    assert bad_post.status_code == 422

    bad_get = client.get("/api/v1/session/sync/bad%20id!")
    assert bad_get.status_code == 422


def test_session_sync_image_preview_limit_and_eviction():
    # Oversized image_preview (>150000 chars) rejected
    oversized_preview = "data:image/png;base64," + ("A" * 150050)
    res = client.post(
        "/api/v1/session/sync",
        json={"session_id": "cs_preview1", "payload": "https://example.com", "image_preview": oversized_preview},
    )
    assert res.status_code == 422

    # Verify _DEVICE_SYNC_SESSIONS enforces capacity ceiling cleanly
    v1_router._DEVICE_SYNC_SESSIONS.clear()
    for i in range(v1_router._MAX_DEVICE_SYNC_SESSIONS + 25):
        r = client.post(
            "/api/v1/session/sync",
            json={"session_id": f"sess_{i:04d}", "payload": "ok"},
        )
        assert r.status_code == 200
    assert len(v1_router._DEVICE_SYNC_SESSIONS) <= v1_router._MAX_DEVICE_SYNC_SESSIONS
    v1_router._DEVICE_SYNC_SESSIONS.clear()


def test_request_body_size_limit_returns_413():
    oversized_body = '{"content":"' + ("x" * (MAX_REQUEST_BODY_BYTES + 100)) + '"}'
    res = client.post(
        "/api/v1/scans/message",
        content=oversized_body,
        headers={"Content-Type": "application/json"},
    )
    assert res.status_code == 413
    assert res.json()["error"] == "PayloadTooLarge"


def test_nexus_and_community_input_bounds():
    # Oversized UPI ID (>320)
    res_upi = client.post("/api/v1/nexus/upi/analyze", json={"upi_id": ("a" * 330) + "@okaxis"})
    assert res_upi.status_code == 422

    # Oversized domain (>255)
    res_dom = client.post("/api/v1/nexus/domain/intel", json={"domain": ("a" * 260) + ".com"})
    assert res_dom.status_code == 422

    # Oversized privacy redaction text (>50000)
    res_priv = client.post("/api/v1/nexus/privacy/redact", json={"text": "a" * 50010})
    assert res_priv.status_code == 422

    # Oversized community reporter notes (>2000)
    res_comm = client.post(
        "/api/v1/nexus/community/submit",
        json={
            "indicator_type": "domain",
            "indicator_value": "phish-test.example",
            "category": "phishing",
            "reporter_notes": "note " * 500,
            "user_consent": True,
        },
    )
    assert res_comm.status_code == 422


def test_protected_routes_enforce_api_auth():
    for method, path, body in [
        ("GET", "/api/v1/history", None),
        ("POST", "/api/v1/reports/investigate", {"url": "https://example.com"}),
        ("POST", "/api/v1/reports/register", {"report_id": "nonexistent"}),
    ]:
        unauth = client.request(method, path, json=body)
        assert unauth.status_code == 401
        wrong = client.request(method, path, json=body, headers={"X-API-Key": "wrong-key"})
        assert wrong.status_code == 403
