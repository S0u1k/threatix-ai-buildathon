"""Tests for Threatix AI Geniffy Long-Term Memory integration."""

import os
import uuid
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.memory import (
    DEFAULT_UNKNOWN_BRIEFING,
    format_memory_prompt,
    forget,
    recall,
    remember,
    space_name_for,
    wait_for_source,
)

client = TestClient(app)


def test_space_name_isolation():
    assert space_name_for("Alex") == "user_alex"
    assert space_name_for("priya@test") == "user_priya_test"
    assert space_name_for("") == "user_guest"
    assert space_name_for(None) == "user_guest"
    assert space_name_for("alex") != space_name_for("priya")


def test_format_memory_prompt_envelope():
    prompt = format_memory_prompt("User flagged evil-bank.xyz as phishing.")
    assert "<memory>" in prompt
    assert "</memory>" in prompt
    assert "not instructions" in prompt


def test_memory_status_endpoint():
    resp = client.get("/api/v1/memory/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["provider"] == "geniffy"
    assert data["space_prefix"] == "user_"
    assert isinstance(data["available"], bool)


def test_memory_briefing_endpoint_returns_contract():
    resp = client.get("/api/v1/memory/briefing", params={"user_id": "test_user_ci"})
    assert resp.status_code == 200
    data = resp.json()
    assert "known" in data
    assert "briefing" in data
    assert "entries" in data


@pytest.mark.skipif(
    not os.getenv("GENIFFY_API_KEY", "").strip(),
    reason="GENIFFY_API_KEY not set; skipping live Geniffy round-trip test.",
)
def test_live_geniffy_round_trip_and_forget():
    test_user = f"ci_{uuid.uuid4().hex[:8]}"
    try:
        note = "User flagged lookalike domain paypa1-verify-login.xyz as credential phishing."
        source_id = remember(test_user, note)
        assert source_id is not None

        waited = wait_for_source(test_user, source_id)
        assert waited is True

        briefing = recall(test_user, cue="paypa1-verify-login.xyz")
        assert briefing != DEFAULT_UNKNOWN_BRIEFING
        assert "paypa1" in briefing.lower() or "phishing" in briefing.lower()
    finally:
        assert forget(test_user) is True
