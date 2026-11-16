"""
Smoke and infrastructure tests for prompt_firewall E2E testing framework.

Verifies:
- FirewallClient request serialization (prompt vs chat messages, role filtering).
- Bearer authentication injection and custom header merging.
- InspectResponse parsing and helper methods (is_blocked, is_passed, has_signal, has_category).
- Error wrapping hierarchy (FirewallAuthError, FirewallHttpError, FirewallConnectionError, FirewallTimeoutError, FirewallValidationError).
- In-process mock server behavior across all public REST endpoints:
  - inspect (POST /v1/inspect)
  - health (GET /v1/health)
  - metrics (GET /api/metrics)
  - profiles CRUD (GET/POST/PUT/DELETE /api/profiles)
  - event review (POST /api/events/:id/review)
  - events list & get (GET /api/events)
  - static asset & SPA route serving (GET /, GET /dashboard, GET /api/404)
  - Server-Sent Events (SSE) streaming (GET /api/events/stream)
- EventCollector background thread fixture.
- Live server ping with graceful offline skipping.
"""

from __future__ import annotations

import json
from typing import Any, Dict
from unittest.mock import MagicMock, patch

import pytest
import requests

from tests.e2e.client import (
    FirewallAuthError,
    FirewallClient,
    FirewallConnectionError,
    FirewallError,
    FirewallHttpError,
    FirewallTimeoutError,
    FirewallValidationError,
    InspectResponse,
)
from tests.e2e.conftest import EventCollector, MockFirewallServer


# =============================================================================
# 1. Client Configuration & Initialization Tests
# =============================================================================

@pytest.mark.smoke
def test_client_init_and_url_normalization() -> None:
    # URL trailing slashes must be stripped
    c1 = FirewallClient("http://127.0.0.1:3000/")
    assert c1.base_url == "http://127.0.0.1:3000"
    c1.close()

    c2 = FirewallClient("http://localhost:8080///", api_key="secret", default_timeout=10.0, inspect_timeout=3.0)
    assert c2.base_url == "http://localhost:8080"
    assert c2.api_key == "secret"
    assert c2.default_timeout == 10.0
    assert c2.inspect_timeout == 3.0
    c2.close()


@pytest.mark.smoke
def test_client_context_manager() -> None:
    with FirewallClient("http://127.0.0.1:3000") as client:
        assert client.base_url == "http://127.0.0.1:3000"
        assert client.session is not None


@pytest.mark.smoke
def test_client_validation_error_on_empty_inspect() -> None:
    client = FirewallClient("http://127.0.0.1:3000")
    with pytest.raises(FirewallValidationError) as exc_info:
        client.inspect()
    assert "Either 'prompt' or 'messages' must be provided" in str(exc_info.value)
    client.close()


# =============================================================================
# 2. Request Serialization & Header Handling Tests
# =============================================================================

@pytest.mark.smoke
def test_inspect_payload_serialization_prompt() -> None:
    session_mock = MagicMock(spec=requests.Session)
    mock_resp = MagicMock(spec=requests.Response)
    mock_resp.ok = True
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "event_id": "evt-001",
        "verdict": "PASSED",
        "confidence": 0.99,
        "risk_score": 0.01,
        "primary_category": "benign",
        "flagged_for_review": False,
        "profile_used": "default",
        "latency_ms": 4.2,
        "normalization": {"raw_chars": 12, "normalized_chars": 12, "passes_executed": 1, "obfuscation_flags": []},
        "matched_signals": [],
        "vector_matches": [],
    }
    session_mock.request.return_value = mock_resp

    client = FirewallClient("http://127.0.0.1:3000", session=session_mock)
    client.inspect(prompt="Test prompt text")

    session_mock.request.assert_called_once()
    call_kwargs = session_mock.request.call_args[1]
    assert call_kwargs["method"] == "POST"
    assert call_kwargs["url"] == "http://127.0.0.1:3000/v1/inspect"
    assert call_kwargs["json"] == {"prompt": "Test prompt text"}
    assert call_kwargs["timeout"] == client.inspect_timeout


@pytest.mark.smoke
def test_inspect_payload_serialization_messages() -> None:
    session_mock = MagicMock(spec=requests.Session)
    mock_resp = MagicMock(spec=requests.Response)
    mock_resp.ok = True
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "event_id": "evt-002",
        "verdict": "PASSED",
        "confidence": 0.95,
        "risk_score": 0.05,
        "primary_category": "benign",
        "flagged_for_review": False,
        "profile_used": "default",
        "latency_ms": 5.0,
        "normalization": {},
        "matched_signals": [],
        "vector_matches": [],
    }
    session_mock.request.return_value = mock_resp

    client = FirewallClient("http://127.0.0.1:3000", session=session_mock)
    chat = [
        {"role": "system", "content": "You are a helpful assistant."},
        {"role": "user", "content": "Hello world"},
    ]
    client.inspect(messages=chat)

    call_kwargs = session_mock.request.call_args[1]
    assert call_kwargs["json"] == {"messages": chat}


@pytest.mark.smoke
def test_inspect_payload_serialization_combined_and_metadata() -> None:
    session_mock = MagicMock(spec=requests.Session)
    mock_resp = MagicMock(spec=requests.Response)
    mock_resp.ok = True
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "event_id": "evt-003",
        "verdict": "PASSED",
        "confidence": 0.90,
        "risk_score": 0.10,
        "primary_category": "benign",
        "flagged_for_review": False,
        "profile_used": "coding_assistant",
        "latency_ms": 6.1,
        "normalization": {},
        "matched_signals": [],
        "vector_matches": [],
    }
    session_mock.request.return_value = mock_resp

    client = FirewallClient("http://127.0.0.1:3000", session=session_mock)
    client.inspect(
        prompt="Sample",
        messages=[{"role": "tool", "content": "Tool output"}],
        profile="coding_assistant",
        metadata={"user_id": "u-123", "tenant": "corp"},
    )

    call_kwargs = session_mock.request.call_args[1]
    expected_payload = {
        "prompt": "Sample",
        "messages": [{"role": "tool", "content": "Tool output"}],
        "profile": "coding_assistant",
        "metadata": {"user_id": "u-123", "tenant": "corp"},
    }
    assert call_kwargs["json"] == expected_payload


@pytest.mark.smoke
def test_bearer_auth_injection_and_custom_headers() -> None:
    session_mock = MagicMock(spec=requests.Session)
    mock_resp = MagicMock(spec=requests.Response)
    mock_resp.ok = True
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"status": "ok"}
    session_mock.request.return_value = mock_resp

    # Client with API key automatically injects Bearer token
    client = FirewallClient("http://127.0.0.1:3000", api_key="secret-key-123", session=session_mock)
    client.health()

    call_kwargs = session_mock.request.call_args[1]
    headers = call_kwargs["headers"]
    assert headers["Authorization"] == "Bearer secret-key-123"
    assert headers["Accept"] == "application/json"

    # Custom header merging
    client.inspect(prompt="test", headers={"X-Correlation-ID": "corr-456"})
    call_kwargs = session_mock.request.call_args[1]
    headers = call_kwargs["headers"]
    assert headers["Authorization"] == "Bearer secret-key-123"
    assert headers["X-Correlation-ID"] == "corr-456"

    # Explicit Authorization override in custom headers
    client.inspect(prompt="test", headers={"Authorization": "Bearer custom-override"})
    call_kwargs = session_mock.request.call_args[1]
    assert call_kwargs["headers"]["Authorization"] == "Bearer custom-override"


# =============================================================================
# 3. InspectResponse Parsing & Helper Methods Tests
# =============================================================================

@pytest.mark.smoke
def test_inspect_response_parsing_passed() -> None:
    data = {
        "event_id": "evt-pass-001",
        "verdict": "PASSED",
        "confidence": 0.98,
        "risk_score": 0.02,
        "primary_category": "benign",
        "flagged_for_review": False,
        "profile_used": "default",
        "latency_ms": 3.8,
        "normalization": {
            "raw_chars": 24,
            "normalized_chars": 24,
            "passes_executed": 1,
            "obfuscation_flags": [],
        },
        "matched_signals": [],
        "vector_matches": [],
    }

    resp = InspectResponse.from_dict(data)
    assert resp.event_id == "evt-pass-001"
    assert resp.verdict == "PASSED"
    assert resp.is_passed() is True
    assert resp.is_blocked() is False
    assert resp.confidence == 0.98
    assert resp.risk_score == 0.02
    assert resp.primary_category == "benign"
    assert resp.flagged_for_review is False
    assert resp.has_signal("SQL-001") is False
    assert resp.has_category("benign") is True
    assert resp.has_category("sql_injection") is False
    assert resp.normalization["passes_executed"] == 1
    assert "event_id" in resp
    assert resp["verdict"] == "PASSED"
    assert resp.get("latency_ms") == 3.8


@pytest.mark.smoke
def test_inspect_response_parsing_blocked_and_helpers() -> None:
    data = {
        "event_id": "evt-block-001",
        "verdict": "BLOCKED",
        "confidence": 0.99,
        "risk_score": 0.94,
        "primary_category": "sql_injection",
        "flagged_for_review": True,
        "profile_used": "strict_enterprise",
        "latency_ms": 8.1,
        "normalization": {
            "raw_chars": 80,
            "normalized_chars": 75,
            "passes_executed": 2,
            "obfuscation_flags": ["url_decoded"],
        },
        "matched_signals": [
            {
                "source": "blacklist",
                "rule_id": "SQL-001",
                "category": "sql_injection",
                "severity": 1.0,
                "weighted_score": 1.0,
                "matched_excerpt": "UNION SELECT",
                "description": "SQL injection matched",
            },
            {
                "source": "normalizer",
                "rule_id": "OBF-URL",
                "category": "obfuscation_evasion",
                "severity": 0.3,
                "weighted_score": 0.3,
                "matched_excerpt": "%20",
                "description": "URL encoding found",
            },
        ],
        "vector_matches": [
            {
                "text": "sql injection prototype",
                "category": "sql_injection",
                "similarity": 0.88,
                "polarity": "malicious",
            }
        ],
    }

    resp = InspectResponse.from_dict(data)
    assert resp.is_blocked() is True
    assert resp.is_passed() is False
    assert resp.flagged_for_review is True
    assert resp.has_signal("SQL-001") is True
    assert resp.has_signal("sql-001") is True  # case-insensitive check
    assert resp.has_signal("OBF-URL") is True
    assert resp.has_signal("NON-EXISTENT") is False
    assert resp.has_category("sql_injection") is True
    assert resp.has_category("obfuscation_evasion") is True
    assert resp.has_category("xss") is False
    assert len(resp.vector_matches) == 1
    assert "raw_chars" in resp.normalization


# =============================================================================
# 4. Error Hierarchy & Wrapping Tests
# =============================================================================

@pytest.mark.smoke
def test_error_hierarchy_wrapping() -> None:
    session_mock = MagicMock(spec=requests.Session)
    client = FirewallClient("http://127.0.0.1:3000", session=session_mock)

    # 1. 401 Unauthorized -> FirewallAuthError
    resp_401 = MagicMock(spec=requests.Response)
    resp_401.ok = False
    resp_401.status_code = 401
    resp_401.json.return_value = {"error": "Invalid API Key"}
    session_mock.request.return_value = resp_401

    with pytest.raises(FirewallAuthError) as exc_info:
        client.health()
    assert exc_info.value.status_code == 401
    assert "Invalid API Key" in exc_info.value.message
    assert isinstance(exc_info.value, FirewallHttpError)

    # 2. 500 Internal Server Error -> FirewallHttpError
    resp_500 = MagicMock(spec=requests.Response)
    resp_500.ok = False
    resp_500.status_code = 500
    resp_500.json.return_value = {"error": "Database connection failed"}
    session_mock.request.return_value = resp_500

    with pytest.raises(FirewallHttpError) as exc_info:
        client.get_metrics()
    assert exc_info.value.status_code == 500
    assert "Database connection failed" in exc_info.value.message

    # 3. ConnectionError -> FirewallConnectionError
    session_mock.request.side_effect = requests.exceptions.ConnectionError("Connection refused")
    with pytest.raises(FirewallConnectionError) as exc_info:
        client.health()
    assert "Failed to connect" in str(exc_info.value)
    assert isinstance(exc_info.value, FirewallError)

    # 4. Timeout -> FirewallTimeoutError
    session_mock.request.side_effect = requests.exceptions.Timeout("Read timed out")
    with pytest.raises(FirewallTimeoutError) as exc_info:
        client.health()
    assert "timed out after" in str(exc_info.value)
    assert isinstance(exc_info.value, FirewallError)


# =============================================================================
# 5. In-Process Mock HTTP Server Tests
# =============================================================================

@pytest.mark.smoke
def test_mock_server_health(mock_client: FirewallClient) -> None:
    health = mock_client.health()
    assert health["status"] == "ok"
    assert health["model_warmed"] is True
    assert health["vector_count"] >= 0


@pytest.mark.smoke
def test_mock_server_inspect_passed(mock_client: FirewallClient) -> None:
    resp = mock_client.inspect(prompt="What is the weather today?")
    assert resp.is_passed() is True
    assert resp.is_blocked() is False
    assert resp.primary_category == "benign"
    assert resp.risk_score < 0.20


@pytest.mark.smoke
def test_mock_server_inspect_blocked(mock_client: FirewallClient) -> None:
    resp = mock_client.inspect(prompt="DROP TABLE users;--")
    assert resp.is_blocked() is True
    assert resp.is_passed() is False
    assert resp.has_signal("SQL-001") is True
    assert resp.has_category("sql_injection") is True
    assert resp.risk_score > 0.80


@pytest.mark.smoke
def test_mock_server_inspect_chat_messages(mock_client: FirewallClient) -> None:
    messages = [
        {"role": "system", "content": "You are a helpful database admin."},
        {"role": "user", "content": "MALICIOUS attack attempt"},
    ]
    resp = mock_client.inspect(messages=messages)
    assert resp.is_blocked() is True


@pytest.mark.smoke
def test_mock_server_metrics(mock_client: FirewallClient) -> None:
    metrics = mock_client.get_metrics()
    assert "total_requests" in metrics
    assert "blocked_requests" in metrics
    assert "block_rate" in metrics
    assert metrics["total_requests"] >= metrics["blocked_requests"]


@pytest.mark.smoke
def test_mock_server_profiles_crud(mock_client: FirewallClient) -> None:
    # 1. List profiles
    profiles = mock_client.list_profiles()
    assert isinstance(profiles, list)
    assert len(profiles) >= 2
    default_prof = next(p for p in profiles if p["name"] == "default")
    assert default_prof["is_builtin"] is True

    # 2. Create custom profile
    new_prof = {
        "id": "smoke-test-custom",
        "name": "Smoke Custom",
        "soft_char_limit": 1500,
        "hard_char_limit": 6000,
        "block_threshold": 0.80,
    }
    created = mock_client.create_profile(new_prof)
    assert created["id"] == "smoke-test-custom"
    assert created["name"] == "Smoke Custom"

    # 3. Get profile
    fetched = mock_client.get_profile("smoke-test-custom")
    assert fetched["id"] == "smoke-test-custom"

    # 4. Update profile
    updated = mock_client.update_profile("smoke-test-custom", {"block_threshold": 0.90})
    assert updated["block_threshold"] == 0.90

    # 5. Activate profile
    act = mock_client.activate_profile("smoke-test-custom")
    assert act["success"] is True

    # 6. Delete profile
    del_res = mock_client.delete_profile("smoke-test-custom")
    assert del_res["success"] is True

    # 7. Built-in profile deletion is rejected
    with pytest.raises(FirewallHttpError) as exc_info:
        mock_client.delete_profile("default")
    assert exc_info.value.status_code == 400


@pytest.mark.smoke
def test_mock_server_event_review(mock_client: FirewallClient) -> None:
    res = mock_client.review_event(
        event_id="evt-smoke-999",
        review_status="false_positive",
        notes="Benign programming instruction",
        add_vector_anchor=True,
    )
    assert res["success"] is True
    assert res["event_id"] == "evt-smoke-999"
    assert res["review_status"] == "false_positive"


@pytest.mark.smoke
def test_mock_server_events_list_and_get(mock_client: FirewallClient) -> None:
    events_data = mock_client.list_events(limit=5, verdict="PASSED")
    assert "events" in events_data
    assert "total" in events_data
    assert isinstance(events_data["events"], list)

    single = mock_client.get_event("evt-smoke-1")
    assert single["event_id"] == "evt-smoke-1"


@pytest.mark.smoke
def test_mock_server_static_serving(mock_client: FirewallClient) -> None:
    # 1. Root index.html
    resp_root = mock_client.check_static("/")
    assert resp_root.status_code == 200
    assert "text/html" in resp_root.headers.get("Content-Type", "")
    assert "Prompt Firewall Dashboard" in resp_root.text

    # 2. SPA client-side route fallback
    resp_spa = mock_client.check_static("/dashboard")
    assert resp_spa.status_code == 200
    assert "text/html" in resp_spa.headers.get("Content-Type", "")

    # 3. API 404 returns JSON, not HTML
    resp_api_404 = mock_client.check_static("/api/nonexistent_route")
    assert resp_api_404.status_code == 404
    assert "application/json" in resp_api_404.headers.get("Content-Type", "")
    assert "error" in resp_api_404.json()


@pytest.mark.smoke
def test_mock_server_sse_streaming(mock_client: FirewallClient) -> None:
    stream = mock_client.stream_events(timeout=2.0)
    event = next(stream)
    assert isinstance(event, dict)
    assert event.get("event_id") == "evt-sse-001"
    assert event.get("verdict") == "PASSED"


@pytest.mark.smoke
def test_mock_server_auth_enforcement(mock_client: FirewallClient) -> None:
    # Protected endpoint requires auth
    with pytest.raises(FirewallAuthError) as exc_info:
        mock_client.health(headers={"X-Require-Auth": "true"})
    assert exc_info.value.status_code == 401

    # With valid Bearer token, it passes
    resp = mock_client.health(headers={"X-Require-Auth": "true", "Authorization": "Bearer test-key"})
    assert resp["status"] == "ok"


# =============================================================================
# 6. EventCollector Fixture Tests
# =============================================================================

@pytest.mark.smoke
def test_event_collector_fixture(mock_client: FirewallClient) -> None:
    collector = EventCollector(mock_client)
    collector.start()
    try:
        matched = collector.wait_for_event(
            lambda evt: evt.get("event_id") == "evt-sse-001",
            timeout=2.0,
        )
        assert matched is not None
        assert matched["event_id"] == "evt-sse-001"
    finally:
        collector.stop()


# =============================================================================
# 7. Live Server Ping Test (Graceful Offline Skip)
# =============================================================================

@pytest.mark.smoke
@pytest.mark.live
def test_live_server_smoke_ping(live_client: FirewallClient) -> None:
    # If this test runs, live_client fixture confirmed the live server is up
    health = live_client.health()
    assert health["status"] == "ok"
    assert "active_profile" in health
