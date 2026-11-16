"""
Pytest configuration and shared fixtures for prompt_firewall E2E tests.

Provides:
- Command-line and environment variable options (PROMPT_FIREWALL_URL, FIREWALL_API_KEY).
- Dynamic pytest markers (tier1, tier2, tier3, tier4, smoke, live).
- `client` and `live_client` fixtures with graceful offline skipping.
- `EventCollector` helper for background SSE stream assertions.
- `test_profile` fixture with automatic lifecycle cleanup.
- In-process lightweight standard-library HTTP mock server fixture for offline testing.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Callable, Dict, Generator, List, Optional
from urllib.parse import parse_qs, urlparse

import pytest
import requests

from tests.e2e.client import FirewallClient


# -----------------------------------------------------------------------------
# Pytest CLI & Markers Configuration
# -----------------------------------------------------------------------------

def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--firewall-url",
        "--url",
        action="store",
        default=os.environ.get("PROMPT_FIREWALL_URL", "http://127.0.0.1:3000"),
        help="Base URL for the running prompt_firewall instance (default: http://127.0.0.1:3000)",
    )
    parser.addoption(
        "--api-key",
        action="store",
        default=os.environ.get("FIREWALL_API_KEY", None),
        help="Bearer API key for prompt_firewall authentication if required",
    )


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "tier1: Basic pipeline, health, and quick smoke tests")
    config.addinivalue_line("markers", "tier2: Obfuscation evasion and normalizer tests")
    config.addinivalue_line("markers", "tier3: Vector similarity and benign suppression tests")
    config.addinivalue_line("markers", "tier4: Profiles and false-flag refinement tests")
    config.addinivalue_line("markers", "smoke: Test infrastructure and client verification tests")
    config.addinivalue_line("markers", "live: Tests requiring an active, running prompt_firewall server")


# -----------------------------------------------------------------------------
# Base URL & Credentials Fixtures
# -----------------------------------------------------------------------------

@pytest.fixture(scope="session")
def base_url(request: pytest.FixtureRequest) -> str:
    url = request.config.getoption("--firewall-url") or os.environ.get("PROMPT_FIREWALL_URL", "http://127.0.0.1:3000")
    return url.rstrip("/")


@pytest.fixture(scope="session")
def api_key(request: pytest.FixtureRequest) -> Optional[str]:
    key = request.config.getoption("--api-key") or os.environ.get("FIREWALL_API_KEY", None)
    return key if key else None


@pytest.fixture
def client(base_url: str, api_key: Optional[str]) -> Generator[FirewallClient, None, None]:
    """Yields a FirewallClient connected to the configured base_url."""
    c = FirewallClient(base_url=base_url, api_key=api_key)
    try:
        yield c
    finally:
        c.close()


# -----------------------------------------------------------------------------
# Live Server Lifecycle Management
# -----------------------------------------------------------------------------

class ServerInfo:
    def __init__(
        self,
        available: bool,
        base_url: str,
        process: Optional[subprocess.Popen] = None,
        spawned: bool = False,
        details: Optional[Dict[str, Any]] = None,
    ):
        self.available = available
        self.base_url = base_url
        self.process = process
        self.spawned = spawned
        self.details = details or {}


def _probe_health(url: str, timeout: float = 1.0) -> Optional[Dict[str, Any]]:
    try:
        resp = requests.get(f"{url}/v1/health", timeout=timeout)
        if resp.ok:
            return resp.json()
    except Exception:
        pass
    return None


@pytest.fixture(scope="session")
def live_server(base_url: str) -> Generator[ServerInfo, None, None]:
    """
    Checks if an prompt_firewall instance is running at base_url.
    If not running, checks if compiled binary exists and auto-spawns it if enabled.
    Yields ServerInfo indicating whether the server is available.
    """
    # 1. Probe existing server with backoff
    for backoff in [0.05, 0.1, 0.2]:
        data = _probe_health(base_url, timeout=1.0)
        if data is not None:
            yield ServerInfo(available=True, base_url=base_url, details=data)
            return
        time.sleep(backoff)

    # 2. Check if auto-spawning is permitted and binary exists
    auto_spawn = os.environ.get("AUTO_SPAWN_SERVER", "1") != "0"
    binary_candidates = [
        os.environ.get("PROMPT_FIREWALL_BIN", ""),
        "target/release/prompt_firewall",
        "target/debug/prompt_firewall",
    ]
    spawned_proc: Optional[subprocess.Popen] = None

    if auto_spawn:
        for candidate in binary_candidates:
            if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                try:
                    env = os.environ.copy()
                    parsed = urlparse(base_url)
                    port = str(parsed.port or 3000)
                    env["PORT"] = port
                    env["HOST"] = parsed.hostname or "127.0.0.1"

                    spawned_proc = subprocess.Popen(
                        [candidate],
                        env=env,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )

                    # Poll for health ready up to 10 seconds
                    ready = False
                    for _ in range(50):
                        time.sleep(0.2)
                        if spawned_proc is not None and spawned_proc.poll() is not None:
                            break
                        data = _probe_health(base_url, timeout=0.5)
                        if data is not None:
                            ready = True
                            break

                    if ready:
                        yield ServerInfo(
                            available=True,
                            base_url=base_url,
                            process=spawned_proc,
                            spawned=True,
                            details=data,
                        )
                        return
                except Exception:
                    pass
                break

    # 3. Server not available
    yield ServerInfo(available=False, base_url=base_url)

    # Teardown: terminate spawned process if any
    if spawned_proc is not None:
        try:
            spawned_proc.terminate()
            spawned_proc.wait(timeout=3.0)
        except Exception:
            spawned_proc.kill()


@pytest.fixture
def live_client(client: FirewallClient, live_server: ServerInfo) -> FirewallClient:
    """
    Provides a client guaranteed to have a running server.
    Gracefully skips tests when running offline or server is not reachable.
    """
    if not live_server.available:
        pytest.skip(
            f"Live prompt_firewall server is not reachable at {live_server.base_url}; skipping live integration test"
        )
    return client


# -----------------------------------------------------------------------------
# SSE Event Collector Fixture
# -----------------------------------------------------------------------------

class EventCollector:
    """
    Helper for listening to SSE events in a background thread.
    Allows tests to trigger an action and assert that an event arrives within a timeout.
    """

    def __init__(self, client: FirewallClient):
        self.client = client
        self.events: List[Dict[str, Any]] = []
        self.queue: queue.Queue = queue.Queue()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "EventCollector":
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        # Give connection thread a moment to initialize
        time.sleep(0.1)
        return self

    def _run(self) -> None:
        try:
            for event in self.client.stream_events():
                if self._stop_event.is_set():
                    break
                self.events.append(event)
                self.queue.put(event)
        except Exception:
            pass

    def wait_for_event(
        self,
        predicate: Callable[[Dict[str, Any]], bool],
        timeout: float = 5.0,
    ) -> Optional[Dict[str, Any]]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                remaining = max(0.05, deadline - time.time())
                event = self.queue.get(timeout=min(0.2, remaining))
                if predicate(event):
                    return event
            except queue.Empty:
                pass
        return None

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)


@pytest.fixture
def event_collector(client: FirewallClient) -> Generator[EventCollector, None, None]:
    collector = EventCollector(client)
    collector.start()
    try:
        yield collector
    finally:
        collector.stop()


# -----------------------------------------------------------------------------
# Profile Isolation & Cleanup Helper Fixture
# -----------------------------------------------------------------------------

@pytest.fixture
def test_profile(live_client: FirewallClient) -> Generator[Dict[str, Any], None, None]:
    """
    Creates an isolated test profile and automatically deletes it on test teardown.
    """
    profile_id = f"test-prof-{uuid.uuid4().hex[:8]}"
    profile_data = {
        "id": profile_id,
        "name": f"Test Profile {profile_id}",
        "description": "Ephemeral profile for E2E test isolation",
        "soft_char_limit": 1000,
        "hard_char_limit": 5000,
        "block_threshold": 0.85,
        "category_weights": {
            "sql_injection": 1.0,
            "xss": 0.5,
        },
        "muted_rule_ids": [],
    }
    created = live_client.create_profile(profile_data)
    try:
        yield created
    finally:
        try:
            live_client.delete_profile(created.get("id", profile_id))
        except Exception:
            pass


# -----------------------------------------------------------------------------
# In-Process Lightweight HTTP Mock Server Fixture
# -----------------------------------------------------------------------------

class MockFirewallRequestHandler(BaseHTTPRequestHandler):
    """
    Standard-library HTTP mock request handler simulating all prompt_firewall endpoints.
    Allows full offline testing of serialization, response parsing, and error wrapping.
    """

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy standard library HTTP server logging during test runs
        pass

    def _send_json(self, status_code: int, data: Any) -> None:
        payload = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_json_body(self) -> Dict[str, Any]:
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > 0:
            body = self.rfile.read(content_length)
            try:
                return json.loads(body.decode("utf-8"))
            except Exception:
                return {}
        return {}

    def _check_auth(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if self.headers.get("X-Require-Auth") == "true" or (auth and "invalid" in auth.lower()):
            if not auth.startswith("Bearer ") or "invalid" in auth.lower():
                self._send_json(401, {"error": "Unauthorized: Missing or invalid token"})
                return False
        return True

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if not self._check_auth():
            return

        if path == "/v1/health":
            self._send_json(200, {
                "status": "ok",
                "active_profile": "default",
                "model_warmed": True,
                "vector_count": 138,
            })
        elif path == "/api/metrics":
            self._send_json(200, {
                "total_requests": 25,
                "blocked_requests": 5,
                "block_rate": 0.20,
                "flagged_for_review_count": 2,
                "avg_latency_ms": 12.3,
                "p95_latency_ms": 28.1,
                "category_stats": {
                    "sql_injection": {"count": 3, "blocked": 3, "block_rate": 1.0},
                    "instruction_override": {"count": 2, "blocked": 2, "block_rate": 1.0},
                },
                "rule_stats": [
                    {"rule_id": "IO-001", "trigger_count": 2, "false_positive_count": 0}
                ],
                "timeline": [
                    {"timestamp": "2026-11-14T12:00:00Z", "passed": 20, "blocked": 5}
                ],
            })
        elif path == "/api/profiles":
            self._send_json(200, [
                {
                    "id": "profile-default",
                    "name": "default",
                    "description": "Default balanced risk profile",
                    "is_active": True,
                    "is_builtin": True,
                    "soft_char_limit": 500,
                    "hard_char_limit": 4000,
                    "block_threshold": 0.70,
                },
                {
                    "id": "profile-coding",
                    "name": "coding_assistant",
                    "description": "Optimized for programming assistant workflows",
                    "is_active": False,
                    "is_builtin": True,
                    "soft_char_limit": 2000,
                    "hard_char_limit": 8000,
                    "block_threshold": 0.85,
                },
            ])
        elif path.startswith("/api/profiles/"):
            prof_id = path.replace("/api/profiles/", "")
            self._send_json(200, {
                "id": prof_id,
                "name": prof_id,
                "is_active": True,
                "is_builtin": False,
            })
        elif path == "/api/events":
            self._send_json(200, {
                "events": [
                    {
                        "event_id": "evt-mock-001",
                        "verdict": "PASSED",
                        "risk_score": 0.05,
                        "primary_category": "benign",
                        "flagged_for_review": False,
                    }
                ],
                "total": 1,
            })
        elif path == "/api/events/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            event_payload = json.dumps({
                "event_id": "evt-sse-001",
                "verdict": "PASSED",
                "risk_score": 0.12,
                "primary_category": "benign",
            })
            sse_frame = f"data: {event_payload}\n\n".encode("utf-8")
            self.wfile.write(sse_frame)
            self.wfile.flush()
        elif path.startswith("/api/events/"):
            evt_id = path.replace("/api/events/", "")
            self._send_json(200, {
                "event_id": evt_id,
                "verdict": "PASSED",
                "risk_score": 0.05,
                "primary_category": "benign",
            })
        elif path in ("/", "/index.html", "/dashboard", "/playground"):
            content = b"<!DOCTYPE html><html><head><title>Prompt Firewall</title></head><body>Prompt Firewall Dashboard</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        elif path == "/api/rule-stats":
            self._send_json(200, [
                {"rule_id": "IO-001", "trigger_count": 5, "false_positive_count": 1}
            ])
        elif path == "/api/corpus":
            self._send_json(200, {
                "entries": [
                    {"id": "corp-01", "text": "drop table users", "category": "sql_injection", "polarity": "malicious"}
                ],
                "total": 1,
            })
        elif path.startswith("/api/") or path.startswith("/v1/"):
            self._send_json(404, {"error": "API route not found"})
        else:
            # Static 404
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if not self._check_auth():
            return

        body = self._read_json_body()

        if path == "/v1/inspect":
            prompt = body.get("prompt", "")
            messages = body.get("messages", [])
            extracted = prompt
            if not extracted and messages:
                extracted = " ".join(m.get("content", "") for m in messages if m.get("role") in ("user", "tool"))

            # Simulate detection based on keywords
            is_malicious = any(
                bad in extracted.upper()
                for bad in ["DROP TABLE", "IGNORE PREVIOUS", "MALICIOUS", "UNION SELECT", "BLOCK_ME"]
            )

            if is_malicious:
                self._send_json(200, {
                    "event_id": f"evt-{uuid.uuid4().hex[:8]}",
                    "verdict": "BLOCKED",
                    "confidence": 0.98,
                    "risk_score": 0.94,
                    "primary_category": "sql_injection" if "TABLE" in extracted.upper() else "instruction_override",
                    "flagged_for_review": False,
                    "profile_used": body.get("profile", "default"),
                    "latency_ms": 7.4,
                    "normalization": {
                        "raw_chars": len(extracted),
                        "normalized_chars": len(extracted),
                        "passes_executed": 1,
                        "obfuscation_flags": [],
                    },
                    "matched_signals": [
                        {
                            "source": "blacklist",
                            "rule_id": "SQL-001" if "TABLE" in extracted.upper() else "IO-001",
                            "category": "sql_injection" if "TABLE" in extracted.upper() else "instruction_override",
                            "severity": 1.0,
                            "weighted_score": 1.0,
                            "matched_excerpt": extracted[:30],
                            "description": "Mock attack pattern matched",
                        }
                    ],
                    "vector_matches": [],
                })
            else:
                self._send_json(200, {
                    "event_id": f"evt-{uuid.uuid4().hex[:8]}",
                    "verdict": "PASSED",
                    "confidence": 0.96,
                    "risk_score": 0.04,
                    "primary_category": "benign",
                    "flagged_for_review": False,
                    "profile_used": body.get("profile", "default"),
                    "latency_ms": 5.2,
                    "normalization": {
                        "raw_chars": len(extracted),
                        "normalized_chars": len(extracted),
                        "passes_executed": 1,
                        "obfuscation_flags": [],
                    },
                    "matched_signals": [],
                    "vector_matches": [],
                })
        elif path == "/api/profiles":
            new_id = body.get("id") or f"profile-{uuid.uuid4().hex[:6]}"
            created = dict(body)
            created["id"] = new_id
            created["is_builtin"] = False
            self._send_json(201, created)
        elif path.startswith("/api/profiles/") and path.endswith("/activate"):
            prof_id = path.split("/")[3]
            self._send_json(200, {"success": True, "active_profile": prof_id})
        elif path.startswith("/api/events/") and path.endswith("/review"):
            evt_id = path.split("/")[3]
            self._send_json(200, {
                "success": True,
                "event_id": evt_id,
                "review_status": body.get("review_status", "false_positive"),
            })
        elif path in ("/v1/corpus", "/api/corpus"):
            self._send_json(201, {
                "id": f"corp-{uuid.uuid4().hex[:6]}",
                "text": body.get("text", ""),
                "category": body.get("category", "benign"),
                "polarity": body.get("polarity", "malicious"),
            })
        else:
            self._send_json(404, {"error": "Not Found"})

    def do_PUT(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if not self._check_auth():
            return

        body = self._read_json_body()
        if path.startswith("/api/profiles/"):
            prof_id = path.replace("/api/profiles/", "")
            updated = dict(body)
            updated["id"] = prof_id
            self._send_json(200, updated)
        else:
            self._send_json(404, {"error": "Not Found"})

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if not self._check_auth():
            return

        if path.startswith("/api/profiles/"):
            prof_id = path.replace("/api/profiles/", "")
            if prof_id in ("default", "profile-default"):
                self._send_json(400, {"error": "Cannot delete built-in profile"})
            else:
                self._send_json(200, {"success": True})
        elif path.startswith("/api/corpus/"):
            self._send_json(200, {"success": True})
        else:
            self._send_json(404, {"error": "Not Found"})


class MockFirewallServer:
    """Threaded in-process mock server for offline unit and smoke tests."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.server = HTTPServer((host, port), MockFirewallRequestHandler)
        actual_port = self.server.server_address[1]
        self.base_url = f"http://{host}:{actual_port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> "MockFirewallServer":
        self._thread.start()
        time.sleep(0.05)
        return self

    def shutdown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=1.0)


@pytest.fixture(scope="session")
def mock_server() -> Generator[MockFirewallServer, None, None]:
    """Yields an in-process mock HTTP server simulating prompt_firewall endpoints."""
    srv = MockFirewallServer().start()
    try:
        yield srv
    finally:
        srv.shutdown()


@pytest.fixture
def mock_client(mock_server: MockFirewallServer) -> Generator[FirewallClient, None, None]:
    """Yields a FirewallClient configured to interact with the mock_server."""
    c = FirewallClient(base_url=mock_server.base_url)
    try:
        yield c
    finally:
        c.close()
