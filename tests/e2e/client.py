"""
FirewallClient - Opaque-box HTTP & SSE client for prompt_firewall.

Provides full coverage for public REST endpoints, Server-Sent Events (SSE) streaming,
and static file serving with structured responses and an expressive error hierarchy.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Generator, List, Optional, Union
import requests

try:
    import sseclient  # provided by package sseclient-py
except ImportError:
    sseclient = None

_JSON_DECODE_ERRORS = (
    json.JSONDecodeError,
    getattr(requests.exceptions, "JSONDecodeError", json.JSONDecodeError),
)


# -----------------------------------------------------------------------------
# Exception Hierarchy
# -----------------------------------------------------------------------------

class FirewallError(Exception):
    """Base exception for all Firewall client errors."""
    pass


class FirewallConnectionError(FirewallError):
    """Raised when the client cannot connect to the firewall server."""
    pass


class FirewallTimeoutError(FirewallError):
    """Raised when a request to the firewall server times out."""
    pass


class FirewallValidationError(FirewallError):
    """Raised when client-side parameter validation fails."""
    pass


class FirewallHttpError(FirewallError):
    """Raised when the server returns an HTTP 4xx or 5xx status code."""

    def __init__(
        self,
        status_code: int,
        message: str,
        response: Optional[requests.Response] = None,
        body: Any = None,
    ):
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code
        self.message = message
        self.response = response
        self.body = body


class FirewallAuthError(FirewallHttpError):
    """Raised on HTTP 401 Unauthorized or HTTP 403 Forbidden responses."""
    pass


# -----------------------------------------------------------------------------
# Data Models / Response Wrappers
# -----------------------------------------------------------------------------

class InspectResponse:
    """
    Structured response wrapper for POST /v1/inspect.

    Provides typed properties and convenience methods for assertions.
    """

    def __init__(self, raw: Dict[str, Any]):
        self.raw: Dict[str, Any] = raw or {}
        self.event_id: str = str(self.raw.get("event_id") or "")
        self.verdict: str = str(self.raw.get("verdict") or "PASSED").upper()
        self.confidence: float = float(self.raw.get("confidence") or 0.0)
        self.risk_score: float = float(self.raw.get("risk_score") or 0.0)
        self.primary_category: str = str(self.raw.get("primary_category") or "benign")
        self.flagged_for_review: bool = bool(self.raw.get("flagged_for_review") or False)
        self.profile_used: str = str(self.raw.get("profile_used") or "default")
        self.latency_ms: float = float(self.raw.get("latency_ms") or 0.0)
        self.normalization: Dict[str, Any] = self.raw.get("normalization") or {}
        self.matched_signals: List[Dict[str, Any]] = self.raw.get("matched_signals") or []
        self.vector_matches: List[Dict[str, Any]] = self.raw.get("vector_matches") or []

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "InspectResponse":
        return cls(data)

    def is_blocked(self) -> bool:
        """Returns True if the inspection verdict is BLOCKED."""
        return self.verdict == "BLOCKED"

    def is_passed(self) -> bool:
        """Returns True if the inspection verdict is PASSED."""
        return self.verdict == "PASSED"

    def has_signal(self, rule_id: str) -> bool:
        """
        Returns True if any signal in matched_signals has the given rule_id.
        Matches exact rule_id or case-insensitive comparison.
        """
        target = rule_id.lower()
        for signal in self.matched_signals:
            curr_id = str(signal.get("rule_id", "")).lower()
            if curr_id == target:
                return True
        return False

    def has_category(self, cat: str) -> bool:
        """
        Returns True if primary_category matches cat, or if any matched_signals
        has the specified threat category.
        """
        target = cat.lower()
        if self.primary_category.lower() == target:
            return True
        for signal in self.matched_signals:
            if str(signal.get("category", "")).lower() == target:
                return True
        return False

    def get(self, key: str, default: Any = None) -> Any:
        return self.raw.get(key, default)

    def __getitem__(self, key: str) -> Any:
        return self.raw[key]

    def __contains__(self, key: str) -> bool:
        return key in self.raw

    def __repr__(self) -> str:
        return (
            f"<InspectResponse event_id={self.event_id!r} verdict={self.verdict!r} "
            f"risk_score={self.risk_score} signals_count={len(self.matched_signals)}>"
        )


# -----------------------------------------------------------------------------
# FirewallClient
# -----------------------------------------------------------------------------

class FirewallClient:
    """
    Opaque-box HTTP/SSE client for interacting with prompt_firewall.

    Handles connection pooling, authentication header injection, timeout defaults,
    error mapping, and SSE event streaming.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:3000",
        api_key: Optional[str] = None,
        default_timeout: float = 5.0,
        inspect_timeout: float = 2.0,
        session: Optional[requests.Session] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.default_timeout = default_timeout
        self.inspect_timeout = inspect_timeout
        self._owned_session = session is None
        self.session = session if session is not None else requests.Session()

    def __enter__(self) -> "FirewallClient":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def close(self) -> None:
        """Closes the underlying requests session if owned by this client."""
        if self._owned_session and self.session is not None:
            self.session.close()

    # -------------------------------------------------------------------------
    # Internal Request Helpers
    # -------------------------------------------------------------------------

    def _build_headers(self, custom_headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Accept": "application/json",
        }
        if self.api_key and "Authorization" not in (custom_headers or {}):
            headers["Authorization"] = f"Bearer {self.api_key}"
        if custom_headers:
            headers.update(custom_headers)
        return headers

    def _request(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
        raise_for_status: bool = True,
        **kwargs,
    ) -> requests.Response:
        url = f"{self.base_url}{path if path.startswith('/') else '/' + path}"
        req_headers = self._build_headers(headers)
        req_timeout = timeout if timeout is not None else self.default_timeout

        try:
            resp = self.session.request(
                method=method,
                url=url,
                headers=req_headers,
                timeout=req_timeout,
                **kwargs,
            )
        except requests.exceptions.Timeout as e:
            raise FirewallTimeoutError(f"Request to {url} timed out after {req_timeout}s: {e}") from e
        except requests.exceptions.ConnectionError as e:
            raise FirewallConnectionError(f"Failed to connect to {url}: {e}") from e
        except requests.exceptions.RequestException as e:
            raise FirewallError(f"Request to {url} failed: {e}") from e

        orig_json = resp.json

        def _safe_json(*args, **kwargs):
            try:
                return orig_json(*args, **kwargs)
            except _JSON_DECODE_ERRORS as e:
                raise FirewallError(
                    f"Malformed JSON response from {url} (HTTP {resp.status_code}): {e}"
                ) from e

        resp.json = _safe_json

        if raise_for_status and not resp.ok:
            self._handle_error_response(resp)

        return resp

    def _handle_error_response(self, resp: requests.Response) -> None:
        try:
            body = resp.json()
            message = body.get("error", resp.text)
        except Exception:
            body = resp.text
            message = resp.text or resp.reason

        if resp.status_code in (401, 403):
            raise FirewallAuthError(
                status_code=resp.status_code,
                message=str(message),
                response=resp,
                body=body,
            )
        raise FirewallHttpError(
            status_code=resp.status_code,
            message=str(message),
            response=resp,
            body=body,
        )

    # -------------------------------------------------------------------------
    # Public Endpoints
    # -------------------------------------------------------------------------

    def health(
        self,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls GET /v1/health.
        Returns system readiness and model status.
        """
        resp = self._request("GET", "/v1/health", headers=headers, timeout=timeout)
        return resp.json()

    def inspect(
        self,
        prompt: Optional[str] = None,
        messages: Optional[List[Dict[str, str]]] = None,
        profile: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> InspectResponse:
        """
        Calls POST /v1/inspect.
        Evaluates prompt and/or chat messages against firewall pipeline.
        Default timeout is inspect_timeout (2.0s).
        """
        if prompt is None and messages is None:
            raise FirewallValidationError(
                "Either 'prompt' or 'messages' must be provided to inspect()"
            )

        payload: Dict[str, Any] = {}
        if prompt is not None:
            payload["prompt"] = prompt
        if messages is not None:
            payload["messages"] = messages
        if profile is not None:
            payload["profile"] = profile
        if metadata is not None:
            payload["metadata"] = metadata

        req_timeout = timeout if timeout is not None else self.inspect_timeout
        resp = self._request("POST", "/v1/inspect", json=payload, headers=headers, timeout=req_timeout)
        return InspectResponse.from_dict(resp.json())

    def inspect_raw(
        self,
        payload: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> requests.Response:
        """
        Direct raw call to POST /v1/inspect without input validation or automatic
        exception raising on 4xx/5xx status codes.
        Useful for negative testing (invalid payloads, malformed JSON, etc.).
        """
        req_timeout = timeout if timeout is not None else self.inspect_timeout
        return self._request(
            "POST",
            "/v1/inspect",
            json=payload if payload is not None else {},
            headers=headers,
            timeout=req_timeout,
            raise_for_status=False,
        )

    def get_metrics(
        self,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls GET /api/metrics.
        Returns aggregated firewall metrics, category distributions, and rule stats.
        """
        resp = self._request("GET", "/api/metrics", headers=headers, timeout=timeout)
        return resp.json()

    def list_profiles(
        self,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """
        Calls GET /api/profiles.
        Returns list of all risk profiles.
        """
        resp = self._request("GET", "/api/profiles", headers=headers, timeout=timeout)
        return resp.json()

    def get_profile(
        self,
        id_or_name: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls GET /api/profiles/:id.
        Retrieves a profile by its ID or name.
        """
        resp = self._request("GET", f"/api/profiles/{id_or_name}", headers=headers, timeout=timeout)
        return resp.json()

    def create_profile(
        self,
        profile_data: Dict[str, Any],
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls POST /api/profiles.
        Creates a new risk profile.
        """
        resp = self._request("POST", "/api/profiles", json=profile_data, headers=headers, timeout=timeout)
        return resp.json()

    def update_profile(
        self,
        profile_id: str,
        profile_data: Dict[str, Any],
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls PUT /api/profiles/:id.
        Updates configuration of an existing risk profile.
        """
        resp = self._request("PUT", f"/api/profiles/{profile_id}", json=profile_data, headers=headers, timeout=timeout)
        return resp.json()

    def activate_profile(
        self,
        profile_id: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls POST /api/profiles/:id/activate.
        Sets the specified profile as active default.
        """
        resp = self._request("POST", f"/api/profiles/{profile_id}/activate", headers=headers, timeout=timeout)
        return resp.json()

    def delete_profile(
        self,
        profile_id: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls DELETE /api/profiles/:id.
        Deletes a custom risk profile (built-in profiles cannot be deleted).
        """
        resp = self._request("DELETE", f"/api/profiles/{profile_id}", headers=headers, timeout=timeout)
        return resp.json()

    def review_event(
        self,
        event_id: str,
        review_status: str,
        notes: Optional[str] = None,
        mute_rule_id: Optional[str] = None,
        add_vector_anchor: bool = False,
        adjust_category_weight: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls POST /api/events/:id/review.
        Marks event as 'false_positive' or 'confirmed_threat', optionally adding
        a benign vector anchor or muting rules.
        """
        payload: Dict[str, Any] = {
            "review_status": review_status,
        }
        if notes is not None:
            payload["notes"] = notes
            payload["review_notes"] = notes
        if mute_rule_id is not None:
            payload["mute_rule_id"] = mute_rule_id
        if add_vector_anchor:
            payload["add_vector_anchor"] = True
            payload["add_to_corpus"] = True
        if adjust_category_weight is not None:
            payload["adjust_category_weight"] = adjust_category_weight

        resp = self._request("POST", f"/api/events/{event_id}/review", json=payload, headers=headers, timeout=timeout)
        return resp.json()

    def list_events(
        self,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
        verdict: Optional[str] = None,
        category: Optional[str] = None,
        flagged: Optional[bool] = None,
        search: Optional[str] = None,
        review_status: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls GET /api/events with optional query filters.
        """
        params: Dict[str, Any] = {}
        if limit is not None:
            params["limit"] = limit
        if offset is not None:
            params["offset"] = offset
        if verdict is not None:
            params["verdict"] = verdict
        if category is not None:
            params["category"] = category
        if flagged is not None:
            params["flagged"] = str(flagged).lower()
        if search is not None:
            params["search"] = search
        if review_status is not None:
            params["review_status"] = review_status

        resp = self._request("GET", "/api/events", params=params, headers=headers, timeout=timeout)
        return resp.json()

    def get_event(
        self,
        event_id: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls GET /api/events/:id.
        Retrieves details for a single security event.
        """
        resp = self._request("GET", f"/api/events/{event_id}", headers=headers, timeout=timeout)
        return resp.json()

    def stream_events(
        self,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Generator[Dict[str, Any], None, None]:
        """
        Subscribes to GET /api/events/stream and yields parsed event dictionaries.
        Uses sseclient-py if available, with a resilient fallback parser.
        """
        extra_headers = {"Accept": "text/event-stream"}
        if headers:
            extra_headers.update(headers)
        req_headers = self._build_headers(extra_headers)
        url = f"{self.base_url}/api/events/stream"

        try:
            resp = self.session.get(url, headers=req_headers, stream=True, timeout=timeout)
        except requests.exceptions.Timeout as e:
            raise FirewallTimeoutError(f"SSE stream connection timed out: {e}") from e
        except requests.exceptions.ConnectionError as e:
            raise FirewallConnectionError(f"Failed to connect to SSE stream: {e}") from e
        except requests.exceptions.RequestException as e:
            raise FirewallError(f"SSE stream request failed: {e}") from e

        if not resp.ok:
            self._handle_error_response(resp)

        if sseclient is not None:
            client = sseclient.SSEClient(resp)
            for event in client.events():
                if not event.data or event.data.strip() == "":
                    continue
                try:
                    yield json.loads(event.data)
                except json.JSONDecodeError:
                    yield {"raw": event.data}
        else:
            # Fallback line-by-line SSE parser
            buffer: List[str] = []
            for raw_line in resp.iter_lines(decode_unicode=True):
                if raw_line is None:
                    continue
                line = raw_line.strip()
                if not line:
                    if buffer:
                        full_data = "\n".join(buffer)
                        buffer = []
                        try:
                            yield json.loads(full_data)
                        except json.JSONDecodeError:
                            yield {"raw": full_data}
                    continue
                if line.startswith("data:"):
                    buffer.append(line[len("data:"):].strip())
            if buffer:
                full_data = "\n".join(buffer)
                try:
                    yield json.loads(full_data)
                except json.JSONDecodeError:
                    yield {"raw": full_data}

    def check_static(
        self,
        path: str = "/",
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> requests.Response:
        """
        Calls GET {path} to test static asset serving and SPA fallback.
        Returns the raw requests.Response without raising exceptions on 4xx/5xx.
        """
        req_headers = {"Accept": "*/*"}
        if headers:
            req_headers.update(headers)
        return self._request(
            "GET",
            path,
            headers=req_headers,
            timeout=timeout,
            raise_for_status=False,
        )

    # Alias for convenience
    get_static = check_static

    def get_rule_stats(
        self,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """
        Calls GET /api/rule-stats.
        Returns blacklist rule trigger counts and false-positive statistics.
        """
        resp = self._request("GET", "/api/rule-stats", headers=headers, timeout=timeout)
        return resp.json()

    def get_corpus(
        self,
        polarity: Optional[str] = None,
        category: Optional[str] = None,
        search: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls GET /api/corpus.
        Lists attack prototypes and benign anchor vectors.
        """
        params: Dict[str, Any] = {}
        if polarity is not None:
            params["polarity"] = polarity
        if category is not None:
            params["category"] = category
        if search is not None:
            params["search"] = search
        resp = self._request("GET", "/api/corpus", params=params, headers=headers, timeout=timeout)
        return resp.json()

    def add_corpus_entry(
        self,
        text: str,
        category: str,
        polarity: str = "malicious",
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls POST /v1/corpus or POST /api/corpus.
        Adds a new vector prototype or anchor to the corpus.
        """
        payload = {"text": text, "category": category, "polarity": polarity}
        # Try /v1/corpus first, fallback to /api/corpus if needed
        try:
            resp = self._request("POST", "/v1/corpus", json=payload, headers=headers, timeout=timeout)
        except FirewallHttpError as e:
            if e.status_code == 404:
                resp = self._request("POST", "/api/corpus", json=payload, headers=headers, timeout=timeout)
            else:
                raise
        return resp.json()

    def delete_corpus_entry(
        self,
        entry_id: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Calls DELETE /api/corpus/:id.
        Removes an entry from the vector corpus.
        """
        resp = self._request("DELETE", f"/api/corpus/{entry_id}", headers=headers, timeout=timeout)
        return resp.json()
