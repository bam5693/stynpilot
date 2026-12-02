"""Bounded, credential-free request diagnostics for the MCP listener.

Observe only ASGI messages the existing application already reads or sends.
Do not change routing, authentication, body consumption or response semantics.
"""
from __future__ import annotations

import contextvars
import json
import logging
import threading
import time
import uuid

_LOG = logging.getLogger("stynpilot.mcp.diagnostics")
_CURRENT = contextvars.ContextVar("stynpilot_mcp_diagnostic", default=None)
_MAX_BODY = 8192
_MAX_CAPTURE = 16
_METHODS = frozenset({"GET", "POST", "DELETE", "HEAD", "OPTIONS", "PUT", "PATCH"})
_RPC_METHODS = frozenset({"initialize", "notifications/initialized", "tools/list", "tools/call", "ping",
                          "resources/list", "resources/read", "prompts/list", "prompts/get",
                          # Dev62: name the rest too, so an unexplained HTTP 400 shows what the client sent.
                          "notifications/cancelled", "notifications/progress", "notifications/roots/list_changed",
                          "logging/setLevel", "completion/complete", "resources/templates/list",
                          "resources/subscribe", "resources/unsubscribe"})
_REASONS = frozenset({"malformed", "unknown_key", "expired", "not_yet_valid", "bad_issuer", "bad_audience",
                      "bad_signature", "missing_claim", "bad_subject", "scope_missing", "client_invalid", "revoked",
                      "revocation_unreadable", "keys_stale", "invalid"})


_ERROR_CLASSES = ("Bad Request: Missing session ID", "Bad Request: Unsupported protocol version", "Bad Request",
                  "Not Found", "Validation error", "Parse error", "Not Acceptable", "Unsupported Media Type",
                  "Method Not Allowed")


def _error_class(body):
    """A refused request's JSON-RPC error, as a fixed category: never the message text a client could influence."""
    try:
        error = json.loads(bytes(body)).get("error") or {}
        message, code = error.get("message"), error.get("code")
    except (ValueError, UnicodeError, AttributeError, RecursionError):
        return "unparsed", 0
    kind = next((name for name in _ERROR_CLASSES if isinstance(message, str) and message.startswith(name)), "other")
    return kind.replace(" ", "_").replace(":", "").lower(), code if type(code) is int else 0


def _protocol(headers):
    import re
    for key, value in headers:
        if key.lower() == b"mcp-protocol-version":
            text = value.decode("latin-1")[:20]
            return text if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text) else "nonstandard"
    return "absent"


def _bucket(seconds):
    """Coarse time buckets: enough to see token lifetimes and refresh timing, never an exact timestamp."""
    if seconds is None:
        return "unknown"
    for limit, name in ((0, "past"), (300, "lt5m"), (3600, "lt1h"), (6 * 3600, "lt6h"), (86400, "lt24h")):
        if seconds < limit:
            return name
    return "ge24h"


def configure_journal_logging():
    """Give the owner service a dedicated stderr sink even without root log handlers."""
    if not _LOG.handlers:
        _LOG.addHandler(logging.StreamHandler())
    _LOG.setLevel(logging.INFO)
    _LOG.propagate = False


def record_auth(outcome, scopes=(), reason=None, lifetime=None):
    """Record a categorical outcome from the existing verifier, never a token or identity.

    Dev62: ``reason`` says which check refused a token (expired, unknown_key, revoked ...); ``lifetime`` is
    (issued_at, expires_at) of an accepted token, logged only as coarse buckets (age, time left)."""
    state = _CURRENT.get()
    if state is None:
        return
    state["auth"] = outcome if outcome in ("accepted", "rejected", "error") else "unknown"
    state["grant"] = ("propose" if "workspace.propose" in scopes else "read_only") if outcome == "accepted" else "none"
    if outcome == "rejected":
        state["reason"] = reason if reason in _REASONS else "invalid"
    if outcome == "accepted" and lifetime:
        issued, expires = lifetime
        now = time.time()
        state["token_age"] = _bucket(now - issued) if type(issued) is int else "unknown"
        state["token_left"] = _bucket(expires - now) if type(expires) is int else "unknown"


def _rpc_kind(raw):
    try:
        obj = json.loads(raw)
        if isinstance(obj, list):
            return "batch"
        method = obj.get("method") if isinstance(obj, dict) else None
        return method if isinstance(method, str) and method in _RPC_METHODS else "other"
    except (ValueError, UnicodeError, RecursionError):
        return "invalid"


def _emit(message, *args):
    # A failing logging sink must not change authentication or request handling.
    try:
        _LOG.info(message, *args)
    except Exception:
        pass


class RequestDiagnostics:
    """Outer ASGI observer; logs start, response and finish with a server-generated ID."""

    def __init__(self, app, *, resource_path="/mcp", metadata_path="/.well-known/oauth-protected-resource/mcp"):
        self.app = app
        self.resource_path, self.metadata_path = resource_path, metadata_path
        self._lock = threading.Lock()
        self._credits = 60.0
        self._last = time.monotonic()
        self._suppressed = 0
        self._capture = threading.BoundedSemaphore(_MAX_CAPTURE)

    def _admit(self):
        # Bound log volume independently of the HTTP server; never throttle requests.
        with self._lock:
            now = time.monotonic()
            self._credits = min(60.0, self._credits + max(0, now - self._last) * 2)
            self._last = now
            if self._credits < 1:
                self._suppressed = min(self._suppressed + 1, 1000000000)
                return False, 0
            self._credits -= 1
            suppressed, self._suppressed = self._suppressed, 0
            return True, suppressed

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        admitted, suppressed = self._admit()
        if not admitted:
            # Mask any inherited diagnostic context even when skipping this request.
            marker = _CURRENT.set(None)
            try:
                return await self.app(scope, receive, send)
            finally:
                _CURRENT.reset(marker)
        rid = uuid.uuid4().hex[:12]
        start = time.monotonic()
        path = scope.get("path")
        route = "mcp" if path == self.resource_path else "metadata" if path == self.metadata_path else "other"
        method = scope.get("method")
        method = method if method in _METHODS else "other"
        headers = scope.get("headers", ())
        auth_present = any(key.lower() == b"authorization" for key, _ in headers)
        accept_json = any(key.lower() == b"accept" and b"application/json" in value.lower() for key, value in headers)
        accept_sse = any(key.lower() == b"accept" and b"text/event-stream" in value.lower() for key, value in headers)
        protocol_present = any(key.lower() == b"mcp-protocol-version" for key, _ in headers)
        protocol = _protocol(headers)
        refused_body = None
        state = {"auth": "unchecked" if auth_present else "absent", "grant": "none"}
        marker = _CURRENT.set(state)
        slot = route == "mcp" and method == "POST" and self._capture.acquire(blocking=False)
        capture = bytearray() if slot else None
        rpc = "unread" if route == "mcp" and method == "POST" else "none"
        status, completed, disconnected, raised = 0, False, False, False

        def elapsed():
            return int(max(0, time.monotonic() - start) * 1000)

        _emit("mcp_diag start id=%s route=%s method=%s auth_header=%s accept_json=%d accept_sse=%d protocol_header=%d suppressed=%d",
              rid, route, method, "present" if auth_present else "absent", accept_json, accept_sse, protocol_present, suppressed)

        async def observe_receive():
            nonlocal capture, rpc, disconnected
            message = await receive()
            if message["type"] == "http.disconnect":
                disconnected = True
            if capture is not None and message["type"] == "http.request":
                chunk = message.get("body", b"")
                if len(capture) + len(chunk) > _MAX_BODY:
                    capture = None
                    rpc = "oversize"
                else:
                    capture.extend(chunk)
                    if not message.get("more_body", False):
                        rpc = _rpc_kind(capture)
                        capture = None
            return message

        async def observe_send(message):
            nonlocal status, completed, refused_body
            if message["type"] == "http.response.body" and refused_body is not None:
                if len(refused_body) + len(message.get("body", b"")) <= 4096:
                    refused_body.extend(message.get("body", b""))
                if not message.get("more_body", False):
                    kind, code = _error_class(refused_body)
                    refused_body = None
                    # Dev62: why the request was refused, and which protocol version the client asked for.
                    _emit("mcp_diag refused id=%s status=%d rpc=%s error=%s code=%d protocol=%s",
                          rid, status, rpc, kind, code, protocol)
            if message["type"] == "http.response.start":
                status = message["status"]
                _emit("mcp_diag response id=%s status=%d rpc=%s auth=%s grant=%s reason=%s token_age=%s token_left=%s "
                      "elapsed_ms=%d", rid, status, rpc, state["auth"], state["grant"], state.get("reason", "-"),
                      state.get("token_age", "-"), state.get("token_left", "-"), elapsed())
                if 400 <= status < 500 and status not in (401, 403):
                    refused_body = bytearray()
            await send(message)
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                completed = True

        try:
            return await self.app(scope, observe_receive, observe_send)
        except BaseException:
            raised = True
            raise
        finally:
            capture = None
            if slot:
                self._capture.release()
            _CURRENT.reset(marker)
            outcome = "raised" if raised else "complete" if completed else "disconnected" if disconnected else "incomplete"
            _emit("mcp_diag finish id=%s status=%d rpc=%s auth=%s grant=%s outcome=%s disconnected=%d elapsed_ms=%d",
                  rid, status, rpc, state["auth"], state["grant"], outcome, disconnected, elapsed())
