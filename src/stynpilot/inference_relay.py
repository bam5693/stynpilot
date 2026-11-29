"""Owner-side inference relay for one sandboxed local AI coding job (Dev41, OpenCode worker).

The runner sandbox has no network at all. For one approved-by-scope coding job, the owner service opens ONE unix
socket that the installer binds into that job's unit only. Through it the job may make exactly the requests an
OpenAI-compatible coding client needs, to the pinned local model, and nothing else:

- ``GET /v1/models``                 -> a fixed one-model answer (no upstream call)
- ``POST /v1/chat/completions``      -> forwarded to the local Ollama, with ``model`` forced to the pinned model

Bodies are size-capped, responses are size-capped, nothing is logged, every other method/path is refused, and the
socket disappears when the job ends (``stop``). The relay never reaches anything but the fixed local Ollama address.
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import socketserver
import stat
import threading
from pathlib import Path

from . import local_ai

UPSTREAM = ("127.0.0.1", 11435)
MAX_REQUEST = 1 << 20
MAX_RESPONSE = 16 << 20
TIMEOUT = 600
MAX_ACTIVE = 2                   # concurrent requests per job (review Dev41 S1)
MAX_REQUESTS = 400               # per job
MAX_TOTAL_RESPONSE = 256 << 20   # per job


class RelayError(Exception):
    pass


def _reply(handle, code, body, content_type="application/json"):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    handle.wfile.write(b"HTTP/1.1 %d X\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                       % (code, content_type.encode(), len(data)) + data)


class _Handler(socketserver.StreamRequestHandler):
    timeout = 60

    def handle(self):
        relay = self.server.relay
        if not relay.enter(self.connection):
            try:
                for _ in range(66):                          # read the request head before refusing, then close
                    if self.rfile.readline(8192) in (b"\r\n", b"\n", b""):
                        break
                return _reply(self, 429, {"error": "relay_busy_or_budget_spent"})
            except OSError:
                return None
        try:
            self._handle(relay)
        finally:
            relay.leave(self.connection)

    def _handle(self, relay):
        try:
            line = self.rfile.readline(4096).decode("ascii", "strict").split()
            headers = {}
            for _ in range(64):
                raw = self.rfile.readline(8192)
                if raw in (b"\r\n", b"\n", b""):
                    break
                name, _, value = raw.decode("latin-1").partition(":")
                headers[name.strip().lower()] = value.strip()
            else:
                return _reply(self, 431, {"error": "too_many_headers"})
            if len(line) != 3 or not line[2].startswith("HTTP/1."):
                return _reply(self, 400, {"error": "bad_request"})
            method, path = line[0], line[1]
            if not relay.allowed():                          # every endpoint, every request
                return _reply(self, 503, {"error": "local_ai_not_available"})
            if method == "GET" and path == "/v1/models":
                return _reply(self, 200, {"object": "list", "data": [{"id": relay.model, "object": "model"}]})
            if method != "POST" or path != "/v1/chat/completions":
                return _reply(self, 404, {"error": "not_available_through_this_relay"})
            if "transfer-encoding" in headers:
                return _reply(self, 411, {"error": "length_required"})
            length = int(headers.get("content-length", "-1"))
            if not 0 < length <= MAX_REQUEST:
                return _reply(self, 413, {"error": "request_too_large"})
            body = json.loads(self.rfile.read(length))
            if type(body) is not dict or type(body.get("messages")) is not list:
                return _reply(self, 400, {"error": "bad_request"})
            body["model"] = relay.model                      # the pinned model, whatever the client asked for
            relay.forward(self, body)
        except (ValueError, UnicodeError, OSError, http.client.HTTPException):
            try:
                _reply(self, 502, {"error": "relay_failed"})
            except OSError:
                pass


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 4


class Relay:
    def __init__(self, path, *, model=local_ai.MODEL, upstream=UPSTREAM, allowed=lambda: True):
        """``allowed`` is re-checked before every forwarded request (the inference claim and containment)."""
        self.path, self.model, self.upstream, self.allowed = Path(path), model, upstream, allowed
        self._server = None
        self.requests = 0
        self.sent = 0
        self._guard = threading.Lock()
        self._active = {}                                    # client socket -> upstream connection (or None)
        self._closing = False

    def start(self):
        parent = os.lstat(self.path.parent)
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
            raise RelayError("relay_folder_unsafe")
        if os.path.lexists(self.path):
            raise RelayError("relay_socket_exists")
        old = os.umask(0o111)                                # the sandbox account (another uid) must be able to connect
        try:
            self._server = _Server(str(self.path), _Handler)
        finally:
            os.umask(old)
        self._server.relay = self
        threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True,
                         name="stynpilot-inference-relay").start()
        return self

    def enter(self, client):
        with self._guard:
            if self._closing or len(self._active) >= MAX_ACTIVE or self.requests >= MAX_REQUESTS \
                    or self.sent >= MAX_TOTAL_RESPONSE:
                return False
            self.requests += 1
            self._active[client] = None
            return True

    def leave(self, client):
        with self._guard:
            self._active.pop(client, None)

    def forward(self, handler, body):
        conn = http.client.HTTPConnection(*self.upstream, timeout=TIMEOUT)
        conn.connect()
        with self._guard:
            if self._closing:
                conn.close()
                return _reply(handler, 503, {"error": "local_ai_not_available"})
            self._active[handler.connection] = conn.sock     # the raw upstream socket, cut on stop
        try:
            data = json.dumps(body).encode()
            conn.request("POST", "/v1/chat/completions", body=data,
                         headers={"Content-Type": "application/json", "Content-Length": str(len(data))})
            response = conn.getresponse()
            kind = response.getheader("Content-Type", "application/json")
            if kind.split(";")[0].strip() not in ("application/json", "text/event-stream"):
                return _reply(handler, 502, {"error": "unexpected_upstream_answer"})
            handler.wfile.write(b"HTTP/1.1 %d X\r\nContent-Type: %s\r\nConnection: close\r\n\r\n"
                                % (response.status, kind.encode("latin-1")))
            sent = 0
            while True:
                chunk = response.read1(65536) if hasattr(response, "read1") else response.read(65536)
                if not chunk:
                    break
                sent += len(chunk)
                with self._guard:
                    self.sent += len(chunk)
                    over = self.sent > MAX_TOTAL_RESPONSE
                if sent > MAX_RESPONSE or over or self._closing or not self.allowed():
                    break                                     # bounded / revoked: the stream is cut
                handler.wfile.write(chunk)
                handler.wfile.flush()
        finally:
            conn.close()

    def stop(self, wait=10.0):
        """Stop accepting, cut every active client and upstream stream, and wait until nothing is in flight.
        Returns True only when quiescent; the caller keeps the inference claim held otherwise."""
        import time
        with self._guard:
            self._closing = True
            active = list(self._active.items())
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        for client, upstream in active:
            for sock in (client, upstream):
                if sock is None:
                    continue
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            with self._guard:
                if not self._active:
                    return True
            time.sleep(0.05)
        return False


def connect(path):
    """For tests and the sandbox side: a connected unix socket."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(str(path))
    return s
