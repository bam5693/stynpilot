"""Bounded, text-only local inference jobs. No tools or generated code execution."""
from __future__ import annotations

import http.client
import json
from pathlib import Path
import secrets
import socket
import stat
import struct
import threading
import time
from contextlib import ExitStack

MODEL = "qwen2.5-coder:7b"
MODEL_MANIFEST_SHA256 = "dae161e27b0e90dd1856c8bb3209201fd6736d8eb66298e75ed87571486f4364"
WORKSPACE = "local-ai-pilot"
MAX_PROMPT = 8192
MAX_REPLY = 65536
MAX_MODEL_CATALOG = 32768
MAX_JOBS = 8
TTL = 600
DEADLINE = 240
AUTH_POLL = 0.5
CONTAINED_SOCKET = Path("/run/stynpilot-ollama/ollama.sock")


_CODE = __import__("re").compile(r"[a-z][a-z0-9_]{0,63}")


def safe_code(code):
    """Only short machine codes leave the installer boundary; never free text."""
    return code if type(code) is str and _CODE.fullmatch(code) else "settlement_unverified"


class LocalAIError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require_workspace(state):
    if (type(state) is not dict or state.get("gate_open") is not True
            or type(state.get("workspaces")) is not list
            or WORKSPACE not in state["workspaces"]):
        raise LocalAIError("local_ai_workspace_or_gate_required")


def request_body(prompt):
    if type(prompt) is not str or not prompt.strip() or len(prompt.encode("utf-8")) > MAX_PROMPT:
        raise LocalAIError("local_ai_invalid_prompt")
    return json.dumps({
        "model": MODEL, "prompt": prompt, "stream": False,
        "keep_alive": "0s",
        "options": {"num_ctx": 4096, "num_predict": 512},
    }).encode("utf-8")


def parse_reply(raw):
    if len(raw) > MAX_REPLY:
        raise LocalAIError("local_ai_reply_too_large")
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError):
        raise LocalAIError("local_ai_invalid_reply") from None
    if (type(data) is not dict or data.get("done") is not True
            or data.get("model") != MODEL or type(data.get("response")) is not str):
        raise LocalAIError("local_ai_invalid_reply")
    return data["response"]


class _UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP over a trusted local proxy socket. Verify the peer before writing."""

    def __init__(self, path, uid, timeout):
        super().__init__("localhost", timeout=timeout)
        self._path = path
        self._uid = uid

    def connect(self):
        directory = self._path.parent.lstat()
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != self._uid or directory.st_mode & 0o022:
            raise LocalAIError("local_ai_socket_untrusted")
        info = self._path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != self._uid or info.st_mode & 0o007:
            raise LocalAIError("local_ai_socket_untrusted")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(str(self._path))
            credential = struct.Struct("3i")
            _, uid, _ = credential.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, credential.size))
            if uid != self._uid:
                raise LocalAIError("local_ai_socket_untrusted")
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def _connect(timeout, contained):
    if contained:
        # A system-owned proxy can bridge to Ollama inside a separate network
        # namespace. Accept only the fixed, independently provisioned socket.
        return _UnixHTTPConnection(CONTAINED_SOCKET, 0, timeout)
    return http.client.HTTPConnection("127.0.0.1", 11435, timeout=timeout)


def model_catalog(*, contained=False):
    conn = _connect(3, contained)
    try:
        conn.request("GET", "/api/tags")
        with conn.getresponse() as response:
            if response.status != 200:
                raise LocalAIError("local_ai_model_inventory_unavailable")
            return response.read(MAX_MODEL_CATALOG + 1)
    finally:
        conn.close()


def pinned_model_present(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_MODEL_CATALOG:
        return False
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError):
        return False
    if type(data) is not dict or type(data.get("models")) is not list:
        return False
    matches = [entry for entry in data["models"] if type(entry) is dict and entry.get("model") == MODEL]
    return len(matches) == 1 and matches[0].get("digest") == MODEL_MANIFEST_SHA256


def infer(body, stop, *, contained=False):
    # Never accept an endpoint, model, headers, tools, or a command from a caller.
    conn = _connect(5, contained)
    interrupted = threading.Event()
    try:
        if stop.is_set():
            raise LocalAIError("local_ai_cancelled")
        conn.connect()
        sock = conn.sock
        sock.settimeout(DEADLINE)
        finished = threading.Event()

        def watch():
            end = time.monotonic() + DEADLINE
            while not finished.wait(0.1):
                if stop.is_set() or time.monotonic() >= end:
                    interrupted.set()
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    return

        monitor = threading.Thread(target=watch, daemon=True)
        monitor.start()
        try:
            if stop.is_set():
                raise LocalAIError("local_ai_cancelled")
            conn.request("POST", "/api/generate", body=body,
                         headers={"Content-Type": "application/json"})
            with conn.getresponse() as response:
                if response.status != 200:
                    raise LocalAIError("local_ai_endpoint_refused")
                result = parse_reply(response.read(MAX_REPLY + 1))
            if interrupted.is_set():
                raise LocalAIError("local_ai_interrupted")
            return result
        finally:
            finished.set()
            monitor.join()
    finally:
        conn.close()


class Jobs:
    """One active request globally. Volatile, bounded, caller-scoped results."""
    def __init__(self, transport=infer, clock=time.monotonic, *, reserve=None, finish=None, worker_lease=None):
        if (reserve is None) != (finish is None):
            raise ValueError("paired activity callbacks required")
        self._worker_lease = worker_lease
        self._reserve = reserve
        self._finish = finish
        self._transport = transport
        self._clock = clock
        self._lock = threading.Lock()
        self._jobs = {}
        self._active = None

    def _prune(self):
        now = self._clock()
        for jid, row in list(self._jobs.items()):
            if row["finished"] is not None and now - row["finished"] >= TTL:
                del self._jobs[jid]

    def submit(self, caller, prompt, *, authorize=None):
        body = request_body(prompt)
        with self._lock:
            self._prune()
            if self._active is not None:
                raise LocalAIError("local_ai_busy")
            if len(self._jobs) >= MAX_JOBS:
                raise LocalAIError("local_ai_results_full")
            jid = secrets.token_hex(16)
            # Hold the kernel fence from before reservation through all
            # transport, authorization checks and settlement.
            lease = ExitStack()
            try:
                if self._worker_lease is not None:
                    lease.enter_context(self._worker_lease())
                if self._reserve is not None:
                    self._reserve(jid)
                row = {"caller": caller, "state": "running", "stop": threading.Event(),
                       "finished": None, "output": None, "error": None}
                self._jobs[jid] = row
                self._active = jid
                worker = threading.Thread(target=self._run, args=(jid, row, body, authorize, lease), daemon=True)
                try:
                    worker.start()
                except Exception:
                    del self._jobs[jid]
                    self._active = None
                    raise LocalAIError("local_ai_start_failed") from None
            except BaseException:
                lease.close()
                raise
            return {"job_id": jid, "state": "running", "model": MODEL}

    def _run(self, jid, row, body, authorize=None, lease=None):
        output, error = None, "local_ai_unavailable"
        completed = threading.Event()
        monitor = None

        def allowed():
            try:
                return authorize is None or authorize(jid) is True
            except Exception:
                return False

        def watch_authority():
            while not completed.wait(AUTH_POLL):
                if not allowed():
                    row["stop"].set()
                    return

        try:
            if not allowed():
                row["stop"].set()
                raise LocalAIError("local_ai_authorization_withdrawn")
            if authorize is not None:
                monitor = threading.Thread(target=watch_authority, daemon=True)
                monitor.start()
            if row["stop"].is_set():
                raise LocalAIError("local_ai_cancelled")
            output = self._transport(body, row["stop"])
            error = None
            if type(output) is not str or len(output.encode("utf-8")) > MAX_REPLY:
                output, error = None, "local_ai_invalid_reply"
        except LocalAIError as exc:
            error = exc.code
        except Exception:
            error = "local_ai_unavailable"
        finally:
            completed.set()
            if monitor is not None and monitor.ident is not None:
                # Never start another job while a previous authority probe is
                # outstanding. A hung check retains the claim and fails closed.
                monitor.join()
            if error is None and not row["stop"].is_set() and not allowed():
                row["stop"].set()
            # Do not equate an HTTP disconnect with model-server quiescence.
            # Only a complete, validated response may settle this draft claim.
            # Cancellation, timeout, crash and uncertain completion retain it.
            if self._finish is not None and error is None and not row["stop"].is_set():
                try:
                    self._finish(jid)
                except Exception as exc:
                    output, error = None, "local_ai_activity_unsettled"
                    row["settlement"] = safe_code(getattr(exc, "code", None))
            if lease is not None:
                lease.close()
            with self._lock:
                if row["stop"].is_set():
                    row["state"] = "cancelled"
                elif error is not None:
                    row["state"], row["error"] = "failed", error
                else:
                    row["state"], row["output"] = "done", output
                row["finished"] = self._clock()
                self._active = None

    def _owned(self, caller, jid):
        self._prune()
        row = self._jobs.get(jid) if type(jid) is str else None
        if row is None or row["caller"] != caller:
            raise LocalAIError("local_ai_unknown_job")
        return row

    def status(self, caller, jid):
        with self._lock:
            row = self._owned(caller, jid)
            result = {"job_id": jid, "state": row["state"], "model": MODEL}
            if row["state"] == "done":
                result["output"] = row["output"]
                result["note"] = "Untrusted model text; not executed."
            if row["error"]:
                result["error"] = row["error"]
            if row.get("settlement"):
                result["settlement_error"] = row["settlement"]
            if row["error"] == "local_ai_activity_unsettled":
                result["next"] = ("The model server did not prove idle, so its reservation is kept. Read "
                                  "local_ai_settlement_status for typed evidence, then call local_ai_settlement_verify "
                                  "once it is idle. Only if it stays busy, ask the owner with "
                                  "commander_request_local_ai_settlement.")
            return result

    def resettle(self, verify, claim):
        """Dev45: re-check a retained reservation after an unsettled finish or an owner-service restart.

        Only when no local job is active here, while holding the same worker lease as normal settlement. ``verify``
        is the same probe-then-finish path as a normal completion; it clears the claim only on positive evidence.
        """
        lease = ExitStack()
        with self._lock:
            if self._active is not None:
                raise LocalAIError("local_ai_busy")
            self._active = claim
        settled = False
        try:
            if self._worker_lease is not None:
                lease.enter_context(self._worker_lease())
            verify(claim)
            settled = True
        finally:
            lease.close()
            with self._lock:
                self._active = None
                row = self._jobs.get(claim)
                if settled and row is not None:
                    row.pop("settlement", None)
        return {"settled": True, "claim": claim}

    def cancel(self, caller, jid):
        with self._lock:
            row = self._owned(caller, jid)
            if row["state"] == "running":
                row["stop"].set()
                row["state"] = "cancelling"
            return {"job_id": jid, "state": row["state"]}
