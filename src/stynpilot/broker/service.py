"""The root installer's local door: a private UNIX socket that only the owner's account can use.

The owner's StyNpilot service (which talks to ChatGPT and Claude) runs as his normal user.
It talks to the installer with one JSON line per call:

  {"op": "challenge",    "payload": {...}, "decision": "approve"|"deny"}   -> challenge, nonce, summary
  {"op": "install",      "payload": {...}, "proof": "<ID token>", "challenge": "<64 hex>"}
  {"op": "rollback",     "payload": {...}, "proof": "<ID token>", "challenge": "<64 hex>"}
  {"op": "upgrade",      "payload": {...}, "proof": "<ID token>", "challenge": "<64 hex>"}   -> returns at once (pending)
  {"op": "deny",         "payload": {...}, "proof": "<ID token>", "challenge": "<64 hex>"}
  {"op": "passkey_list" | "passkey_begin" | "passkey_complete" | "passkey_precheck" | "passkey_admin", ...}   (dev15 passkeys)
  {"op": "status",       "request_id": "<64 hex>"}
  {"op": "rollbackable", "rollback_id": "<hex>", "software": "<catalog id>"}

The software name always comes from inside the hashed plan, never from the caller.
``rollbackable`` is the narrow, read-only view G3 needs: yes, or a refusal code. It never
returns the root ledger's contents.

The caller is identified by the kernel (SO_PEERCRED), not by anything it says: only the
enrolled owner UID is served. The installer trusts nothing in the message beyond what it
re-checks itself (plan hash, Auth0 signature, one-time use, the root ledger), so even a
compromised owner service can only ask for an exact, owner-approved plan to run once.
A separate AI runner account (Phase B) is a different UID and is refused at the door.
Requests run one at a time. Messages are capped at 256 KiB.
"""
from __future__ import annotations

import json
import hashlib
import contextlib
import hmac
import logging
import os
import re
import secrets
import selectors
import socket
import stat
import struct
import threading
import time
from pathlib import Path

from ..ledger import LedgerError
from .executor import ExecutionDenied
from .gitlab_service import ACTIONS as SERVICE_ACCOUNT_ACTIONS, SECRET_ACTIONS
from .lab import CALLS as LAB_CALLS
from .repository_auth import ACTIONS as REPOSITORY_ACTIONS, SHARE as REPOSITORY_SHARE

MAX_MESSAGE = 256 * 1024
_HEX64 = re.compile(r"[a-f0-9]{64}\Z")


def peer_uid(conn):
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", creds)[1]


def _read_line(conn):
    data = b""
    while b"\n" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
        if len(data) > MAX_MESSAGE:
            raise ValueError("message_too_large")
    return data.split(b"\n", 1)[0]


READ_TIMEOUT = 15
MAX_CONNECTIONS = 16
_SYSTEM_SOCKET = Path("/run/stynpilot/installer.sock")
_TRANSPORT_KEY = "installer-transport.key"


def _transport_address(key):
    return "\0stynpilot-installer-" + hashlib.sha256(key).hexdigest()


def _transport_proof(key, nonce):
    return hmac.digest(key, b"stynpilot-installer-v1\0" + nonce, "sha256").hex().encode()


def _transport_key(socket_path):
    parent = Path(socket_path).parent
    top = os.open(parent, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if os.fstat(top).st_mode & 0o022:
            raise PermissionError("untrusted installer directory")
        fd = os.open(_TRANSPORT_KEY, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=top)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o377 or info.st_size != 32 or info.st_nlink != 1):
                raise PermissionError("untrusted installer connection key")
            key = file.read(33)
            if len(key) != 32:
                raise PermissionError("invalid installer connection key")
            return key
    finally:
        os.close(top)



# Dev45: a short bounded wait instead of an instant refusal while another call holds admission. Live Dev44 status
# reads failed with restore_admission_busy during a settlement check, and an exclusive settlement call could fail
# merely because a status read held the shared lock at that instant. Approval flows keep the immediate refusal.
SHARED_WAIT = 15.0
ADMISSION_WAIT = {"inference_claim": 10.0, "inference_finish": 10.0, "inference_validate": 3.0,
                  "local_ai_runtime_start": 10.0}


@contextlib.contextmanager
def _admitted(state, exclusive, wait, *, clock=time.monotonic, sleep=time.sleep):
    from .. import root_restore, statelock
    end = clock() + wait
    while True:
        stack = contextlib.ExitStack()
        try:
            stack.enter_context(root_restore.admission(state, exclusive=exclusive))
        except statelock.Busy as error:
            if error.code != "restore_admission_busy" or clock() >= end:
                raise
            sleep(0.05)
            continue
        break
    with stack:
        yield

class BrokerService:
    def __init__(self, *, socket_path, executor, allowed_uid):
        if type(allowed_uid) is not int or allowed_uid == 0 and os.geteuid() != 0:
            raise ValueError("The enrolled owner UID is required")
        self.path, self.executor, self.allowed_uid = Path(socket_path), executor, allowed_uid
        self._busy = threading.Lock()
        self._preview_lock = threading.Lock()
        self._preview_active = None
        self._sock = None
        self._abstract = None
        self._transport = None
        self._lab_boot_pending = False

    def handle(self, message, *, confirm=None):
        from .. import root_restore, statelock
        state = getattr(self.executor, "dir", None)
        if state is None:
            return self._handle(message, confirm=confirm)
        msg = message if isinstance(message, dict) else {}
        payload = msg.get("payload")
        pause_control = ((msg.get("op") == "runner" and msg.get("call") == "automation_status")
                         or (msg.get("op") in ("challenge", "runner_admin", "deny", "passkey_precheck")
                             and type(payload) is dict and payload.get("kind") == "runner"
                             and (payload.get("action"), payload.get("mode")) == ("automation_pause", "pause")))
        if pause_control and not root_restore.held(state):
            # The automation and approval journal is outside the restored ledger and snapshot trees.
            # Reading or pausing it must remain available while an already-admitted operation settles.
            return self._handle(message, confirm=confirm)
        approving = isinstance(payload, dict) and (
            (msg.get("op") == "backup_admin" and payload.get("action") == "restore_root")
            or (msg.get("op") == "runner_admin" and payload.get("action") in
                ("settle_inference", "lab_enroll", "policy_envelope", "repo_push", "deckplay_checkout", "workspace_access", "project_access", "apt_recovery",
                 *REPOSITORY_ACTIONS, *SERVICE_ACCOUNT_ACTIONS, REPOSITORY_SHARE, "batch", "deckplay_publish", "local_ai_contain", "local_ai_contain_rollback", "local_ai_runtime", "power_change", "power_button", "project_publish", "publish_destination_remove", "repository_mirror_sync", "board_enroll", "tool_install", "foreign_install", "foreign_recovery"))
            or (msg.get("op") == "repository_credential_install" and payload.get("action") in SECRET_ACTIONS))
        exclusive = approving or (msg.get("op") == "runner" and msg.get("call") in
                                  ("inference_claim", "inference_finish", "local_ai_runtime_start",
                                   "lab_start", "lab_cancel", "lab_checkout", "lab_checkout_self", "lab_fetch", "lab_promote",
                                   "user_service_change", "system_service_change",
                                   "archive_capture_start", "archive_capture_cancel"))
        try:
            with _admitted(state, exclusive, ADMISSION_WAIT.get(msg.get("call") if msg.get("op") == "runner" else None,
                                                                 0 if exclusive else SHARED_WAIT)):
                if (root_restore.control(state) / "safe.json").exists():
                    return root_restore.safe_reply(state, msg)
                from . import power
                if not power.admits(state, msg):
                    return {"ok": False, "error": "power_change_pending"}
                if root_restore.held(state):
                    read = msg.get("op") in ("status", "vault_status")
                    if msg.get("op") == "restore_check":
                        if root_restore.probe_allowed(state, msg.get("probe")):
                            return self._handle({"op": "runner", "call": "selftest", "args": {}})
                        return {"ok": False, "error": "recovery_probe_not_authorized"}
                    runner = msg.get("op") == "runner" and msg.get("call") == "status"
                    if not read and not runner:
                        return {"ok": False, "error": "root_restore_in_progress"}
                return self._handle(message, confirm=confirm)
        except statelock.Busy as error:
            return {"ok": False, "error": error.code}

    def _handle(self, message, *, confirm=None):
        op = message.get("op") if isinstance(message, dict) else None
        try:
            if op == "status":
                rid = message.get("request_id")
                if type(rid) is not str or not _HEX64.fullmatch(rid):
                    return {"ok": False, "error": "invalid_request"}
                return {"ok": True, "status": self.executor.status(rid)}
            if op == "preview_cancel":
                rid = message.get("request_id")
                if type(rid) is not str or not _HEX64.fullmatch(rid):
                    return {"ok": False, "error": "invalid_request"}
                with self._preview_lock:
                    active = self._preview_active
                    if active is None or active[0] != rid:
                        return {"ok": True, "result": {"state": "not_active"}}
                    active[1].set()
                    return {"ok": True, "result": {"state": "cancellation_requested"}}
            if op == "challenge_pair":
                payload = message.get("payload")
                if type(payload) is not dict:
                    return {"ok": False, "error": "invalid_request"}
                from ..requests import request_id
                rid = request_id(payload)[0]
                if not self._busy.acquire(blocking=False):
                    return {"ok": False, "error": "busy"}
                stop = threading.Event()
                deadline = time.monotonic() + 1500
                try:
                    with self._preview_lock:
                        self._preview_active = (rid, stop)
                    return {"ok": True, "result": self.executor.challenge_pair(
                        payload, cancelled=lambda: stop.is_set() or time.monotonic() >= deadline)}
                finally:
                    with self._preview_lock:
                        self._preview_active = None
                    self._busy.release()
            if op == "challenge":
                payload = message.get("payload")
                if isinstance(payload, dict) and payload.get("kind") == "runner" and (
                        payload.get("action") in ("software_profile", "service_profile", "system_service_profile", "desktop_app_profile", "hardware_profile", "flatpak_profile", "adapter_profile", "container_profile", "vm_profile", "wol_profile",
                                                  "toolchain_profile", "fan_profile", "screen_profile",
                                                  "automation_pause")
                        or payload.get("action") == "software_publisher" and payload.get("mode") == "revoke"):
                    return {"ok": True, "challenge": self.executor.challenge(payload, message.get("decision"))}
                if not self._busy.acquire(blocking=False):
                    return {"ok": False, "error": "busy"}          # no new decisions while a change is running
                try:
                    return {"ok": True, "challenge": self.executor.challenge(message.get("payload"),
                                                                             message.get("decision"))}
                finally:
                    self._busy.release()
            if op == "rollbackable":
                if message.get("owner") != self.executor.owner or message.get("device") != self.executor.device:
                    return {"ok": False, "error": "unknown_rollback_id"}
                try:
                    entry = self.executor.ledger.rollbackable(message.get("rollback_id"),
                                                              software=message.get("software"),
                                                              owner=self.executor.owner, device=self.executor.device)
                except LedgerError as refused:
                    return {"ok": False, "error": refused.code}
                return {"ok": True, "request_id": entry["request_id"], "snapshot_id": entry["snapshot_id"]}
            if op == "passkey_list":
                return {"ok": True, "result": self.executor.passkey_list()}
            if op == "passkey_begin":
                return {"ok": True, "result": self.executor.passkey_begin(message.get("request_id"))}
            if op == "passkey_complete":
                return {"ok": True, "result": self.executor.passkey_complete(message.get("request_id"), message.get("response"))}
            if op == "passkey_precheck":
                kwargs = {"credential_sha256": message["credential_sha256"]} if "credential_sha256" in message else {}
                return {"ok": True, "result": self.executor.passkey_precheck(message.get("payload"), message.get("proof"),
                                                                              message.get("challenge"), message.get("decision"),
                                                                              **kwargs)}
            if op == "release_prepare":
                extra = {"client": message["client"]} if message.get("client") is not None else {}
                if message.get("branch") is not None:
                    return {"ok": True, "result": self.executor.release_prepare(message.get("commit"), message.get("version"),
                                                                                branch=message.get("branch"), **extra)}
                return {"ok": True, "result": self.executor.release_prepare(message.get("commit"), message.get("version"),
                                                                            **extra)}
            if op == "release_build_cancel":
                return {"ok": True, "result": self.executor.release_build_cancel(message.get("commit"),
                                                                                 client=message.get("client"))}
            if op == "release_status":
                return {"ok": True, "result": self.executor.release_status(message.get("commit"))}
            if op == "release_intent":
                host = {"host": message["host"]} if message.get("host") else {}      # Dev64-C: "forgejo-local"
                if message.get("push") is not None:
                    return {"ok": True, "result": self.executor.release_intent(
                        message.get("commit"), message.get("version"), message.get("review_note", ""), push=message["push"],
                        **host)}
                return {"ok": True, "result": self.executor.release_intent(message.get("commit"), message.get("version"),
                                                                           message.get("review_note", ""), **host)}
            if op == "release_abandon":
                if not self._busy.acquire(blocking=False):
                    return {"ok": False, "error": "busy"}
                try:
                    return {"ok": True, "result": self.executor.release_abandon(message.get("request_id"))}
                finally:
                    self._busy.release()
            if op == "release_resume":
                if not self._busy.acquire(blocking=False):
                    return {"ok": False, "error": "busy"}
                try:
                    return {"ok": True, "result": self.executor.release_resume(message.get("request_id"))}
                finally:
                    self._busy.release()
            if op in ("vault_status", "vault_backup", "vault_drill"):
                vault = getattr(self, "vault", None)
                if vault is None:
                    return {"ok": True, "result": {"side": "root", "healthy": False, "problems": ["root_vault_not_running"]}}
                call = {"vault_status": vault.status, "vault_backup": lambda: vault.backup_now(manual=True),
                        "vault_drill": lambda: vault.drill(manual=True)}[op]
                return {"ok": True, "result": call()}
            if op == "runner":
                if message.get("call") in ("software_install_routine", "software_artifact_change", "user_service_change",
                                           "system_service_change", "desktop_app_admit", "hardware_admit",
                                           "hardware_root_set", "flatpak_admit", "adapter_admit",
                                           "adapter_root_run", "container_admit", "vm_admit", "wol_admit",
                                           "toolchain_admit", "wol_root", "fan_set", "screen_admit",
                                           "screen_input", "foreign_uninstall", "safe_install_root"):
                    if confirm is None:
                        return {"ok": False, "error": "software_dispatch_confirmation_required"}
                    if not self._busy.acquire(blocking=False):
                        return {"ok": False, "error": "busy"}
                    try:
                        return {"ok": True, "result": self.executor.runner_call(message["call"], message.get("args"),
                                                                                confirm=confirm)}
                    finally:
                        self._busy.release()
                if self._lab_boot_pending and message.get("call") in ("lab_start", "lab_prepare", "archive_capture_start"):
                    return {"ok": False, "error": "lab_restart_reconciling"}
                return {"ok": True, "result": self.executor.runner_call(message.get("call"), message.get("args"))}
            if op == "restore_preview":
                details = self.executor.vault._run("restore_preview", args={"archive": message.get("archive")})
                if "error" in details:
                    return {"ok": False, "error": details["error"]}
                return {"ok": True, "result": details}
            if op == "vault_settings":
                vault = getattr(self, "vault", None)
                return {"ok": True, "result": vault.effective_retention() if vault is not None else None}
            if op == "repository_credential_install":
                if set(message) != {"op", "payload", "proof", "challenge", "credential"}:
                    return {"ok": False, "error": "repository_credential_invalid"}
                if not self._busy.acquire(blocking=False):
                    return {"ok": False, "error": "busy"}
                try:
                    result = self.executor.repository_credential_install(message["payload"], message["proof"],
                                                                        message["challenge"], message["credential"])
                finally:
                    self._busy.release()
                return {"ok": True, "result": result}
            if op in ("install", "rollback", "upgrade", "release", "deny", "runner_admin", "passkey_admin", "backup_admin"):
                payload = message.get("payload")
                if (op in ("runner_admin", "deny") and isinstance(payload, dict) and payload.get("kind") == "runner"
                        and (payload.get("action") in ("software_profile", "service_profile", "system_service_profile", "desktop_app_profile", "hardware_profile", "flatpak_profile", "adapter_profile", "container_profile", "vm_profile", "wol_profile",
                                                  "toolchain_profile", "fan_profile", "screen_profile",
                                                  "automation_pause")
                             or payload.get("action") == "software_publisher" and payload.get("mode") == "revoke")):
                    method = self.executor.runner_admin if op == "runner_admin" else self.executor.deny
                    return {"ok": True, "result": method(payload, message.get("proof"), message.get("challenge"))}
                if not self._busy.acquire(blocking=False):
                    return {"ok": False, "error": "busy"}          # one change at a time
                try:
                    method = {"install": self.executor.install, "rollback": self.executor.rollback,
                              "upgrade": self.executor.upgrade, "release": self.executor.release,
                              "deny": self.executor.deny,
                              "runner_admin": self.executor.runner_admin,
                              "passkey_admin": self.executor.passkey_admin,
                              "backup_admin": self.executor.backup_admin}[op]
                    result = method(message.get("payload"), message.get("proof"), message.get("challenge"))
                finally:
                    self._busy.release()
                return {"ok": True, "result": result}
        except ExecutionDenied as denied:
            return {"ok": False, "error": denied.code}
        except Exception as error:
            return {"ok": False, "error": "unexpected_%s" % type(error).__name__}
        return {"ok": False, "error": "unknown_op"}

    def bind(self):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        if self.path.exists() or self.path.is_symlink():
            self.path.unlink()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            sock.bind(str(self.path))
        finally:
            os.umask(old)
        if os.geteuid() == 0:
            os.chown(self.path, self.allowed_uid, -1)
        os.chmod(self.path, 0o600)
        sock.listen(8)
        self._sock = sock
        if os.geteuid() == 0 and self.path == _SYSTEM_SOCKET and self.allowed_uid != 0:
            self._bind_alternate()
        return sock

    def _bind_alternate(self):
        """The same owner-UID boundary across differing mount namespaces.

        The key authenticates the installer to its owner before any approval or
        request is transmitted. It never appears in the abstract socket name or
        goes over the socket. The pathname socket remains available.
        """
        key = secrets.token_bytes(32)
        alternate = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        temp = self.path.parent / (".transport-" + secrets.token_hex(8))
        try:
            alternate.bind(_transport_address(key))
            alternate.listen(8)
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
            with os.fdopen(fd, "wb") as file:
                file.write(key)
                if os.geteuid() != self.allowed_uid:
                    os.fchown(file.fileno(), self.allowed_uid, -1)
            os.replace(temp, self.path.parent / _TRANSPORT_KEY)
        except OSError:
            alternate.close()
            temp.unlink(missing_ok=True)
            logging.getLogger("stynpilot.broker").warning("alternate installer transport unavailable")
        else:
            self._transport, self._abstract = key, alternate

    def serve_one(self, conn, alternate=False):
        with conn:
            try:
                if peer_uid(conn) != self.allowed_uid:
                    conn.sendall(json.dumps({"ok": False, "error": "caller_not_enrolled_owner"}).encode() + b"\n")
                    return
                conn.settimeout(READ_TIMEOUT)             # a slow or silent client can't hold a worker
                if alternate:
                    nonce = _read_line(conn)
                    if not re.fullmatch(rb"[0-9a-f]{64}", nonce):
                        return
                    conn.sendall(_transport_proof(self._transport, nonce) + b"\n")
                line = _read_line(conn)
                conn.settimeout(None)                     # the work itself (an install) may take a long time
                try:
                    message = json.loads(line.decode("utf-8"))
                except (ValueError, UnicodeError):
                    reply = {"ok": False, "error": "invalid_message"}
                else:
                    def confirm():
                        nonce = secrets.token_hex(32)
                        conn.settimeout(READ_TIMEOUT)
                        try:
                            conn.sendall(json.dumps({"software_dispatch": nonce}).encode() + b"\n")
                            answer = json.loads(_read_line(conn))
                            if (type(answer) is not dict or set(answer) != {"software_dispatch", "authority"}
                                    or answer["software_dispatch"] != nonce
                                    or type(answer["authority"]) is not str or not _HEX64.fullmatch(answer["authority"])):
                                raise ExecutionDenied("software_dispatch_confirmation_required")
                            return answer["authority"]
                        except (OSError, ValueError):
                            raise ExecutionDenied("software_dispatch_confirmation_required") from None
                        finally:
                            conn.settimeout(None)

                    reply = self.handle(message, confirm=confirm)
            except ValueError as error:
                reply = {"ok": False, "error": str(error)}
            conn.sendall(json.dumps(reply, sort_keys=True).encode() + b"\n")

    def serve_forever(self):
        """One thread per connection (bounded). Read-only status checks stay available while an install
        runs; the ``_busy`` lock still allows only ONE change (and no new decisions) at a time."""
        sock = self._sock or self.bind()
        lab = getattr(self.executor, "lab", None)
        if lab is not None or getattr(self.executor, "jobs", None) is not None or getattr(self.executor, "services", None) is not None:
            self._lab_boot_pending = True
            threading.Thread(target=self._watch_lab, args=(sock, lab), name="stynpilot-lab-reconcile", daemon=True).start()
        if getattr(self.executor, "dir", None) is not None and getattr(self.executor, "runs", None) is not None:
            threading.Thread(target=self._watch_power, args=(sock,), name="stynpilot-power", daemon=True).start()
            threading.Thread(target=self._watch_fans, args=(sock,), name="stynpilot-fans", daemon=True).start()
            threading.Thread(target=self._watch_mirrors, args=(sock,), name="stynpilot-mirrors", daemon=True).start()
        last_repository_cleanup = 0
        slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        with selectors.DefaultSelector() as listeners:
            listeners.register(sock, selectors.EVENT_READ, False)
            if self._abstract is not None:
                listeners.register(self._abstract, selectors.EVENT_READ, True)
            while sock.fileno() >= 0:
                now = time.monotonic()
                if now - last_repository_cleanup >= 60:
                    last_repository_cleanup = now
                    self._purge_repository_access()
                for listener, _ in listeners.select(1):
                    try:
                        conn, _ = listener.fileobj.accept()
                        if peer_uid(conn) != self.allowed_uid:
                            with conn:
                                conn.sendall(b'{"error": "caller_not_enrolled_owner", "ok": false}\n')
                            continue
                        if not slots.acquire(blocking=False):
                            with conn:
                                conn.sendall(b'{"error": "too_many_connections", "ok": false}\n')
                            continue
                    except OSError:
                        continue

                    def work(conn=conn, alternate=listener.data):
                        try:
                            self.serve_one(conn, alternate)
                        except OSError:
                            pass
                        finally:
                            slots.release()
                    threading.Thread(target=work, name="stynpilot-broker-conn", daemon=True).start()

    def _purge_repository_access(self):
        from .. import root_restore, statelock
        from .repository_auth import AuthorizationError

        repositories = getattr(self.executor, "repositories", None)
        if repositories is None:
            return
        try:
            with root_restore.admission(self.executor.dir, exclusive=False):
                if not root_restore.held(self.executor.dir):
                    repositories.purge_expired()
        except (AuthorizationError, statelock.Busy, OSError, ValueError) as error:
            if getattr(error, "code", "") != "repository_authorization_busy":
                logging.getLogger("stynpilot.repository").warning("repository maintenance deferred")

    def power_tick(self, *, run=None, clock=time.time):
        """Dev46: one step of the planned restart/shutdown reconciler, under exclusive admission."""
        from .. import inference_settlement, root_restore
        from . import power
        state = self.executor.dir
        if not power.fenced(state):
            return None
        with root_restore.admission(state, exclusive=True):
            outcome = power.tick(state, boot=inference_settlement.boot_id(),
                                 quiet=lambda: self.executor._power_quiet(None), run=run, clock=clock)
        if outcome:
            logging.getLogger("stynpilot.power").warning("planned power change: %s", outcome)
        return outcome

    def _watch_mirrors(self, sock, *, interval=None):
        """Dev64-D: the only thing that makes Forgejo push the private GitHub/GitLab copies (its own timer and on-commit
        pushes are off): checked pushes for changed or due projects, about every 5 minutes."""
        from . import forgejo_mirrors
        log = logging.getLogger("stynpilot.mirrors")
        while sock.fileno() >= 0:
            time.sleep(interval or forgejo_mirrors.SUPERVISE_SECONDS)
            try:
                for row in forgejo_mirrors.supervise(self.executor.dir):
                    if not row.get("pushed") or row.get("removed_public_copies"):
                        log.warning("private copy of %s: %s", row.get("project"), row.get("why") or row)
            except Exception as error:                  # noqa: BLE001 - keep supervising; nothing is pushed on error
                log.warning("mirror supervision error: %s", type(error).__name__)

    def _watch_fans(self, sock, *, interval=2.0):
        """Dev46: restore anything left from before a restart, then supervise every temporary fan change."""
        from . import fan_control
        log = logging.getLogger("stynpilot.fans")
        try:
            restored = fan_control.restore_all(self.executor.dir)
            if restored:
                log.warning("fan control restored at start: %s", ",".join(restored))
        except Exception as error:                      # noqa: BLE001
            log.warning("fan restore at start failed: %s", type(error).__name__)
        while sock.fileno() >= 0:
            try:
                reason = fan_control.supervise(self.executor.dir)
                if reason:
                    log.warning("fan control returned to firmware: %s", reason)
            except Exception as error:                  # noqa: BLE001 - keep supervising
                log.warning("fan supervision error: %s", type(error).__name__)
                try:
                    fan_control.restore_all(self.executor.dir)
                except Exception:                       # noqa: BLE001
                    pass
            time.sleep(interval)

    def _watch_power(self, sock):
        from .. import statelock
        previous = None
        while sock.fileno() >= 0:
            try:
                self.power_tick()
                previous = None
            except statelock.Busy:
                pass
            except Exception as error:
                code = getattr(error, "code", type(error).__name__)
                if code != previous:
                    logging.getLogger("stynpilot.power").warning("power reconciliation held: %s", code)
                    previous = code
            time.sleep(1)

    def _watch_lab(self, sock, lab):
        from .. import managed_activity, root_restore, statelock

        startup = True
        previous_error = None
        while sock.fileno() >= 0:
            try:
                state = self.executor.dir
                if startup or managed_activity.held(state):
                    with root_restore.admission(state, exclusive=True):
                        if self.executor.jobs is not None:
                            self.executor.jobs.reconcile_deckplay_checkout()
                        if lab is not None:
                            lab.reconcile(startup=startup)
                        services = getattr(self.executor, "services", None)
                        if services is not None:
                            services.reconcile()
                        archive_jobs = getattr(self.executor, "archive_jobs", None)
                        if archive_jobs is not None:
                            archive_jobs.reconcile()
                        startup = False
                        self._lab_boot_pending = False
                        previous_error = None
            except statelock.Busy:
                pass
            except Exception as error:
                code = getattr(error, "code", type(error).__name__)
                if code != previous_error:
                    logging.getLogger("stynpilot.lab").warning("lab reconciliation held: %s", code)
                    previous_error = code
            time.sleep(1)


class BrokerLedger:
    """G3's view of the root ledger: asks the installer, never reads root files."""

    def __init__(self, socket_path):
        self.socket_path = socket_path

    def rollbackable(self, rollback_id, *, software, owner, device):
        try:
            reply = call(self.socket_path, {"op": "rollbackable", "rollback_id": rollback_id, "software": software,
                                            "owner": owner, "device": device}, timeout=10)
        except (OSError, ValueError):
            raise LedgerError("installer_unavailable") from None
        if not reply.get("ok"):
            raise LedgerError(str(reply.get("error", "unknown_rollback_id")))
        return {"rollback_id": rollback_id, "software": software,
                "request_id": reply["request_id"], "snapshot_id": reply["snapshot_id"]}


def call(socket_path, message, timeout=1800, *, confirm=None):
    """Client side, used by the owner's StyNpilot service."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        try:
            conn.connect(str(socket_path))
        except PermissionError:
            if Path(socket_path) != _SYSTEM_SOCKET:
                raise
            key = _transport_key(socket_path)
            nonce = secrets.token_hex(32).encode()
            conn.connect(_transport_address(key))
            conn.sendall(nonce + b"\n")
            if not hmac.compare_digest(_read_line(conn), _transport_proof(key, nonce)):
                raise PermissionError("installer transport authentication failed")
        conn.sendall(json.dumps(message).encode() + b"\n")
        reply = json.loads(_read_line(conn).decode("utf-8"))
        if type(reply) is dict and set(reply) == {"software_dispatch"} and confirm is not None:
            nonce = reply["software_dispatch"]
            if type(nonce) is not str or not _HEX64.fullmatch(nonce):
                raise ValueError("invalid installer dispatch challenge")
            authority = confirm()
            conn.sendall(json.dumps({"software_dispatch": nonce, "authority": authority}).encode() + b"\n")
            reply = json.loads(_read_line(conn).decode("utf-8"))
        return reply


class BrokerRefused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class BrokerClient:
    """What the owner-side approval flow uses to talk to the root installer over its socket."""

    def __init__(self, socket_path):
        self.socket_path = str(socket_path)

    def _ask(self, message, timeout=1800):
        try:
            reply = call(self.socket_path, message, timeout=timeout)
        except (OSError, ValueError) as error:
            logging.getLogger("stynpilot.broker").warning("installer socket unavailable type=%s errno=%s",
                                                        type(error).__name__, getattr(error, "errno", None))
            raise BrokerRefused("installer_unavailable") from None
        if not reply.get("ok"):
            raise BrokerRefused(str(reply.get("error", "installer_refused")))
        return reply

    def status(self, request_id):
        return self._ask({"op": "status", "request_id": request_id}, 30)["status"]

    def preview_cancel(self, request_id):
        return self._ask({"op": "preview_cancel", "request_id": request_id}, 15)["result"]

    def challenge_pair(self, payload):
        # Package verification can take minutes; only the bounded owner preview worker calls this.
        return self._ask({"op": "challenge_pair", "payload": payload}, 1800)["result"]

    def challenge(self, payload, decision):
        return self._ask({"op": "challenge", "payload": payload, "decision": decision}, 30)["challenge"]

    def install(self, payload, proof, challenge):
        return self._ask({"op": "install", "payload": payload, "proof": proof, "challenge": challenge})["result"]

    def rollback(self, payload, proof, challenge):
        return self._ask({"op": "rollback", "payload": payload, "proof": proof, "challenge": challenge})["result"]

    def upgrade(self, payload, proof, challenge):
        return self._ask({"op": "upgrade", "payload": payload, "proof": proof, "challenge": challenge}, 600)["result"]

    def release(self, payload, proof, challenge):
        return self._ask({"op": "release", "payload": payload, "proof": proof, "challenge": challenge}, 900)["result"]

    def release_resume(self, request_id):
        return self._ask({"op": "release_resume", "request_id": request_id}, 900)["result"]

    def release_abandon(self, request_id):
        return self._ask({"op": "release_abandon", "request_id": request_id}, 60)["result"]

    def release_prepare(self, commit, version, branch=None, client=None):
        message = {"op": "release_prepare", "commit": commit, "version": version}
        if branch is not None:
            message["branch"] = branch
        if client is not None:
            message["client"] = client
        return self._ask(message, 60)["result"]

    def release_build_cancel(self, commit, client):
        return self._ask({"op": "release_build_cancel", "commit": commit, "client": client}, 150)["result"]

    def restore_preview(self, archive):
        return self._ask({"op": "restore_preview", "archive": archive}, 120)["result"]

    def vault_settings(self):
        return self._ask({"op": "vault_settings"}, 30)["result"]

    def backup_admin(self, payload, proof, challenge):
        return self._ask({"op": "backup_admin", "payload": payload, "proof": proof, "challenge": challenge}, 60)["result"]

    def vault_status(self):
        return self._ask({"op": "vault_status"}, 30)["result"]

    def vault_backup(self):
        return self._ask({"op": "vault_backup"}, 900)["result"]

    def vault_drill(self):
        return self._ask({"op": "vault_drill"}, 900)["result"]

    def release_status(self, commit):
        return self._ask({"op": "release_status", "commit": commit}, 30)["result"]

    def release_intent(self, commit, version, review_note="", push=None, host=None):
        message = {"op": "release_intent", "commit": commit, "version": version, "review_note": review_note}
        if push is not None:
            message["push"] = push
        if host:
            message["host"] = host
        return self._ask(message, 30)["result"]

    def runner_admin(self, payload, proof, challenge):
        return self._ask({"op": "runner_admin", "payload": payload, "proof": proof, "challenge": challenge}, 300)["result"]

    def network_policy_snapshot(self):
        """Fixed read-only owner-service request."""
        return self._ask({"op": "runner", "call": "network_policy_snapshot", "args": {}},
                         timeout=2)["result"]

    def runner(self, call, args=None):
        """GREEN runner operations on the owner-only socket (no approval): status, self-test, run, jobs, output, cancel."""
        # Guest preparation includes a verified archive download (45 s),
        # two ISO builds (60 s each), and a bounded systemd launch. A
        # 45-second client deadline can expire before preparation reports
        # its result, mislabeling a healthy installer as unavailable.
        timeout = {"inference_validate": 5, "software_install_routine": 300,
                   "local_ai_runtime_capture": 660, "lab_start": 300}.get(
                       call, 45 if call in LAB_CALLS else 120)
        return self._ask({"op": "runner", "call": call, "args": args or {}}, timeout)["result"]

    def install_routine(self, client, packages, *, confirm):
        return self._delegated("software_install_routine", {"client": client, "packages": packages}, confirm)

    def change_artifact(self, client, arguments, *, confirm):
        return self._delegated("software_artifact_change", {**arguments, "client": client}, confirm)

    def change_user_service(self, client, arguments, *, confirm):
        return self._delegated("user_service_change", {**arguments, "client": client}, confirm)

    def hardware_call(self, operation, client, arguments, *, confirm):
        return self._delegated(operation, {**arguments, "client": client}, confirm)

    def desktop_admit(self, client, arguments, *, confirm):
        return self._delegated("desktop_app_admit", {**arguments, "client": client}, confirm)

    def change_system_service(self, client, arguments, *, confirm):
        return self._delegated("system_service_change", {**arguments, "client": client}, confirm)

    def _delegated(self, operation, arguments, confirm):
        try:
            reply = call(self.socket_path, {"op": "runner", "call": operation, "args": arguments},
                         timeout=1900, confirm=confirm)
        except (OSError, ValueError):
            raise BrokerRefused("installer_unavailable") from None
        if not reply.get("ok"):
            raise BrokerRefused(reply.get("error", "installer_refused"))
        return reply["result"]

    def passkey_admin(self, payload, proof, challenge):
        return self._ask({"op": "passkey_admin", "payload": payload, "proof": proof, "challenge": challenge}, 60)["result"]

    def passkey_list(self):
        return self._ask({"op": "passkey_list"}, 30)["result"]

    def passkey_begin(self, request_id):
        return self._ask({"op": "passkey_begin", "request_id": request_id}, 30)["result"]

    def passkey_complete(self, request_id, response):
        return self._ask({"op": "passkey_complete", "request_id": request_id, "response": response}, 30)["result"]

    def passkey_precheck(self, payload, proof, challenge, decision, *, credential_sha256=None):
        request = {"op": "passkey_precheck", "payload": payload, "proof": proof, "challenge": challenge, "decision": decision}
        if credential_sha256 is not None:
            request["credential_sha256"] = credential_sha256
        return self._ask(request, 30)["result"]

    def repository_credential_install(self, payload, proof, challenge, *, credential):
        request = {"op": "repository_credential_install", "payload": payload, "proof": proof,
                   "challenge": challenge, "credential": credential}
        return self._ask(request, 90)["result"]

    def deny(self, payload, proof, challenge):
        return self._ask({"op": "deny", "payload": payload, "proof": proof, "challenge": challenge}, 60)["result"]
