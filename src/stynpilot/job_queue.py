"""Durable owner-side queue for ordinary offline sandbox test jobs.

A queue row is not authority. Each attempt needs an authenticated dispatcher
to recheck the original client, device and current workspace grant. No bearer
tokens are stored. Unknown outcomes are held, never automatically replayed.
Git mutations, delegated coding, archive extraction and install recipes are
intentionally excluded: their input identity or side effects need separate
approval/binding rules.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import stat
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from . import runner

ALLOWED = frozenset(("pytest", "python-unittest", "make", "npm-test", "cargo-test",
                     "ruff-check", "postgres-pytest", "postgres-npm-test", "browser-test",
                     "git-status", "git-diff", "git-log"))
RETRY = frozenset(("too_many_jobs_running", "workspace_busy_with_job",
                   "workspace_busy_with_delegated_coding", "workspace_git_busy",
                   "workspace_edit_or_admission_busy", "host_cpu_busy",
                   "host_memory_budget_low", "host_memory_pressure",
                   # Dev67: the shared reservation ledger is temporarily full (other jobs, a lab guest or the
                   # local AI hold it); queued work waits for a booking to be released instead of being refused.
                   "host_memory_budget_full", "host_cpu_budget_full", "host_disk_budget_full",
                   "host_temperature_high", "host_io_pressure", "local_ai_state_unverified"))
ID = re.compile(r"[0-9a-f]{32}\Z")
CLIENT = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}\Z")
MAX_PENDING = 32
MAX_PER_CLIENT = 8
MAX_HISTORY = 512
TTL = 600


class QueueError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Queue:
    # Dev68 SMOKE: optional live limits wired by the owner service to runtime policy (queue.max_pending,
    # queue.max_per_client). Without them, or on any doubt, the compiled 32 / 8 apply exactly as before.
    pending_policy = None
    per_client_policy = None

    @staticmethod
    def _hooked(hook, fallback, low, high):
        if not callable(hook):
            return fallback
        try:
            value = hook()
        except Exception:                                       # noqa: BLE001 - policy trouble keeps the compiled value
            return fallback
        return value if type(value) is int and low <= value <= high else fallback

    def max_pending(self):
        return self._hooked(self.pending_policy, MAX_PENDING, 1, 4096)

    def max_per_client(self):
        return self._hooked(self.per_client_policy, MAX_PER_CLIENT, 1, 1024)

    def __init__(self, path, *, clock=time.time):
        self.clock, self._lock = clock, threading.RLock()
        path = Path(path)
        parent = path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or parent.st_mode & 0o077):
            raise OSError("queue_parent_not_private")
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        self._fd, self.db = fd, None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077):
                raise OSError("queue_file_not_private")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
            actual = path.lstat()
            if (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino):
                raise OSError("queue_file_replaced")
            self.db.row_factory = sqlite3.Row
            self.db.execute("pragma secure_delete=on")
            self._initialize()
        except BaseException:
            if self.db is not None:
                self.db.close()
            os.close(fd)
            self._fd = None
            raise

    def _initialize(self):
        self.db.execute("""create table if not exists queued_jobs(
          id text primary key, client text not null, device text not null,
          workspace text not null, recipe text not null, args text not null,
          created real not null, expires real not null, state text not null,
          reason text, job_id text)""")
        # Restart is never proof that a dispatch did not reach the broker.
        self.db.execute("update queued_jobs set state='held', reason='dispatch_outcome_unknown' where state='dispatching'")
        self.db.execute("update queued_jobs set state='held', reason='fresh_authorization_required' where state='queued'")

    def close(self):
        with self._lock:
            if self._fd is not None:
                self.db.close()
                os.close(self._fd)
                self._fd = None

    def pending(self, client, device, ident):
        """Used only by the in-process retry coordinator."""
        row = self.status(client, device, ident)
        return row["state"] == "queued" and self.clock() < row["expires"]

    @staticmethod
    def _identity(client, device):
        if (type(client) is not str or not CLIENT.fullmatch(client)
                or type(device) is not str or not CLIENT.fullmatch(device)):
            raise QueueError("queue_identity_invalid")

    def _expire(self):
        now = self.clock()
        self.db.execute("update queued_jobs set state='expired', reason='queue_expired' "
                        "where state in ('queued','held') and reason is not 'dispatch_outcome_unknown' and expires<=?", (now,))
        # Expiry releases queue capacity but never permits uncertain replay.
        self.db.execute("update queued_jobs set state='uncertain',args='[]' "
                        "where state='held' and reason='dispatch_outcome_unknown' and expires<=?", (now,))
        terminal = "state in ('cancelled','expired','submitted','refused','uncertain')"
        self.db.execute("update queued_jobs set args='[]' where " + terminal + " and args!='[]'")
        self.db.execute("delete from queued_jobs where " + terminal + " and created<?", (now - 86400,))
        self.db.execute("delete from queued_jobs where id in (select id from queued_jobs where " + terminal +
                        " order by created desc,id desc limit -1 offset ?)", (MAX_HISTORY,))

    def submit(self, client, device, workspace, recipe, args, *, projects):
        self._identity(client, device)
        if (type(workspace) is not str or not NAME.fullmatch(workspace)
                or type(recipe) is not str or recipe not in ALLOWED):
            raise QueueError("queue_recipe_or_workspace_refused")
        if type(args) is not list or any(type(arg) is not str for arg in args):
            raise QueueError("queue_arguments_invalid")
        try:
            runner.build_argv(recipe, args, str(Path(projects) / workspace))
        except runner.RunnerError as error:
            raise QueueError(error.code) from None
        raw = json.dumps(args, ensure_ascii=True)
        if len(raw) > 8192:
            raise QueueError("queue_arguments_invalid")
        with self._lock:
            self._expire()
            where = "where state in ('queued','dispatching','held')"
            if self.db.execute("select count(*) from queued_jobs " + where).fetchone()[0] >= self.max_pending():
                raise QueueError("queue_full")
            if self.db.execute("select count(*) from queued_jobs " + where + " and client=? and device=?",
                               (client, device)).fetchone()[0] >= self.max_per_client():
                raise QueueError("client_queue_full")
            ident, now = secrets.token_hex(16), self.clock()
            self.db.execute("insert into queued_jobs values(?,?,?,?,?,?,?,?,?,?,?)",
                            (ident, client, device, workspace, recipe, raw, now, now+TTL, "queued", None, None))
            return self.status(client, device, ident)

    def _row(self, client, device, ident):
        self._identity(client, device)
        if type(ident) is not str or not ID.fullmatch(ident):
            raise QueueError("queue_job_not_found")
        row = self.db.execute("select * from queued_jobs where id=? and client=? and device=?",
                              (ident, client, device)).fetchone()
        if row is None:
            raise QueueError("queue_job_not_found")
        return row

    @staticmethod
    def _view(row):
        return {key: row[key] for key in ("id", "workspace", "recipe", "created", "expires", "state", "reason", "job_id")}

    def waiting(self):
        """Dev54 view: queued, dispatching or held requests of every client (no arguments). Read-only: it never runs
        expiry housekeeping; requests already past their expiry are left out exactly as ``_expire`` would treat them."""
        with self._lock:
            rows = self.db.execute("select client,workspace,recipe,created,state,reason from queued_jobs "
                                   "where state='dispatching' or (state in ('queued','held') and expires>?) "
                                   "order by created", (self.clock(),)).fetchall()
            return [dict(zip(("client", "workspace", "recipe", "created", "state", "reason"), tuple(r))) for r in rows]

    def status(self, client, device, ident):
        with self._lock:
            self._expire()
            return self._view(self._row(client, device, ident))

    def cancel(self, client, device, ident):
        with self._lock:
            self._expire()
            row = self._row(client, device, ident)
            if row["state"] == "queued" or (row["state"] == "held" and row["reason"] == "fresh_authorization_required"):
                self.db.execute("update queued_jobs set state='cancelled',reason=null where id=?", (ident,))
            return self.status(client, device, ident)

    def attempt(self, client, device, ident, *, authorize, dispatch):
        """One attempt, with current authority and definitive busy-only retry.

        authorize(row) must verify a current write credential, the enrolled
        identity and workspace. dispatch(row) must repeat normal broker checks.
        A transport timeout may mean a real job started: hold the row.
        """
        with self._lock:
            self._expire()
            row = self._row(client, device, ident)
            if not (row["state"] == "queued" or
                    (row["state"] == "held" and row["reason"] == "fresh_authorization_required")):
                return self._view(row)
            # Mark before releasing the lock; competing dispatchers and cancel
            # cannot treat an in-flight request as an unstarted request.
            self.db.execute("update queued_jobs set state='dispatching',reason=null where id=?", (ident,))
            request = dict(row, args=json.loads(row["args"]))
        try:
            authorize(request)
        except Exception:
            state, reason, job = "refused", "queue_authorization_invalid", None
        else:
            try:
                if self.clock() >= row["expires"]:
                    raise QueueError("queue_expired")
                result = dispatch(request)
                job = result.get("job_id") if type(result) is dict else None
                if type(job) is not str or not ID.fullmatch(job):
                    raise QueueError("dispatch_outcome_unknown")
                state, reason = "submitted", None
            except Exception as error:
                code = getattr(error, "code", "")
                if code in RETRY:
                    state, reason, job = "queued", code, None
                elif code == "queue_expired":
                    state, reason, job = "expired", code, None
                else:
                    state, reason, job = "held", "dispatch_outcome_unknown", None
        with self._lock:
            self.db.execute("update queued_jobs set state=?,reason=?,job_id=? where id=?",
                            (state, reason, job, ident))
            return self.status(client, device, ident)

class Dispatcher:
    """Retry explicitly submitted work with a live in-memory session only."""
    def __init__(self, queue, *, interval=2.0):
        self.queue, self.interval = queue, interval
        self._lock = threading.Lock()
        self._pending = {}
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        with self._lock:
            if self._thread is not None or self._stop.is_set():
                return
            self._thread = threading.Thread(target=self._loop, name="stynpilot-job-queue", daemon=True)
            self._thread.start()

    def register(self, client, device, ident, *, authorize, dispatch):
        key = (client, device, ident)
        with self._lock:
            if self._stop.is_set():
                return False
            limit = self.queue.max_pending() if hasattr(self, "queue") and hasattr(self.queue, "max_pending") \
                else MAX_PENDING
            if key not in self._pending and len(self._pending) >= limit:
                return False
            self._pending[key] = (authorize, dispatch)
            return True

    def forget(self, client, device, ident):
        with self._lock:
            self._pending.pop((client, device, ident), None)

    def tick(self):
        with self._lock:
            items = list(self._pending.items())
        for key, callbacks in items:
            if self._stop.is_set():
                return
            with self._lock:
                if self._pending.get(key) is not callbacks:
                    continue
            try:
                row = self.queue.status(*key)
                if row["state"] == "dispatching":
                    continue
                if row["state"] == "queued":
                    authorize, dispatch = callbacks
                    def checked(request):
                        if self._stop.is_set():
                            raise QueueError("queue_dispatcher_stopping")
                        authorize(request)
                    result = self.queue.attempt(*key, authorize=checked, dispatch=dispatch)
                    if result["state"] in ("queued", "dispatching"):
                        continue
            except Exception:
                # Unexpected faults never cause blind replay.
                pass
            with self._lock:
                if self._pending.get(key) is callbacks:
                    self._pending.pop(key, None)

    def _loop(self):
        while not self._stop.wait(self.interval):
            self.tick()

    def stop(self, timeout=5):
        self._stop.set()
        with self._lock:
            self._pending.clear()
            thread = self._thread
        if thread is not None:
            thread.join(timeout)
        return thread is None or not thread.is_alive()
