"""The owner's approval queue for YELLOW requests (standard library only).

An AI files a request; it waits here until the owner decides on his phone (G5), and
the executor (G4) runs only an *approved* request's exact stored plan. This module:

- stores the exact validated plan with its SHA-256; the request ID IS that hash;
- deduplicates by *what* is asked ("install htop on this device"): while such a request
  is pending, asking again (by any assistant, at any later second) returns the original
  request with its original exact plan and original expiry. Nothing is extended or
  re-hashed. Client-scoped workspace requests also bind the exact actor and plan.
  Once it is decided or expired, a new ask files a new request;
- never approves anything: there is no AI-facing way to change a request's state;
- expires requests whose plan has expired;
- limits each AI client to a few pending requests, so a runaway assistant can't flood
  the owner's phone;
- records which enrolled client asked, so separate assistants stay distinguishable.

The database is a private file (0600, private folder), like the pairing database.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

STATES = ("pending", "approved", "denied", "expired", "running", "done", "failed", "needs_owner_intervention",
          "superseded", "withdrawn")
# The only legal moves. Owner-side code only: there is no AI-facing way to call transition().
_MOVES = {"pending": ("approved", "denied", "superseded"), "approved": ("running", "needs_owner_intervention"),
          "running": ("done", "failed", "needs_owner_intervention")}
_SAFE_RESULT = ("ok", "stopped", "installed", "rollback_id", "restored", "restored_from_backup", "changed_anything",
                "not_restored", "needs_owner_intervention", "denied_by_owner", "backup_scope", "limits",
                "pending", "started", "rolled_back", "from_version", "to_version", "notes", "config_preserved",
                "action", "workspace", "entries", "skipped", "runner_user", "enabled", "selftest",
                "enrollment_open", "label", "kid", "passkeys_active",
                "side", "mode", "restore", "generation", "rotation", "progress", "reencrypted", "left_with_old_key", "moved_unreadable",
                "generations_kept", "owner_side_authorized", "finished_later",
                "source_commit", "source_tree", "plan_sha256", "snapshot_commit",
                "service_account", "configured", "expires", "previous_provider_revocation",
                "steps", "completed", "total", "manifest_sha256", "resumable", "superseded_by",
                "approval_spent", "release_state", "abandoned_because")
KINDS = ("install", "rollback", "upgrade", "runner", "passkey", "release", "backup")
MAX_PENDING_PER_CLIENT = 5
DEFERRED_PER_CLIENT = 8               # Dev64-F: at most one full batch (batch.MAX_STEPS) waits per assistant
_REQUEST_ID = re.compile(r"[a-f0-9]{64}\Z")
# Requests that carry the filing client: deduplicated per exact operation (two different pushes are two requests; the
# same push filed twice is one) and visible only to their filer and the owner. Dev39 review B1.
_CLIENT_SCOPED = frozenset({"deckplay_checkout", "workspace_access", "project_access", "gitlab_service_credential", "gitlab_service_revoke",
                            "repository_archive_share", "batch", "repo_push", "lab_enroll", "policy_envelope", "repository_authorize",
                            "repository_revoke", "repository_suspend", "repository_resume", "deckplay_publish",
                            "local_ai_contain", "local_ai_contain_rollback", "local_ai_runtime", "power_change", "power_button", "repository_mirror_sync",
                            "publish_destination", "publish_destination_remove", "project_publish", "owner_stop",
                            "mirror_destination", "board_enroll", "tool_install", "foreign_install", "foreign_recovery",
                            "forgejo_mirror_add", "forgejo_mirror_remove", "forgejo_merge"})


class RequestError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def request_id(payload):
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest(), canonical


class RequestStore:
    SCHEMA = 1

    def __init__(self, path, *, clock=time.time):
        target = Path(path)
        if not target.is_absolute():
            raise RequestError("absolute_path_required")
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        parent = os.lstat(target.parent)
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077 or target.parent.is_symlink():
            raise RequestError("folder_not_private")
        if target.exists() or target.is_symlink():
            info = os.lstat(target)
            if target.is_symlink() or not target.is_file() or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise RequestError("file_not_private")
        else:
            os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600))
        self.path, self.clock, self._lock = str(target), clock, threading.Lock()
        with self._tx() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > self.SCHEMA:
                raise RequestError("store_newer_than_program")
            if version == 0:
                db.execute("""CREATE TABLE requests (
                    request_id TEXT PRIMARY KEY, logical_key TEXT NOT NULL, kind TEXT NOT NULL, software TEXT NOT NULL,
                    device TEXT NOT NULL, owner TEXT NOT NULL, client TEXT NOT NULL, client_name TEXT NOT NULL,
                    payload TEXT NOT NULL, summary TEXT NOT NULL,
                    state TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL,
                    decided REAL, result TEXT)""")
                db.execute("CREATE INDEX requests_logical ON requests(logical_key, state)")
                db.execute("PRAGMA user_version = %d" % self.SCHEMA)
            # Additive table: older releases can still read the existing request schema after rollback.
            db.execute("""CREATE TABLE IF NOT EXISTS install_previews (
                request_id TEXT PRIMARY KEY, attempt TEXT NOT NULL,
                state TEXT NOT NULL, updated REAL NOT NULL, detail TEXT NOT NULL)""")
            # Dev64-F (additive, rollback-safe): requests an assistant moved to the owner's daily grouped approval.
            db.execute("""CREATE TABLE IF NOT EXISTS deferred (
                id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, device TEXT NOT NULL, client TEXT NOT NULL,
                client_name TEXT NOT NULL, kind TEXT NOT NULL, software TEXT NOT NULL, payload TEXT NOT NULL,
                summary TEXT NOT NULL, created REAL NOT NULL, state TEXT NOT NULL, filed_rid TEXT, note TEXT)""")

    def pending_for_client(self, *, owner, device, client):
        """List only the caller's own pending requests, without exposing stored payloads."""
        with self._tx() as db:
            self._expire(db)
            return [self._receipt(row) for row in db.execute(
                "SELECT * FROM requests WHERE owner=? AND device=? AND client=? AND state='pending' "
                "ORDER BY created LIMIT 100", (owner, device, client)).fetchall()]

    def withdraw(self, request_id_value, *, owner, device, client):
        """A proposer may withdraw ONLY its own pending request. Never approves, denies or interrupts an install."""
        if type(request_id_value) is not str or not _REQUEST_ID.fullmatch(request_id_value):
            raise RequestError("unknown_request")
        with self._tx() as db:
            self._expire(db)
            row = db.execute("SELECT * FROM requests WHERE request_id=? AND owner=? AND device=? AND client=?",
                             (request_id_value, owner, device, client)).fetchone()
            if row is None:
                raise RequestError("unknown_request")
            if row["state"] != "pending":
                raise RequestError("request_not_pending")
            db.execute("UPDATE requests SET state='withdrawn', decided=? WHERE request_id=? AND state='pending'",
                       (self.clock(), request_id_value))
            db.execute("UPDATE install_previews SET state='withdrawn', updated=?, detail='request_withdrawn' "
                       "WHERE request_id=?", (self.clock(), request_id_value))
            return {"request_id": request_id_value, "state": "withdrawn", "kind": row["kind"],
                    "changed_anything": False}

    # -- Dev64-F: daily grouped approval -----------------------------------------------------------------------------
    def defer(self, request_id_value, *, owner, device, client, batchable):
        """Move the caller's OWN pending request to the daily grouped approval. The single request is withdrawn (it can
        no longer be approved alone); its exact payload, minus expiry, waits here. ``batchable(kind, payload)`` says
        whether it may ever be a batch step (credentials typed on the phone, installs of AI-named packages, releases
        and the like may not, and stay single requests)."""
        if type(request_id_value) is not str or not _REQUEST_ID.fullmatch(request_id_value):
            raise RequestError("unknown_request")
        with self._tx() as db:
            self._expire(db)
            row = db.execute("SELECT * FROM requests WHERE request_id=? AND owner=? AND device=? AND client=?",
                             (request_id_value, owner, device, client)).fetchone()
            if row is None:
                raise RequestError("unknown_request")
            if row["state"] != "pending":
                raise RequestError("request_not_pending")
            payload = json.loads(row["payload"])
            payload.pop("expires_at", None)
            if not batchable(row["kind"], payload):
                raise RequestError("request_cannot_wait_for_the_daily_approval")
            queued = db.execute("SELECT COUNT(*) FROM deferred WHERE client=? AND state IN ('queued','filed')",
                                (client,)).fetchone()[0]
            if queued >= DEFERRED_PER_CLIENT:
                raise RequestError("daily_approval_list_full")
            canonical = json.dumps(payload, sort_keys=True)
            same = db.execute("SELECT id FROM deferred WHERE client=? AND state IN ('queued','filed') AND payload=?",
                              (client, canonical)).fetchone()
            db.execute("UPDATE requests SET state='withdrawn', decided=? WHERE request_id=? AND state='pending'",
                       (self.clock(), request_id_value))
            if same is not None:
                return {"deferred_id": same["id"], "request_id": request_id_value, "state": "queued", "duplicate": True}
            cur = db.execute("INSERT INTO deferred (owner, device, client, client_name, kind, software, payload, summary,"
                             " created, state) VALUES (?,?,?,?,?,?,?,?,?, 'queued')",
                             (owner, device, client, row["client_name"], row["kind"], row["software"], canonical,
                              row["summary"], self.clock()))
            return {"deferred_id": cur.lastrowid, "request_id": request_id_value, "state": "queued"}

    def deferred(self, *, owner, device, client):
        with self._tx() as db:
            return [{"deferred_id": r["id"], "kind": r["kind"], "software": r["software"], "state": r["state"],
                     "summary": json.loads(r["summary"]), "filed_request": r["filed_rid"], "note": r["note"],
                     "created": int(r["created"])}
                    for r in db.execute("SELECT * FROM deferred WHERE owner=? AND device=? AND client=? "
                                        "ORDER BY id DESC LIMIT 50", (owner, device, client))]

    def drop_deferred(self, deferred_id, *, owner, device, client):
        if type(deferred_id) is not int:
            raise RequestError("unknown_request")
        with self._tx() as db:
            changed = db.execute("UPDATE deferred SET state='dropped', note='dropped_by_assistant' WHERE id=? AND "
                                 "owner=? AND device=? AND client=? AND state='queued'",
                                 (deferred_id, owner, device, client)).rowcount
        if changed != 1:
            raise RequestError("deferred_request_not_queued")
        return {"deferred_id": deferred_id, "state": "dropped"}

    def daily_groups(self):
        """Owner side: settle what earlier daily approvals became, then the queued items per (owner, device, client).
        A filed request that expired, was withdrawn or replaced waits for the next day again; one the owner denied is
        dropped; one the owner approved is finished (its own result lives on the filed request)."""
        with self._tx() as db:
            self._expire(db)
            for r in db.execute("SELECT id, filed_rid FROM deferred WHERE state='filed'").fetchall():
                row = db.execute("SELECT state FROM requests WHERE request_id=?", (r["filed_rid"],)).fetchone()
                state = row["state"] if row else "expired"
                if state == "pending":
                    continue
                if state in ("expired", "withdrawn", "superseded"):
                    db.execute("UPDATE deferred SET state='queued', filed_rid=NULL, note=? WHERE id=?",
                               ("not_approved_in_time_waiting_for_next_day", r["id"]))
                elif state == "denied":
                    db.execute("UPDATE deferred SET state='dropped', note='denied_by_owner' WHERE id=?", (r["id"],))
                else:
                    db.execute("UPDATE deferred SET state='finished', note=? WHERE id=?", (state, r["id"]))
            groups = {}
            for r in db.execute("SELECT * FROM deferred WHERE state='queued' ORDER BY id").fetchall():
                groups.setdefault((r["owner"], r["device"], r["client"], r["client_name"]), []).append(
                    {"id": r["id"], "kind": r["kind"], "software": r["software"], "payload": json.loads(r["payload"])})
            return groups

    def mark_deferred(self, ids, state, *, filed_rid=None, note=None):
        if state not in ("filed", "dropped") or (state == "filed") != (filed_rid is not None):
            raise RequestError("invalid_request")
        with self._tx() as db:
            for item in ids:
                db.execute("UPDATE deferred SET state=?, filed_rid=?, note=? WHERE id=? AND state='queued'",
                           (state, filed_rid, note, item))

    def preview_begin(self, rid, attempt):
        with self._tx() as db:
            self._expire(db)
            row = db.execute("SELECT kind, state FROM requests WHERE request_id=?", (rid,)).fetchone()
            if row is None or row["kind"] != "install" or row["state"] != "pending":
                raise RequestError("request_not_pending")
            db.execute("DELETE FROM install_previews WHERE request_id IN "
                       "(SELECT request_id FROM requests WHERE state!='pending') AND updated<?",
                       (self.clock() - 86400,))
            db.execute("INSERT INTO install_previews VALUES (?,?, 'preparing', ?, '') "
                       "ON CONFLICT(request_id) DO UPDATE SET attempt=excluded.attempt, state='preparing', "
                       "updated=excluded.updated, detail=''", (rid, attempt, self.clock()))

    def preview_finish(self, rid, attempt, state, detail=""):
        if state not in ("ready", "failed", "interrupted"):
            raise RequestError("invalid_preview_state")
        with self._tx() as db:
            self._expire(db)
            changed = db.execute("UPDATE install_previews SET state=?,updated=?,detail=? "
                                 "WHERE request_id=? AND attempt=? AND state='preparing' "
                                 "AND EXISTS(SELECT 1 FROM requests WHERE request_id=? AND state='pending')",
                                 (state, self.clock(), detail[:100], rid, attempt, rid)).rowcount
            return changed == 1

    def preview_status(self, rid):
        with self._tx() as db:
            row = db.execute("SELECT state,updated,detail FROM install_previews WHERE request_id=?", (rid,)).fetchone()
            return dict(row) if row else None

    def recover_previews(self):
        """On owner service restart, never treat an old inspection/challenge as fresh approval evidence."""
        with self._tx() as db:
            db.execute("UPDATE install_previews SET state='interrupted', updated=?, detail='owner_service_restarted' "
                       "WHERE state IN ('preparing','ready')", (self.clock(),))

    @contextmanager
    def _tx(self):
        with self._lock:
            db = sqlite3.connect(self.path, isolation_level=None, timeout=10)
            db.row_factory = sqlite3.Row
            try:
                db.execute("BEGIN IMMEDIATE")
                try:
                    yield db
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
                db.execute("COMMIT")
            finally:
                db.close()

    def _expire(self, db):
        db.execute("UPDATE requests SET state='expired' WHERE state='pending' AND expires<=?", (self.clock(),))
        db.execute("UPDATE install_previews SET state='interrupted', updated=?, detail='request_expired' "
                   "WHERE state IN ('preparing','ready') AND request_id IN "
                   "(SELECT request_id FROM requests WHERE state='expired')", (self.clock(),))

    def submit(self, *, kind, software, device, owner, proposer, payload, summary, expires):
        """File a request. Returns (receipt, created_new). Idempotent for the same payload."""
        if kind not in KINDS or type(summary) is not list or not all(type(s) is str for s in summary):
            raise RequestError("invalid_request")
        if type(expires) not in (int, float) or expires <= self.clock():
            raise RequestError("expired")
        rid, canonical = request_id(payload)
        logical = "%s|%s|%s|%s" % (kind, software, owner, device)
        scoped = kind == "runner" and payload.get("action") in _CLIENT_SCOPED
        if scoped:
            if payload.get("client") != proposer.client:
                raise RequestError("request_conflict")
            logical += "|" + request_id({k: v for k, v in payload.items() if k != "expires_at"})[0]
        if kind == "backup" and payload.get("action") == "restore_root":
            # Different archives, security states and scopes must never return another pending request's receipt.
            logical += "|" + request_id({k: v for k, v in payload.items() if k != "expires_at"})[0]
        with self._tx() as db:
            self._expire(db)
            same = db.execute("SELECT * FROM requests WHERE logical_key=? AND state='pending' "
                              "ORDER BY created LIMIT 1", (logical,)).fetchone()
            if same is not None:
                return self._receipt(same), False        # original plan, original expiry
            row = db.execute("SELECT * FROM requests WHERE request_id=?", (rid,)).fetchone()
            if row is not None:
                if row["owner"] != owner or row["device"] != device or (scoped and row["client"] != proposer.client):
                    raise RequestError("request_conflict")
                return self._receipt(row), False
            pending = db.execute("SELECT COUNT(*) FROM requests WHERE client=? AND state='pending'",
                                 (proposer.client,)).fetchone()[0]
            if pending >= MAX_PENDING_PER_CLIENT:
                raise RequestError("too_many_pending_requests")
            db.execute("INSERT INTO requests (request_id, logical_key, kind, software, device, owner, client, "
                       "client_name, payload, summary, state, created, expires) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (rid, logical, kind, software, device, owner, proposer.client, proposer.name, canonical,
                        json.dumps(summary[:16]), "pending", self.clock(), float(expires)))
            return self._receipt(db.execute("SELECT * FROM requests WHERE request_id=?", (rid,)).fetchone()), True

    def submit_batch(self, *, device, owner, proposer, payload, summary, expires):
        """File ONE batch request built from this client's own pending requests, atomically: every replaced request
        must still be pending, must be this client's, and must be exactly one of the batch's steps (its payload
        minus expiry). The replaced requests become 'superseded' and can no longer be approved on their own."""
        if type(summary) is not list or not all(type(s) is str for s in summary):
            raise RequestError("invalid_request")
        if type(expires) not in (int, float) or expires <= self.clock():
            raise RequestError("expired")
        steps, replaced = payload.get("operations"), payload.get("supersedes")
        if (payload.get("kind") != "runner" or payload.get("action") != "batch" or type(steps) is not list
                or type(replaced) is not list or len(replaced) != len(set(replaced))):
            raise RequestError("invalid_request")
        rid, canonical = request_id(payload)
        wanted = [json.dumps(step, sort_keys=True) for step in steps]
        with self._tx() as db:
            self._expire(db)
            row = db.execute("SELECT * FROM requests WHERE request_id=?", (rid,)).fetchone()
            if row is not None:
                if row["owner"] != owner or row["device"] != device or row["client"] != proposer.client:
                    raise RequestError("request_conflict")
                return self._receipt(row), False
            for old in replaced:
                row = db.execute("SELECT * FROM requests WHERE request_id=?", (old,)).fetchone()
                if (row is None or row["state"] != "pending" or row["owner"] != owner or row["device"] != device
                        or row["client"] != proposer.client or row["kind"] not in ("runner", "install")):
                    raise RequestError("batch_request_not_replaceable")
                single = json.loads(row["payload"])
                single.pop("expires_at", None)
                if json.dumps(single, sort_keys=True) not in wanted:
                    raise RequestError("batch_request_not_replaceable")
            pending = db.execute("SELECT COUNT(*) FROM requests WHERE client=? AND state='pending'",
                                 (proposer.client,)).fetchone()[0]
            if pending - len(replaced) >= MAX_PENDING_PER_CLIENT:
                raise RequestError("too_many_pending_requests")
            db.execute("INSERT INTO requests (request_id, logical_key, kind, software, device, owner, client, "
                       "client_name, payload, summary, state, created, expires) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (rid, "runner|batch|%s|%s|%s" % (owner, device, rid), "runner", "batch", device, owner,
                        proposer.client, proposer.name, canonical, json.dumps(summary[:72]), "pending", self.clock(),
                        float(expires)))
            for old in replaced:
                db.execute("UPDATE requests SET state='superseded', decided=?, result=? WHERE request_id=? AND state='pending'",
                           (self.clock(), json.dumps({"superseded_by": rid}), old))
            return self._receipt(db.execute("SELECT * FROM requests WHERE request_id=?", (rid,)).fetchone()), True

    def status(self, request_id_value, *, owner, device, client=None):
        """Client-scoped requests are visible only to their filer and the owner phone flow."""
        if type(request_id_value) is not str or not _REQUEST_ID.fullmatch(request_id_value):
            raise RequestError("unknown_request")
        with self._tx() as db:
            self._expire(db)
            row = db.execute("SELECT * FROM requests WHERE request_id=?", (request_id_value,)).fetchone()
        if row is None or row["owner"] != owner or row["device"] != device:
            raise RequestError("unknown_request")      # never reveal another owner's requests
        if (client is not None and row["kind"] == "runner" and row["client"] != client
                and json.loads(row["payload"]).get("action") in _CLIENT_SCOPED):
            raise RequestError("unknown_request")
        return self._receipt(row)

    def filed_by(self, request_id_value, *, owner, device):
        """Dev62: (kind, client) of one request of this owner and device, for actions only its filer may take."""
        if type(request_id_value) is not str or not _REQUEST_ID.fullmatch(request_id_value):
            raise RequestError("unknown_request")
        with self._tx() as db:
            row = db.execute("SELECT kind, client, owner, device FROM requests WHERE request_id=?",
                             (request_id_value,)).fetchone()
        if row is None or row["owner"] != owner or row["device"] != device:
            raise RequestError("unknown_request")
        return row["kind"], row["client"]

    def transition(self, request_id_value, from_state, to_state, *, result=None):
        """Owner-side compare-and-set. True if the move happened; False if the request was not in
        ``from_state`` (so two clicks or a replay can never decide twice). Illegal moves raise."""
        if type(request_id_value) is not str or not _REQUEST_ID.fullmatch(request_id_value):
            raise RequestError("unknown_request")
        if to_state not in _MOVES.get(from_state, ()):
            raise RequestError("illegal_transition")
        safe = None if result is None else json.dumps({k: result[k] for k in _SAFE_RESULT if k in result},
                                                      sort_keys=True)
        with self._tx() as db:
            self._expire(db)
            row = db.execute("SELECT state FROM requests WHERE request_id=?", (request_id_value,)).fetchone()
            if row is None:
                raise RequestError("unknown_request")
            if row["state"] != from_state:
                return False
            db.execute("UPDATE requests SET state=?, decided=COALESCE(decided, ?), result=COALESCE(?, result) "
                       "WHERE request_id=?", (to_state, self.clock(), safe, request_id_value))
            return True

    @staticmethod
    def _interrupted_root_rotation(row):
        try:
            payload = json.loads(row["payload"])
            result = json.loads(row["result"] or "{}")
        except (ValueError, TypeError):
            return False
        if not isinstance(payload, dict) or not isinstance(result, dict):
            return False
        if payload.get("action") != "rotate_key" or payload.get("side") != "root" or payload.get("kind") != "backup":
            return False
        if row["state"] == "failed":
            return result.get("action") == "rotate_key" and result.get("side") == "root" and result.get("rotation") == "in_progress"
        return row["state"] == "needs_owner_intervention" and result.get("stopped") in (
            "unexpected_error_owner_must_verify", "installer_unreachable_owner_must_verify",
            "installer_state_unknown_owner_must_verify", "interrupted_by_restart_or_crash")

    def interrupted_rotations(self):
        """Include uncertain owner receipts when the installer connection died mid-rotation."""
        with self._tx() as db:
            rows = db.execute("SELECT request_id, payload, state, result FROM requests "
                              "WHERE kind='backup' AND state IN ('failed','needs_owner_intervention')")
            return [row["request_id"] for row in rows if self._interrupted_root_rotation(row)]

    def settle_rotation(self, request_id_value, to_state, result):
        """Correct only this interrupted root rotation, from the installer's verified terminal result."""
        if (result.get("action") != "rotate_key" or result.get("side") != "root" or
                (to_state, result.get("rotation"), result.get("ok")) not in
                (("done", "completed", True), ("failed", "failed", False))):
            raise RequestError("illegal_transition")
        safe = json.dumps({k: result[k] for k in _SAFE_RESULT if k in result}, sort_keys=True)
        with self._tx() as db:
            row = db.execute("SELECT payload, state, result FROM requests WHERE kind='backup' AND request_id=?",
                             (request_id_value,)).fetchone()
            if row is None or not self._interrupted_root_rotation(row):
                return False
            db.execute("UPDATE requests SET state=?, result=? WHERE request_id=?", (to_state, safe, request_id_value))
            return True

    def unsettled_restores(self):
        with self._tx() as db:
            rows = db.execute("SELECT request_id,payload FROM requests WHERE kind='backup' "
                              "AND state IN ('approved','running','needs_owner_intervention')")
            return [row["request_id"] for row in rows if json.loads(row["payload"]).get("action") == "restore_root"]

    def settle_restore(self, rid, record):
        """Only a matching terminal installer decision can correct an interrupted owner receipt."""
        result = record.get("result") or {}
        state = record.get("state")
        if (result.get("action") != "restore_root" or result.get("side") != "root"
                or (state, result.get("ok"), result.get("restore")) not in
                   (("done", True, "done"), ("failed", False, "rolled_back"),
                    ("needs_owner_intervention", False, "safe_recovery"))):
            return False
        with self._tx() as db:
            row = db.execute("SELECT payload FROM requests WHERE request_id=? AND kind='backup' "
                             "AND state IN ('approved','running','needs_owner_intervention')", (rid,)).fetchone()
            if row is None:
                return False
            payload = json.loads(row["payload"])
            if (request_id(payload)[0] != rid or payload.get("action") != "restore_root" or payload.get("side") != "root"
                    or (state != "needs_owner_intervention" and result.get("generation") != payload["generation"])):
                return False
            safe = json.dumps({k: result[k] for k in _SAFE_RESULT if k in result}, sort_keys=True)
            db.execute("UPDATE requests SET state=?, result=? WHERE request_id=?", (state, safe, rid))
            return True

    def in_flight(self):
        with self._tx() as db:
            return [r["request_id"] for r in db.execute(
                "SELECT request_id FROM requests WHERE state IN ('approved','running') ORDER BY created")]

    def recover_interrupted(self):
        """After a restart: anything approved or running may have changed the machine, so it is marked
        for the owner instead of being retried or silently reported as pending/running."""
        with self._tx() as db:
            rows = db.execute("SELECT request_id FROM requests WHERE state IN ('approved','running')").fetchall()
            for row in rows:
                db.execute("UPDATE requests SET state='needs_owner_intervention', result=? WHERE request_id=?",
                           (json.dumps({"ok": False, "stopped": "interrupted_by_restart_or_crash",
                                        "needs_owner_intervention": True}), row["request_id"]))
            return [row["request_id"] for row in rows]

    @staticmethod
    def _receipt(row):
        receipt = {"request_id": row["request_id"], "kind": row["kind"], "software": row["software"],
                   "state": row["state"], "requested_by": row["client_name"],
                   "summary": json.loads(row["summary"]), "expires_at": int(row["expires"]),
                   "approved_by_ai": False}
        if row["result"]:
            receipt["result"] = json.loads(row["result"])
        return receipt

    def completed(self, action):
        """Owner-side replay: (request_id, decided, payload) of DONE runner requests for one action, in the order the
        owner DECIDED them (review B3: never creation order). Each carries its durable receipt ID and decision time."""
        with self._tx() as db:
            rows = db.execute("SELECT request_id, decided, payload FROM requests WHERE kind='runner' AND state='done' "
                              "AND decided IS NOT NULL ORDER BY decided, request_id").fetchall()
        found = [(row["request_id"], row["decided"], json.loads(row["payload"])) for row in rows]
        return [item for item in found if item[2].get("action") == action]

    def decision_time(self, request_id_value):
        """The owner's decision time for one request (None if undecided)."""
        with self._tx() as db:
            row = db.execute("SELECT decided FROM requests WHERE request_id=?", (request_id_value,)).fetchone()
        return None if row is None else row["decided"]

    def payload(self, request_id_value):
        """The exact stored payload, for the owner's approval page and the executor (never for AIs)."""
        with self._tx() as db:
            row = db.execute("SELECT payload FROM requests WHERE request_id=?", (request_id_value,)).fetchone()
        return None if row is None else json.loads(row["payload"])
