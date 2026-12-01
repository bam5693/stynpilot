"""Dev46: one reusable, root-held book of owner-approved scoped grants.

A grant lets ONE assistant run a fixed set of operations on a fixed set of named targets, each pinned by a digest,
for a bounded number of days, bound to the assistant's current authority (its authorization generation as seen by
the owner service). Approval needs the owner's passkey (checked by the executor). Each later operation is admitted
only while the grant is active, unsuspended, unexpired, the authority and digest still match and delegated
automation is enabled; every admission and outcome is recorded. Adapters (desktop applications, and later others)
supply their own target pattern, operations and wording; the bookkeeping is shared.
"""
from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, timezone

from .automation_policy import require_enabled
from .software_profiles import CLIENT, MAX_DAYS, MODES, SHA256, ProfileError

AUDIT = re.compile(r"[a-f0-9]{32}\Z")
OUTCOME = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")


class GrantBook:
    def __init__(self, runs, prefix, *, action, name, target, operations, max_targets=12, extra_grant_keys=()):
        if not re.fullmatch(r"[a-z][a-z_]{0,30}", prefix):
            raise ValueError("bad grant book prefix")
        self.runs, self.prefix, self.action, self.name = runs, prefix, action, name
        self.target, self.operations, self.max_targets = target, tuple(operations), max_targets
        self.extra_grant_keys = frozenset(extra_grant_keys)        # e.g. adapter definitions shown to the owner
        with runs._tx() as db:
            db.execute("CREATE TABLE IF NOT EXISTS %s_policy (id INTEGER PRIMARY KEY CHECK(id=1), "
                       "revision INTEGER NOT NULL, suspended INTEGER NOT NULL)" % prefix)
            db.execute("INSERT OR IGNORE INTO %s_policy VALUES (1, 0, 0)" % prefix)
            db.execute("CREATE TABLE IF NOT EXISTS %s_grants (client TEXT PRIMARY KEY, expires REAL NOT NULL, "
                       "approval TEXT NOT NULL, authority TEXT NOT NULL, targets TEXT NOT NULL, "
                       "operations TEXT NOT NULL)" % prefix)
            db.execute("CREATE TABLE IF NOT EXISTS %s_history (id TEXT PRIMARY KEY, started REAL NOT NULL, "
                       "client TEXT NOT NULL, approval TEXT NOT NULL, target TEXT NOT NULL, operation TEXT NOT NULL, "
                       "outcome TEXT NOT NULL)" % prefix)

    def _require(self, ok, code=None):
        if not ok:
            raise ProfileError(code or self.action + "_invalid")

    def valid_target(self, value):
        return type(value) is str and bool(self.target.fullmatch(value))

    def check(self, payload, owner, device, now):
        keys = {"kind", "action", "name", "owner", "device", "client", "mode", "days", "revision", "expires_at"}
        if payload.get("mode") == "grant":
            keys |= {"authority", "targets", "operations"} | self.extra_grant_keys
        self._require(payload.keys() == keys and payload["kind"] == "runner" and payload["action"] == self.action
                      and payload["name"] == self.name and (payload["owner"], payload["device"]) == (owner, device)
                      and type(payload["client"]) is str and CLIENT.fullmatch(payload["client"])
                      and type(payload["mode"]) is str and payload["mode"] in MODES
                      and type(payload["days"]) is int and type(payload["revision"]) is int
                      and payload["revision"] >= 0)
        if payload["mode"] == "grant":
            targets, operations = payload["targets"], payload["operations"]
            self._require(1 <= payload["days"] <= MAX_DAYS and type(payload["authority"]) is str
                          and SHA256.fullmatch(payload["authority"]) and type(targets) is dict
                          and 1 <= len(targets) <= self.max_targets
                          and all(self.valid_target(k) and type(v) is str and SHA256.fullmatch(v)
                                  for k, v in targets.items())
                          and type(operations) is list and 1 <= len(operations) <= len(self.operations)
                          and all(type(v) is str and v in self.operations for v in operations)
                          and len(set(operations)) == len(operations))
        else:
            self._require(payload["days"] == 0)
        try:
            until = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ProfileError(self.action + "_invalid") from None
        self._require(0 < until.timestamp() - now <= 3600, "plan_invalid_or_expired")

    def _state(self, db):
        return db.execute("SELECT revision,suspended FROM %s_policy WHERE id=1" % self.prefix).fetchone()

    def status(self, client):
        with self.runs._tx() as db:
            revision, paused = self._state(db)
            found = db.execute("SELECT expires,approval,targets,operations FROM %s_grants WHERE client=?" % self.prefix,
                               (client,)).fetchone()
            grant = dict(found) if found is not None else None
            if grant is not None:
                for key in ("targets", "operations"):
                    grant[key] = json.loads(grant[key])
                grant["active"] = grant["expires"] > self.runs.clock() and not paused
            history = [dict(row) for row in db.execute(
                "SELECT id,started,target,operation,approval,outcome FROM %s_history WHERE client=? "
                "ORDER BY started DESC LIMIT 20" % self.prefix, (client,))]
            return {"revision": revision, "suspended": bool(paused), "grant": grant, "history": history}

    def apply(self, payload, approval):
        mode, client = payload["mode"], payload["client"]
        with self.runs._tx() as db:
            revision, paused = self._state(db)
            self._require(revision == payload["revision"], self.action + "_changed")
            if mode == "grant":
                db.execute("INSERT OR REPLACE INTO %s_grants VALUES (?,?,?,?,?,?)" % self.prefix,
                           (client, self.runs.clock() + payload["days"] * 86400, approval, payload["authority"],
                            json.dumps(payload["targets"]), json.dumps(payload["operations"])))
            elif mode == "revoke":
                db.execute("DELETE FROM %s_grants WHERE client=?" % self.prefix, (client,))
            else:
                paused = int(mode == "suspend")
            db.execute("UPDATE %s_policy SET revision=?,suspended=? WHERE id=1" % self.prefix, (revision + 1, paused))
        return {"ok": True, "revision": revision + 1, "mode": mode}

    def admit(self, client, target, digest, operation, authority):
        """Record and return an audit id for one admitted operation, or raise ``<action>_inactive_or_changed``."""
        self._require(type(client) is str and CLIENT.fullmatch(client) and self.valid_target(target)
                      and type(digest) is str and SHA256.fullmatch(digest) and operation in self.operations)
        audit = secrets.token_hex(16)
        with self.runs._tx() as db:
            require_enabled(db)
            _, paused = self._state(db)
            grant = db.execute("SELECT * FROM %s_grants WHERE client=?" % self.prefix, (client,)).fetchone()
            self._require(not paused and grant is not None and grant["expires"] > self.runs.clock()
                          and grant["authority"] == authority and json.loads(grant["targets"]).get(target) == digest
                          and operation in json.loads(grant["operations"]), self.action + "_inactive_or_changed")
            db.execute("INSERT INTO %s_history VALUES (?,?,?,?,?,?,?)" % self.prefix,
                       (audit, self.runs.clock(), client, grant["approval"], target, operation, "admitted"))
        return audit

    def record(self, client, audit, outcome):
        self._require(type(audit) is str and AUDIT.fullmatch(audit) and type(outcome) is str
                      and OUTCOME.fullmatch(outcome))
        with self.runs._tx() as db:
            changed = db.execute("UPDATE %s_history SET outcome=? WHERE id=? AND client=? AND outcome='admitted'"
                                 % self.prefix, (outcome, audit, client)).rowcount
        self._require(changed == 1, self.action + "_audit_unknown")
        return {"recorded": True}
