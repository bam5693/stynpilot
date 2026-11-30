"""Root-owned authorization for routine Ubuntu transactions on one enrolled device."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import re


ACTION = "software_profile"
MODES = frozenset({"grant", "revoke", "suspend", "resume"})
CLIENT = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
SHA256 = re.compile(r"[a-f0-9]{64}\Z")
MAX_DAYS = 30
MAX_SIZE_KB = 200 * 1024
MAX_REQUESTS_PER_DAY = 12


class ProfileError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def check(payload, owner, device, now):
    fields = {"kind", "action", "name", "owner", "device", "client", "mode", "days", "updates", "revision", "expires_at"}
    if payload.get("mode") == "grant":
        fields |= {"authority", "apt_policy"}
    if (set(payload) != fields
            or payload["kind"] != "runner" or payload["action"] != ACTION or payload["name"] != "ubuntu-software"
            or (payload["owner"], payload["device"]) != (owner, device)
            or type(payload["mode"]) is not str or payload["mode"] not in MODES
            or type(payload["client"]) is not str or not CLIENT.fullmatch(payload["client"])
            or type(payload["revision"]) is not int or payload["revision"] < 0
            or type(payload["days"]) is not int or type(payload["updates"]) is not bool):
        raise ProfileError("software_profile_invalid")
    days = payload["days"]
    if (payload["mode"] == "grant" and not 1 <= days <= MAX_DAYS) or (
            payload["mode"] != "grant" and (days or payload["updates"])):
        raise ProfileError("software_profile_invalid")
    if payload["mode"] == "grant" and any(type(payload[key]) is not str or not SHA256.fullmatch(payload[key])
                                           for key in ("authority", "apt_policy")):
        raise ProfileError("software_profile_invalid")
    try:
        deadline = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise ProfileError("software_profile_invalid") from None
    if not 0 < deadline.timestamp() - now <= 3600:
        raise ProfileError("plan_invalid_or_expired")


def summary(payload):
    mode = payload["mode"]
    suffix = " on device ending in %s." % payload["device"][-4:]
    if mode == "grant":
        lines = ["Authorize %s to install routine software from the signed Ubuntu archive for %d days%s"
                 % (payload["client"], payload["days"], suffix),
                 "The grant covers new packages and their automatically resolved dependencies. Each transaction is limited "
                 "to %d MiB installed and %d transactions per day." % (MAX_SIZE_KB // 1024, MAX_REQUESTS_PER_DAY),
                 "Routine updates also require a verified copy of the installed version for rollback."
                 if payload["updates"] else "Updates require separate approval.",
                 "Removals, package scripts, services and changes to protected paths require separate review.",
                 "The grant is limited to the current enrolled authorities and APT configuration. Configuration changes "
                 "can require a fresh grant.",
                 "You can revoke the grant or suspend routine software installation. Transactions already started are "
                 "allowed to settle to preserve the package database."]
    elif mode == "revoke":
        lines = ["Revoke the routine Ubuntu software grant for %s%s" % (payload["client"], suffix)]
    else:
        lines = ["%s all routine software installations%s" % (mode.capitalize(), suffix),
                 "Any transaction already started will be allowed to settle."]
    return lines + ["This request expires at %s UTC." % payload["expires_at"]]


class Profiles:
    def __init__(self, runs):
        self.runs = runs
        with runs._tx() as db:
            db.execute("CREATE TABLE IF NOT EXISTS software_policy (id INTEGER PRIMARY KEY CHECK(id=1), "
                       "revision INTEGER NOT NULL, suspended INTEGER NOT NULL)")
            db.execute("INSERT OR IGNORE INTO software_policy VALUES (1, 0, 0)")
            db.execute("CREATE TABLE IF NOT EXISTS software_grants (client TEXT PRIMARY KEY, expires REAL NOT NULL, "
                       "approval TEXT NOT NULL, updates INTEGER NOT NULL)")
            columns = {row[1] for row in db.execute("PRAGMA table_info(software_grants)")}
            for column in ("authority", "apt_policy"):
                if column not in columns:
                    db.execute("ALTER TABLE software_grants ADD COLUMN " + column + " TEXT")
            db.execute("CREATE TABLE IF NOT EXISTS software_transactions (id TEXT PRIMARY KEY, client TEXT NOT NULL, "
                       "approval TEXT NOT NULL, started REAL NOT NULL, plan TEXT NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS software_transactions_by_client "
                       "ON software_transactions(client, started)")

    @staticmethod
    def _read(db, client):
        state = dict(db.execute("SELECT revision, suspended FROM software_policy WHERE id=1").fetchone())
        grant = db.execute("SELECT expires, approval, updates, authority, apt_policy FROM software_grants WHERE client=?",
                           (client,)).fetchone()
        return state, grant

    def status(self, client):
        with self.runs._tx() as db:
            state, grant = self._read(db, client)
            return {"revision": state["revision"], "suspended": bool(state["suspended"]),
                    "grant": dict(grant) if grant is not None else None,
                    "active": bool(grant and grant["authority"] and grant["apt_policy"]
                                   and grant["expires"] > self.runs.clock() and not state["suspended"])}

    def apply(self, payload, approval):
        client, mode = payload["client"], payload["mode"]
        with self.runs._tx() as db:
            state, _ = self._read(db, client)
            if state["revision"] != payload["revision"]:
                raise ProfileError("software_profile_changed")
            suspended = state["suspended"]
            if mode == "grant":
                expires = self.runs.clock() + payload["days"] * 86400
                db.execute("INSERT OR REPLACE INTO software_grants VALUES (?,?,?,?,?,?)",
                           (client, expires, approval, int(payload["updates"]), payload["authority"], payload["apt_policy"]))
            elif mode == "revoke":
                db.execute("DELETE FROM software_grants WHERE client=?", (client,))
            else:
                suspended = int(mode == "suspend")
            db.execute("UPDATE software_policy SET revision=revision+1,suspended=? WHERE id=1", (suspended,))
            return {"ok": True, "action": ACTION, "mode": mode, "revision": state["revision"] + 1}

    def history(self, client):
        with self.runs._tx() as db:
            rows = db.execute("SELECT id, approval, t.started, plan, r.state, r.result FROM software_transactions t "
                              "JOIN runs r ON r.request_id=t.id WHERE client=? ORDER BY t.started DESC LIMIT 20", (client,))
            return {"transactions": [{"request_id": row["id"], "grant_approval_id": row["approval"],
                                      "started": row["started"], "packages": json.loads(row["plan"]),
                                      "state": row["state"], "result": json.loads(row["result"]) if row["result"] else None}
                                     for row in rows]}

    def dispatch(self, client, revision, operation, plan, hashes, rollback_id, *, authority, apt_policy):
        """Linearize admission against grant changes and journal before the package manager runs."""
        from .automation_policy import require_enabled
        with self.runs._tx() as db:
            require_enabled(db)
            state, grant = self._read(db, client)
            now = self.runs.clock()
            if (state["revision"] != revision or state["suspended"] or grant is None or grant["expires"] <= now):
                raise ProfileError("software_profile_inactive_or_changed")
            if not authority or authority != grant["authority"] or apt_policy != grant["apt_policy"]:
                raise ProfileError("software_profile_authority_changed")
            count, = db.execute("SELECT COUNT(*) FROM software_transactions WHERE client=? AND started>?",
                                (client, now - 86400)).fetchone()
            if count >= MAX_REQUESTS_PER_DAY:
                raise ProfileError("software_profile_daily_limit")
            db.execute("INSERT INTO runs (request_id,proof,kind,state,started,result) VALUES (?,?,?,?,?,?)",
                       (operation, "software-profile:" + operation, ACTION, "running", now,
                        json.dumps({"rollback_id": rollback_id})))
            packages = [{**package, "sha256": hashes[package["name"]]} for package in plan["steps"][0]["packages"]]
            db.execute("INSERT INTO software_transactions VALUES (?,?,?,?,?)",
                       (operation, client, grant["approval"], now, json.dumps(packages, sort_keys=True)))
