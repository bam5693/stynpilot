"""Persistent, owner-controlled pause for the delegated automation surfaces."""
from __future__ import annotations

from datetime import datetime, timezone

from .software_profiles import ProfileError

ACTION = "automation_pause"


def bootstrap(db):
    db.execute("CREATE TABLE IF NOT EXISTS automation_policy (id INTEGER PRIMARY KEY CHECK(id=1), "
               "revision INTEGER NOT NULL, paused INTEGER NOT NULL)")
    db.execute("INSERT OR IGNORE INTO automation_policy VALUES (1, 0, 0)")
    db.execute("CREATE TABLE IF NOT EXISTS automation_history (revision INTEGER PRIMARY KEY, paused INTEGER NOT NULL, "
               "approval TEXT NOT NULL, changed REAL NOT NULL)")


def current(db):
    revision, paused = db.execute("SELECT revision,paused FROM automation_policy WHERE id=1").fetchone()
    return {"revision": revision, "paused": bool(paused)}


def require_enabled(db):
    if current(db)["paused"]:
        raise ProfileError("delegated_automation_paused")


def status(runs):
    with runs._tx() as db:
        return {**current(db), "history": [dict(row) for row in db.execute("SELECT revision,paused,approval,changed "
                                                 "FROM automation_history ORDER BY revision DESC LIMIT 20")]}


def check(payload, owner, device, now):
    keys = {"kind", "action", "name", "owner", "device", "mode", "revision", "expires_at"}
    if (set(payload) != keys or payload["kind"] != "runner" or payload["action"] != ACTION
            or payload["name"] != "delegated-automation" or (payload["owner"], payload["device"]) != (owner, device)
            or payload["mode"] not in ("pause", "resume")
            or type(payload["revision"]) is not int or payload["revision"] < 0):
        raise ProfileError("automation_pause_invalid")
    try:
        expiry = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        raise ProfileError("automation_pause_invalid") from None
    if not 0 < expiry.timestamp() - now <= 3600:
        raise ProfileError("plan_invalid_or_expired")


def apply(runs, payload, approval):
    paused = payload["mode"] == "pause"
    with runs._tx() as db:
        state = current(db)
        if state["revision"] != payload["revision"]:
            raise ProfileError("automation_pause_changed")
        revision = state["revision"] + 1
        db.execute("UPDATE automation_policy SET revision=?, paused=? WHERE id=1", (revision, paused))
        db.execute("INSERT INTO automation_history VALUES (?,?,?,?)", (revision, paused, approval, runs.clock()))
    return {"ok": True, "revision": revision, "paused": paused}


def summary(payload):
    verb = "Pause" if payload["mode"] == "pause" else "Resume"
    return [f"{verb} delegated automation on the device ending {payload['device'][-4:]}.",
            "This setting covers new routine package and artifact changes, delegated service operations, "
            "dependency and guest downloads, and managed development lab and local AI jobs.",
            "Existing grants stay as approved. Package-manager and service changes already admitted may finish safely."]
