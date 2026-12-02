"""Dev46: launch and close desktop applications in the owner's graphical session (owner service side).

Only within a root-held, owner-passkey grant (``broker.desktop``: exact application ids, each pinned by the SHA-256
of its .desktop file, launch and/or close, ≤30 days). Before every launch the owner's graphical session must exist,
be active (in front, not switched away) and NOT locked: nothing is opened behind a lock screen or for another seat.

A launch runs ``gio launch`` on the exact .desktop file in its own transient user unit
``stynpilot-app-<id>-<hex>.service`` with ``ExitType=cgroup``, so the unit lives exactly as long as the application's
processes and ``close`` (``systemctl --user stop``) ends exactly what StyNpilot started — never another window or
process. Terminal applications are refused. An application that moves out of that unit (D-Bus activation, Flatpak
or Snap scopes) is reported as untracked after launch, and ``close`` then answers ``not_running_or_moved`` instead
of claiming success. No screen capture or input is involved.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import subprocess
from pathlib import Path

from . import app_discovery

APP_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
UNIT = re.compile(r"stynpilot-app-[a-z0-9-]{1,48}-[a-f0-9]{12}\.service\Z")
GRAPHICAL = ("x11", "wayland")
MAX_OUTPUT = 65536


class DesktopError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def run_fixed(argv, timeout=20, env=None):
    try:
        result = subprocess.run(argv, cwd="/", env=env or {"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                                                            "SYSTEMD_COLORS": "0"},
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise DesktopError("desktop_session_unavailable") from None
    if len(result.stdout) > MAX_OUTPUT:
        raise DesktopError("desktop_output_too_large")
    return result.returncode, result.stdout.decode("utf-8", "replace")


def _user_env(uid):
    runtime = "/run/user/%d" % uid
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SYSTEMD_COLORS": "0", "XDG_RUNTIME_DIR": runtime,
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=%s/bus" % runtime}


def session_state(uid=None, *, run=None):
    """The owner's graphical session: exists, active, unlocked. Unknown values count as not ready."""
    run = run or run_fixed
    uid = os.getuid() if uid is None else uid
    code, text = run(["/usr/bin/loginctl", "list-sessions", "--no-legend", "--no-pager"])
    if code != 0:
        raise DesktopError("desktop_session_unavailable")
    best = None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or not re.fullmatch(r"[A-Za-z0-9]{1,16}", parts[0]) or parts[1] != str(uid):
            continue
        code, shown = run(["/usr/bin/loginctl", "show-session", parts[0], "--no-pager",
                           "-p", "Type", "-p", "Active", "-p", "LockedHint", "-p", "State", "-p", "Remote"])
        if code != 0:
            continue
        props = dict(row.split("=", 1) for row in shown.splitlines() if "=" in row)
        if props.get("Type") not in GRAPHICAL or props.get("Remote") == "yes":
            continue
        row = {"session": parts[0], "type": props["Type"], "active": props.get("Active") == "yes",
               "locked": props.get("LockedHint") != "no", "state": props.get("State", "unknown")}
        if best is None or (row["active"] and not best["active"]):
            best = row
    if best is None:
        return {"graphical": False, "ready": False, "blocked": "no_graphical_session"}
    blocked = ("desktop_session_locked" if best["locked"] else
               "desktop_session_not_active" if not best["active"] or best["state"] != "active" else None)
    return {"graphical": True, **best, "ready": blocked is None, "blocked": blocked}


def locate(home, app_id, *, sources=None, links=None):
    """(.desktop path actually used, its SHA-256, parsed entry), following the same XDG precedence as discovery."""
    if type(app_id) is not str or not APP_ID.fullmatch(app_id):
        raise DesktopError("desktop_app_invalid")
    name = app_id + ".desktop"
    allowed = app_discovery.link_targets(home) if links is None else links
    for _, folder in (sources or app_discovery.roots(home)):
        path = os.path.join(folder, name)
        if not os.path.lexists(path):
            continue
        target = app_discovery._resolve(path, allowed)
        text = app_discovery._read(target) if target is not None else None
        entry = app_discovery.parse(text) if text is not None else None
        if entry is None:
            raise DesktopError("desktop_app_unreadable")
        if entry["hidden"]:
            raise DesktopError("desktop_app_hidden")
        if entry["terminal"]:
            raise DesktopError("desktop_terminal_apps_not_delegated")
        return target, hashlib.sha256(text.encode("utf-8")).hexdigest(), entry
    raise DesktopError("desktop_app_not_found")


def _slug(app_id):
    return re.sub(r"[^a-z0-9]+", "-", app_id.lower()).strip("-")[:48] or "app"


STEAM_LINK = re.compile(r"steam://rungameid/[0-9]{1,10}\Z")


def launch(uid, path, app_id, *, run=None, link=None):
    """``link``: Dev61, only a ``steam://rungameid/<appid>`` link, handed to the granted Steam entry as its %U."""
    run = run or run_fixed
    if link is not None and (type(link) is not str or not STEAM_LINK.fullmatch(link)):
        raise DesktopError("desktop_link_invalid")
    unit = "stynpilot-app-%s-%s.service" % (_slug(app_id), secrets.token_hex(6))
    code, _ = run(["/usr/bin/systemd-run", "--user", "--no-block", "--collect", "--quiet", "--unit=" + unit,
                   "--property=ExitType=cgroup", "--property=Type=exec", "--description=StyNpilot: " + app_id,
                   "--", "/usr/bin/gio", "launch", str(Path(path))] + ([link] if link else []), env=_user_env(uid))
    if code != 0:
        raise DesktopError("desktop_launch_failed")
    return unit


def launched(uid, *, run=None):
    run = run or run_fixed
    code, text = run(["/usr/bin/systemctl", "--user", "list-units", "stynpilot-app-*", "--all", "--plain",
                      "--no-legend", "--no-pager"], env=_user_env(uid))
    if code != 0:
        raise DesktopError("desktop_session_unavailable")
    rows = []
    for line in text.splitlines():
        parts = line.split(None, 4)
        if len(parts) >= 4 and UNIT.fullmatch(parts[0]):
            rows.append({"unit": parts[0], "activity": parts[2], "state": parts[3]})
    return rows


def tracked(uid, unit, *, run=None):
    """True while the launched application still runs inside its own StyNpilot unit."""
    return any(row["unit"] == unit and row["activity"] in ("active", "activating", "deactivating")
               for row in launched(uid, run=run))


def close(uid, unit, *, run=None):
    """Stop exactly one unit StyNpilot launched. An application that moved out of it (D-Bus activation, Flatpak or
    Snap scopes) is reported ``not_running_or_moved``: StyNpilot never hunts for it elsewhere."""
    run = run or run_fixed
    if type(unit) is not str or not UNIT.fullmatch(unit):
        raise DesktopError("desktop_unit_invalid")
    if not tracked(uid, unit, run=run):
        return {"closed": False, "outcome": "not_running_or_moved"}
    code, _ = run(["/usr/bin/systemctl", "--user", "stop", "--", unit], env=_user_env(uid), timeout=60)
    if code != 0:
        raise DesktopError("desktop_close_failed")
    still = tracked(uid, unit, run=run)
    return {"closed": not still, "outcome": "done" if not still else "close_unverified"}


def unit_app(unit, app_id):
    """True when ``unit`` was named for ``app_id`` by ``launch`` (close only what was launched for that app)."""
    return type(unit) is str and bool(UNIT.fullmatch(unit)) and unit.startswith("stynpilot-app-%s-" % _slug(app_id)) \
        and len(unit) == len("stynpilot-app-%s-" % _slug(app_id)) + 12 + len(".service")
