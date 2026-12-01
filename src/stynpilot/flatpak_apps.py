"""Dev46: Flatpak applications from Flathub, per-user, inside an owner passkey grant (``flatpak.*``).

Everything runs as the owner, never as root: ``flatpak --user`` installs into ``~/.local/share/flatpak``. Only the
``flathub`` remote at its fixed URL is used (added per-user when missing, signature-verified by Flatpak itself with
the key shipped in Flathub's own .flatpakrepo, which ``flatpak`` fetches over HTTPS); app ids are reverse-DNS names
matched exactly against the grant. Operations: install, update, uninstall (``--noninteractive``; uninstall never
deletes the app's data). Each runs in a transient user unit with a time limit so a hung download never holds the
owner service. Permissions an app declares (its sandbox) are reported back from ``flatpak info --show-permissions``
so the assistant and owner can see what was installed.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import subprocess

APP = re.compile(r"[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+){2,8}\Z")
REMOTE = "flathub"
REMOTE_URL = "https://dl.flathub.org/repo/flathub.flatpakrepo"
OPERATIONS = ("install", "update", "uninstall")
FLATPAK = "/usr/bin/flatpak"
MAX_OUTPUT = 262144
TIMEOUT = 1800


class FlatpakError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def digest(app_id):
    return hashlib.sha256(("stynpilot-flatpak-v1:%s:%s" % (REMOTE, app_id)).encode()).hexdigest()


def valid(app_id):
    return type(app_id) is str and len(app_id) <= 255 and bool(APP.fullmatch(app_id))


def _env(uid):
    runtime = "/run/user/%d" % uid
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "XDG_RUNTIME_DIR": runtime,
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=%s/bus" % runtime}


def run_fixed(argv, timeout=60, env=None):
    try:
        result = subprocess.run(argv, cwd="/", env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise FlatpakError("flatpak_unavailable") from None
    if len(result.stdout) > MAX_OUTPUT:
        raise FlatpakError("flatpak_output_too_large")
    return result.returncode, result.stdout.decode("utf-8", "replace")


def installed(uid, *, run=None):
    run = run or run_fixed
    code, text = run([FLATPAK, "--user", "list", "--app", "--columns=application,version,origin"], env=_env(uid))
    if code != 0:
        raise FlatpakError("flatpak_unavailable")
    apps = []
    for line in text.splitlines():
        parts = line.split("\t")
        if parts and valid(parts[0]):
            apps.append({"app_id": parts[0], "version": (parts[1] if len(parts) > 1 else "")[:40] or None,
                         "remote": parts[2] if len(parts) > 2 and parts[2] == REMOTE else "other"})
    return apps


def ensure_remote(uid, *, run=None):
    run = run or run_fixed
    code, text = run([FLATPAK, "--user", "remotes", "--columns=name"], env=_env(uid))
    if code != 0:
        raise FlatpakError("flatpak_unavailable")
    if REMOTE in {line.strip() for line in text.splitlines()}:
        return False
    code, _ = run([FLATPAK, "--user", "remote-add", "--if-not-exists", REMOTE, REMOTE_URL], env=_env(uid),
                  timeout=120)
    if code != 0:
        raise FlatpakError("flathub_remote_unavailable")
    return True


def permissions(uid, app_id, *, run=None):
    run = run or run_fixed
    code, text = run([FLATPAK, "--user", "info", "--show-permissions", app_id], env=_env(uid))
    if code != 0:
        return None
    keep = []
    for line in text.splitlines()[:60]:
        line = line.strip()
        if re.fullmatch(r"[\[\]A-Za-z0-9_.;:=/~ -]{1,160}", line):
            keep.append(line)
    return keep


def change(uid, operation, app_id, *, run=None):
    """One operation in its own transient user unit (bounded run time). Returns the verified state."""
    run = run or run_fixed
    if operation not in OPERATIONS or not valid(app_id):
        raise FlatpakError("flatpak_request_invalid")
    if operation == "install":
        ensure_remote(uid, run=run)
        body = ["install", "--noninteractive", "--or-update", REMOTE, app_id]
    elif operation == "update":
        body = ["update", "--noninteractive", app_id]
    else:
        body = ["uninstall", "--noninteractive", app_id]
    unit = "stynpilot-flatpak-%s.service" % secrets.token_hex(6)
    code, _ = run(["/usr/bin/systemd-run", "--user", "--wait", "--collect", "--quiet", "--unit=" + unit,
                   "--property=RuntimeMaxSec=%d" % TIMEOUT, "--", FLATPAK, "--user", *body],
                  env=_env(uid), timeout=TIMEOUT + 60)
    present = {row["app_id"]: row for row in installed(uid, run=run)}
    if operation == "uninstall":
        if app_id in present:
            raise FlatpakError("flatpak_uninstall_unverified")
        return {"app_id": app_id, "installed": False}
    if code != 0 or app_id not in present:
        raise FlatpakError("flatpak_%s_failed" % operation)
    return {"app_id": app_id, "installed": True, "version": present[app_id]["version"],
            "permissions": permissions(uid, app_id, run=run)}
