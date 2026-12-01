"""Dev46: authorized screen viewing and keyboard/mouse interaction in the owner's session (owner service side).

Three layers of consent:

1. a passkey grant (``screen.request-profile``) naming the assistant and ``view`` and/or ``input``;
2. a visible, time-limited control session (``screen.start-session``, at most 30 minutes) that shows a desktop
   notification naming the assistant and when it ends; ``screen.stop-session`` (any assistant) or expiry ends it;
3. every capture or input call re-checks that the session is current, the screen is unlocked and the graphical
   session is the active one, and is admitted and recorded by the installer.

Capture uses the desktop's own screenshot tool, in this order: ``gnome-screenshot`` (GNOME, X11 and Wayland),
``spectacle`` (KDE), ``grim`` (wlroots), ``import`` (X11 / ImageMagick). The PNG never leaves the owner service
except as the tool result, and is deleted immediately. Input is sent by the installer through a short-lived virtual
input device (``broker.uinput_input``).
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

MAX_MINUTES = 30
MAX_PNG = 8 << 20
TOOLS = (("gnome-screenshot", lambda out: ["/usr/bin/gnome-screenshot", "-f", out]),
         ("spectacle", lambda out: ["/usr/bin/spectacle", "-b", "-n", "-f", "-o", out]),
         ("grim", lambda out: ["/usr/bin/grim", out]),
         ("import", lambda out: ["/usr/bin/import", "-window", "root", out]))


class ScreenError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def session_env(uid):
    runtime = "/run/user/%d" % uid
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "XDG_RUNTIME_DIR": runtime,
           "DBUS_SESSION_BUS_ADDRESS": "unix:path=%s/bus" % runtime, "HOME": os.path.expanduser("~")}
    for name in ("WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY", "XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE"):
        if os.environ.get(name):
            env[name] = os.environ[name]
    if "WAYLAND_DISPLAY" not in env and os.path.exists(runtime + "/wayland-0"):
        env["WAYLAND_DISPLAY"] = "wayland-0"
    if "DISPLAY" not in env:
        env["DISPLAY"] = ":0"
    return env


class Sessions:
    """One control session at a time, persisted so an owner-service restart does not silently extend it."""

    def __init__(self, path, *, clock=time.time):
        self.path, self.clock = Path(path), clock

    def current(self):
        try:
            data = json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            return None
        if type(data) is not dict or data.get("until", 0) <= self.clock():
            return None
        return data

    def start(self, client, minutes, view, control):
        if type(minutes) is not int or not 1 <= minutes <= MAX_MINUTES or not (view or control):
            raise ScreenError("screen_session_invalid")
        active = self.current()
        if active and active["client"] != client:
            raise ScreenError("screen_session_held_by_another_assistant")
        data = {"client": client, "until": self.clock() + 60 * minutes, "view": bool(view), "input": bool(control),
                "started": self.clock()}
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), "utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)
        return data

    def stop(self):
        try:
            self.path.unlink()
            return True
        except FileNotFoundError:
            return False

    def require(self, client, kind):
        active = self.current()
        if not active or active["client"] != client or not active.get(kind):
            raise ScreenError("screen_session_required")
        return active


def notify(uid, title, body, *, run=None):
    """A visible desktop notification (best effort: the session record and audit exist regardless)."""
    if not os.access("/usr/bin/notify-send", os.X_OK):
        return False
    try:
        (run or subprocess.run)(["/usr/bin/notify-send", "--urgency=critical", "--app-name=StyNpilot", title, body],
                                env=session_env(uid), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=10, check=False)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def png_size(data):
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise ScreenError("screen_capture_invalid")
    return struct.unpack(">II", data[16:24])


def capture(uid, *, run=None, which=shutil.which):
    env = session_env(uid)
    with tempfile.TemporaryDirectory(prefix="stynpilot-screen-") as folder:
        out = os.path.join(folder, "screen.png")
        for name, command in TOOLS:
            argv = command(out)
            if not os.access(argv[0], os.X_OK):
                continue
            try:
                result = (run or subprocess.run)(argv, cwd=folder, env=env, stdin=subprocess.DEVNULL,
                                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
                                                 check=False)
            except (OSError, subprocess.SubprocessError):
                continue
            if result.returncode == 0 and os.path.isfile(out) and 0 < os.path.getsize(out) <= MAX_PNG:
                with open(out, "rb") as handle:
                    data = handle.read()
                width, height = png_size(data)
                return {"tool": name, "width": width, "height": height, "png": data}
    raise ScreenError("screen_capture_unavailable")


def as_result(shot):
    return {"tool": shot["tool"], "width": shot["width"], "height": shot["height"], "mime": "image/png",
            "data_base64": base64.b64encode(shot["png"]).decode("ascii")}
