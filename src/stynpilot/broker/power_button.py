"""Dev61: protection against an accidental power-button press (owner fingerprint, installer side).

``protect`` makes a short press of the case power button do nothing while a long press still powers off (systemd-logind
``HandlePowerKey=ignore`` / ``HandlePowerKeyLongPress=poweroff``). ``default`` removes StyNpilot's setting and the
system default (power off) returns. The change is one root-owned drop-in file that StyNpilot alone writes; logind
re-reads its settings on SIGHUP, so nothing is restarted and no session is touched.

Inside a logged-in Plasma desktop, Plasma's own power settings decide what the button does (by default it shows the
log-out screen, which already asks before shutting down). This setting covers the times Plasma is not handling it:
the login screen, a locked-out session and while no one is logged in.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

ACTION = "power_button"
MODES = ("protect", "default")
FOLDER = Path("/etc/systemd/logind.conf.d")
NAME = "60-stynpilot-power-button.conf"
CONTENT = (b"# Written by StyNpilot after the owner's fingerprint approval (power.request-button).\n"
           b"# A short press of the power button does nothing; hold it to power off.\n"
           b"[Login]\nHandlePowerKey=ignore\nHandlePowerKeyLongPress=poweroff\n")


class PowerButtonError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def check(payload):
    if payload.get("mode") not in MODES:
        raise PowerButtonError("power_button_invalid")
    return payload


def summary(payload):
    if payload["mode"] == "protect":
        lines = ["Protect this computer from an accidental power-button press, as asked by %s." % payload["client"],
                 "A short press will do nothing; holding the button still powers the computer off.",
                 "Inside your Plasma desktop, Plasma's own setting still decides (by default it asks first). This "
                 "covers the login screen and times when no one is logged in.",
                 "Undo any time with mode=default (another fingerprint). Nothing is restarted."]
    else:
        lines = ["Remove StyNpilot's power-button protection, as asked by %s: the system default returns "
                 "(a press powers the computer off)." % payload["client"]]
    return lines


def state(folder=FOLDER):
    path = Path(folder or FOLDER) / NAME
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return "default"
    except OSError:
        return "unknown"
    return "protect" if data == CONTENT else "changed_outside_stynpilot"


def _reload(run):
    try:
        (run or subprocess.run)(["/usr/bin/systemctl", "kill", "--signal=HUP", "systemd-logind.service"], cwd="/",
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return True


def apply(mode, *, folder=FOLDER, run=None):
    if mode not in MODES:
        raise PowerButtonError("power_button_invalid")
    folder = Path(folder or FOLDER)
    path = folder / NAME
    before = state(folder)
    if before == "changed_outside_stynpilot":
        raise PowerButtonError("power_button_file_changed_outside_stynpilot")
    if mode == "default":
        if before == "default":
            return {"ok": True, "action": ACTION, "mode": mode, "changed_anything": False}
        path.unlink()
    else:
        if before == "protect":
            return {"ok": True, "action": ACTION, "mode": mode, "changed_anything": False}
        if folder.is_symlink():
            raise PowerButtonError("power_button_folder_unsafe")
        folder.mkdir(mode=0o755, parents=True, exist_ok=True)
        temporary = folder / (".%s.%d.tmp" % (NAME, os.getpid()))
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
        try:
            os.write(fd, CONTENT)
            os.fchmod(fd, 0o644)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, path)
    reloaded = _reload(run)
    return {"ok": True, "action": ACTION, "mode": mode, "changed_anything": True, "reloaded": reloaded,
            "state": state(folder)}
