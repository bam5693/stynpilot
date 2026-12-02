"""Dev46: bounded hardware controls with free local tools, inside an owner passkey grant (``hardware.*``).

Controls and their safe ranges (anything else is refused before a command is built):

* ``audio.volume``        default output volume 0–100 % (never amplified above 100 %) and mute, via ``wpctl``
                          (PipeWire) in the owner session;
* ``bluetooth.power``     adapter on/off via ``bluetoothctl`` (owner session); pairing NEW devices is not delegated;
* ``bluetooth.connect``   connect/disconnect a device that is ALREADY paired (exact address from the paired list);
* ``rgb.color``           static colour (#RRGGBB) on all OpenRGB devices via the ``openrgb`` CLI, when installed;
* ``display.brightness``  built-in panel backlight 10–100 % of its maximum, written by the installer to sysfs
                          (never 0: the owner must always be able to see the screen).

Fan curves and pump speeds are deliberately NOT delegated: a wrong value can overheat the computer, and safe
control needs closed-loop temperature supervision that this build does not have. ``hardware.inventory`` (read-only)
still reports fans and sensors.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

CONTROLS = ("audio.volume", "bluetooth.power", "bluetooth.connect", "rgb.color", "display.brightness")
ROOT_CONTROLS = ("display.brightness",)
CONTROL = re.compile(r"(audio\.volume|bluetooth\.power|bluetooth\.connect|rgb\.color|display\.brightness)\Z")
MAC = re.compile(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}\Z")
COLOR = re.compile(r"#?([0-9A-Fa-f]{6})\Z")
BACKLIGHT = Path("/sys/class/backlight")
MIN_BRIGHTNESS = 10
MAX_OUTPUT = 65536


class HardwareError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def digest(control):
    """Controls have no file to pin; the grant pins the control's versioned meaning instead."""
    return hashlib.sha256(("stynpilot-hardware-control-v1:" + control).encode()).hexdigest()


def run_fixed(argv, timeout=20, env=None):
    try:
        result = subprocess.run(argv, cwd="/", env=env or {"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise HardwareError("hardware_tool_unavailable") from None
    if len(result.stdout) > MAX_OUTPUT:
        raise HardwareError("hardware_output_too_large")
    return result.returncode, result.stdout.decode("utf-8", "replace")


def _session_env(uid):
    runtime = "/run/user/%d" % uid
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "XDG_RUNTIME_DIR": runtime,
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=%s/bus" % runtime}


def validate(control, settings):
    """Normalized settings for ``control`` or HardwareError. Pure: nothing is run."""
    if type(control) is not str or not CONTROL.fullmatch(control) or type(settings) is not dict:
        raise HardwareError("hardware_control_invalid")
    keys = set(settings)
    if control == "audio.volume":
        if not keys or not keys <= {"percent", "mute"}:
            raise HardwareError("hardware_control_invalid")
        out = {}
        if "percent" in settings:
            if type(settings["percent"]) is not int:
                raise HardwareError("hardware_control_invalid")
            if not 0 <= settings["percent"] <= 100:
                raise HardwareError("hardware_value_out_of_range")
            out["percent"] = settings["percent"]
        if "mute" in settings:
            if type(settings["mute"]) is not bool:
                raise HardwareError("hardware_control_invalid")
            out["mute"] = settings["mute"]
        return out
    if control == "bluetooth.power":
        if keys != {"on"} or type(settings["on"]) is not bool:
            raise HardwareError("hardware_control_invalid")
        return dict(settings)
    if control == "bluetooth.connect":
        if (keys != {"address", "connect"} or type(settings["address"]) is not str
                or not MAC.fullmatch(settings["address"].upper()) or type(settings["connect"]) is not bool):
            raise HardwareError("hardware_control_invalid")
        return {"address": settings["address"].upper(), "connect": settings["connect"]}
    if control == "rgb.color":
        match = COLOR.fullmatch(settings.get("color", "")) if keys == {"color"} and type(settings.get("color")) is str \
            else None
        if match is None:
            raise HardwareError("hardware_control_invalid")
        return {"color": match.group(1).upper()}
    if keys != {"percent"} or type(settings["percent"]) is not int:
        raise HardwareError("hardware_control_invalid")
    if not MIN_BRIGHTNESS <= settings["percent"] <= 100:
        raise HardwareError("hardware_value_out_of_range")
    return {"percent": settings["percent"]}


def _rgb_failure(text):
    """A stable reason for a failed OpenRGB run, from its own output (never echoed back)."""
    lowered = (text or "").lower()
    if "permission denied" in lowered or "access denied" in lowered or "failed to open" in lowered:
        return "rgb_device_permission_denied"
    if "no devices" in lowered or "0 devices" in lowered or "device not found" in lowered:
        return "rgb_no_supported_devices"
    return "rgb_change_failed"


def apply_owner(control, settings, uid, *, run=None):
    """Owner-session controls. ``settings`` must come from ``validate``."""
    run = run or run_fixed
    env = _session_env(uid)
    if control == "audio.volume":
        if "percent" in settings:
            code, _ = run(["/usr/bin/wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "%d%%" % settings["percent"]],
                          env=env)
            if code != 0:
                raise HardwareError("audio_change_failed")
        if "mute" in settings:
            code, _ = run(["/usr/bin/wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "1" if settings["mute"] else "0"],
                          env=env)
            if code != 0:
                raise HardwareError("audio_change_failed")
        code, text = run(["/usr/bin/wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"], env=env)
        match = re.match(r"Volume: ([0-9.]+)( \[MUTED\])?", text.strip()) if code == 0 else None
        if match is None:
            raise HardwareError("audio_outcome_unverified")
        return {"percent": round(float(match.group(1)) * 100), "mute": bool(match.group(2))}
    if control == "bluetooth.power":
        code, _ = run(["/usr/bin/bluetoothctl", "power", "on" if settings["on"] else "off"], env=env)
        if code != 0:
            raise HardwareError("bluetooth_change_failed")
        return {"on": settings["on"]}
    if control == "bluetooth.connect":
        code, paired = run(["/usr/bin/bluetoothctl", "devices", "Paired"], env=env)
        known = {line.split()[1].upper() for line in paired.splitlines()
                 if line.startswith("Device ") and len(line.split()) >= 2}
        if code != 0 or settings["address"] not in known:
            raise HardwareError("bluetooth_device_not_paired")
        code, _ = run(["/usr/bin/bluetoothctl", "connect" if settings["connect"] else "disconnect",
                       settings["address"]], env=env, timeout=30)
        if code != 0:
            raise HardwareError("bluetooth_change_failed")
        return {"address": settings["address"], "connected": settings["connect"]}
    if control == "rgb.color":
        if not os.access("/usr/bin/openrgb", os.X_OK):
            raise HardwareError("openrgb_not_installed")
        # Dev57: OpenRGB runs in its own short-lived unit of the owner's user manager, not inside the owner service.
        # The owner service is sandboxed (read-only home, no netlink), so OpenRGB could neither write its settings
        # folder nor open the USB lighting controller there and failed live with rgb_change_failed. Same user, same
        # fixed argument list, bounded run time; nothing else changes.
        unit = "stynpilot-rgb-%s.service" % os.urandom(4).hex()
        code, text = run(["/usr/bin/systemd-run", "--user", "--wait", "--pipe", "--collect", "--quiet",
                          "--unit=" + unit, "--property=RuntimeMaxSec=60", "--",
                          "/usr/bin/openrgb", "--noautoconnect", "--mode", "static", "--color", settings["color"]],
                         env=env, timeout=90)
        if code != 0:
            raise HardwareError(_rgb_failure(text))
        return {"color": "#" + settings["color"]}
    raise HardwareError("hardware_control_invalid")


def backlight(root=BACKLIGHT):
    """The first built-in backlight device (raw/firmware/platform), or None."""
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return None
    for name in names:
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", name):
            continue
        try:
            kind = (Path(root) / name / "type").read_text("ascii").strip()
        except (OSError, UnicodeError):
            continue
        if kind in ("raw", "firmware", "platform"):
            return Path(root) / name
    return None


def apply_root(control, settings, *, root=BACKLIGHT):
    """Installer-side controls (sysfs writes need root). ``settings`` must come from ``validate``."""
    if control != "display.brightness":
        raise HardwareError("hardware_control_invalid")
    device = backlight(root)
    if device is None:
        raise HardwareError("no_builtin_backlight")
    try:
        maximum = int((device / "max_brightness").read_text("ascii").strip())
        if not 1 <= maximum <= 1 << 24:
            raise ValueError
        value = max(1, maximum * settings["percent"] // 100)
        fd = os.open(device / "brightness", os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.write(fd, b"%d" % value)
        finally:
            os.close(fd)
        now = int((device / "brightness").read_text("ascii").strip())
    except (OSError, ValueError, UnicodeError):
        raise HardwareError("backlight_change_failed") from None
    return {"percent": round(now * 100 / maximum), "device": device.name}
