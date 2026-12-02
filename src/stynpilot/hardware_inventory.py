"""Dev45: read-only hardware and peripheral inventory from sysfs/procfs. No commands, no writes, no serial numbers.

Covers sensors (temperatures, fans, PWM duty), USB devices, Bluetooth controllers and radio kill switches, sound
cards, display connectors, power supplies and the presence of supported control tools (OpenRGB, liquidctl). Changes
(RGB, fan curves, Bluetooth pairing, audio or display settings) are NOT delegated in this build; each reported
control lists the reviewed path that would be needed.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

MAX_ITEMS = 128
_TEXT = re.compile(r"[^\x00-\x1f\x7f]{1,80}")
_HEX4 = re.compile(r"[0-9a-f]{4}\Z")


def _read(path, limit=4096):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        data = os.read(fd, limit)
    except OSError:
        return None
    finally:
        os.close(fd)
    return data.decode("utf-8", "replace").strip()


def _text(value):
    match = _TEXT.match(value or "")
    return match.group(0).strip() if match else None


def _int(value):
    return int(value) if value is not None and re.fullmatch(r"-?[0-9]{1,15}", value) else None


def _entries(folder, pattern="*"):
    try:
        return sorted(Path(folder).glob(pattern))[:MAX_ITEMS]
    except OSError:
        return []


def sensors(sys_root="/sys"):
    chips = []
    for chip in _entries(Path(sys_root) / "class/hwmon", "hwmon*"):
        row = {"chip": _text(_read(chip / "name")), "temperatures_c": {}, "fans_rpm": {}, "pwm_percent": {}}
        for item in _entries(chip, "temp*_input"):
            value = _int(_read(item))
            label = _text(_read(chip / item.name.replace("_input", "_label"))) or item.name.split("_")[0]
            if value is not None:
                row["temperatures_c"][label] = round(value / 1000, 1)
        for item in _entries(chip, "fan*_input"):
            value = _int(_read(item))
            label = _text(_read(chip / item.name.replace("_input", "_label"))) or item.name.split("_")[0]
            if value is not None:
                row["fans_rpm"][label] = value
        for item in _entries(chip, "pwm[0-9]"):
            value = _int(_read(item))
            if value is not None and 0 <= value <= 255:
                row["pwm_percent"][item.name] = round(value * 100 / 255)
        chips.append(row)
    return chips


def usb(sys_root="/sys"):
    devices = []
    for dev in _entries(Path(sys_root) / "bus/usb/devices"):
        vendor, product = _read(dev / "idVendor"), _read(dev / "idProduct")
        if not (vendor and product and _HEX4.fullmatch(vendor) and _HEX4.fullmatch(product)):
            continue
        devices.append({"id": "%s:%s" % (vendor, product), "manufacturer": _text(_read(dev / "manufacturer")),
                        "product": _text(_read(dev / "product")), "class": _text(_read(dev / "bDeviceClass"))})
    return devices


def radios(sys_root="/sys"):
    found = {"bluetooth_controllers": [p.name for p in _entries(Path(sys_root) / "class/bluetooth", "hci*")
                                       if re.fullmatch(r"hci[0-9]{1,3}", p.name)], "rfkill": []}
    for item in _entries(Path(sys_root) / "class/rfkill", "rfkill*"):
        found["rfkill"].append({"type": _text(_read(item / "type")), "soft_blocked": _read(item / "soft") == "1",
                                "hard_blocked": _read(item / "hard") == "1"})
    return found


def audio(proc_root="/proc"):
    text = _read(Path(proc_root) / "asound/cards", 16384) or ""
    cards = []
    for line in text.splitlines():
        match = re.match(r"\s*([0-9]{1,2}) \[([^\]]{1,40})\]:\s*(.{1,120})", line)
        if match:
            cards.append({"index": int(match.group(1)), "id": _text(match.group(2).strip()),
                          "description": _text(match.group(3))})
    return cards


def displays(sys_root="/sys"):
    out = []
    for conn in _entries(Path(sys_root) / "class/drm", "card*-*"):
        status = _read(conn / "status")
        if status is None:
            continue
        modes = (_read(conn / "modes", 8192) or "").splitlines()
        out.append({"connector": conn.name, "status": _text(status), "enabled": _text(_read(conn / "enabled")),
                    "preferred_mode": _text(modes[0]) if modes else None})
    return out


def power(sys_root="/sys"):
    supplies = []
    for item in _entries(Path(sys_root) / "class/power_supply"):
        supplies.append({"name": item.name[:40], "type": _text(_read(item / "type")),
                         "online": _read(item / "online") == "1" if _read(item / "online") is not None else None,
                         "capacity_percent": _int(_read(item / "capacity"))})
    return supplies


CONTROL_TOOLS = {"openrgb": "/usr/bin/openrgb", "liquidctl": "/usr/bin/liquidctl", "bluetoothctl": "/usr/bin/bluetoothctl",
                 "wpctl": "/usr/bin/wpctl", "kscreen-doctor": "/usr/bin/kscreen-doctor"}


def inventory(*, sys_root="/sys", proc_root="/proc", tools=CONTROL_TOOLS):
    return {"sensors": sensors(sys_root), "usb": usb(sys_root), "radios": radios(sys_root), "audio": audio(proc_root),
            "displays": displays(sys_root), "power_supplies": power(sys_root),
            "control_tools": {name: os.path.isfile(path) and os.access(path, os.X_OK) for name, path in tools.items()},
            "controls_delegated": False,
            "note": ("Read-only. Volume/mute, Bluetooth on/off and connecting already-paired devices, OpenRGB colour and "
                     "built-in backlight brightness change through hardware.set within a hardware.request-profile "
                     "grant. Fan curves, pump speeds and new Bluetooth pairings are not delegated.")}
