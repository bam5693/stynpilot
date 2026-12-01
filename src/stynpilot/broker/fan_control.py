"""Dev46: supervised fan and pump speed control (installer side), within an owner passkey grant.

A change is always temporary and supervised:

* only ``pwm`` channels that report a matching ``fan*_input`` and that the kernel lets us switch to manual
  (``pwm*_enable`` = 1) are controllable; the original enable mode and duty are recorded in a root-held file
  BEFORE anything is written;
* duty is never below ``FLOOR`` (35 %), or ``PUMP_FLOOR`` (70 %) for channels whose label says pump/AIO/coolant;
* a change lasts at most ``MAX_SECONDS`` (1 h). The broker's supervisor checks every 2 s and restores the original
  settings immediately when time is up, when any temperature sensor reaches ``TRIP_C`` (80 °C) or its own
  ``temp*_max``/``temp*_crit`` minus 5 °C, when a controlled fan reports 0 RPM while its duty is above the floor, or
  when any reading fails;
* after an installer restart (or a crash), anything recorded is restored at start-up, before any other work.
Restoring means writing back the original ``pwm*_enable`` (usually 2 = automatic/firmware control).
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

HWMON = Path("/sys/class/hwmon")
CHANNEL = re.compile(r"(hwmon[0-9]{1,3})/(pwm[0-9]{1,2})\Z")
FLOOR, PUMP_FLOOR = 35, 70
MAX_SECONDS = 3600
TRIP_C = 80.0
RECORD = "fan-supervision.json"


class FanError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _read(path):
    return Path(path).read_text("ascii").strip()


def _write(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.write(fd, str(value).encode())
    finally:
        os.close(fd)


def digest(target):
    import hashlib
    return hashlib.sha256(("stynpilot-fan-v1:" + target).encode()).hexdigest()


def channels(root=HWMON):
    """Controllable channels with their labels, current duty and RPM (read-only)."""
    found = []
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return found
    for hw in names:
        if not re.fullmatch(r"hwmon[0-9]{1,3}", hw):
            continue
        base = Path(root) / hw
        for entry in sorted(os.listdir(base)) if base.is_dir() else []:
            if not re.fullmatch(r"pwm[0-9]{1,2}", entry):
                continue
            number = entry[3:]
            try:
                duty = int(_read(base / entry))
                enable = int(_read(base / (entry + "_enable")))
                rpm = int(_read(base / ("fan%s_input" % number)))
            except (OSError, ValueError):
                continue
            label = ""
            try:
                label = _read(base / ("fan%s_label" % number))[:40]
            except OSError:
                pass
            pump = bool(re.search(r"pump|aio|cool", label, re.I))
            found.append({"channel": "%s/%s" % (hw, entry), "label": label, "pump": pump,
                          "duty_percent": round(duty * 100 / 255), "rpm": rpm, "mode": enable,
                          "floor_percent": PUMP_FLOOR if pump else FLOOR})
    return found


def temperatures(root=HWMON):
    """(hottest °C, trip hit?) over every sensor; raises FanError when nothing can be read."""
    hottest, tripped, read = None, False, 0
    for hw in sorted(os.listdir(root)):
        base = Path(root) / hw
        if not base.is_dir():
            continue
        for entry in os.listdir(base):
            match = re.fullmatch(r"(temp[0-9]{1,2})_input", entry)
            if not match:
                continue
            try:
                value = int(_read(base / entry)) / 1000
            except (OSError, ValueError):
                continue
            read += 1
            hottest = value if hottest is None else max(hottest, value)
            limit = TRIP_C
            for suffix in ("_max", "_crit"):
                try:
                    bound = int(_read(base / (match.group(1) + suffix))) / 1000
                    if 30 < bound < 150:
                        limit = min(limit, bound - 5)
                except (OSError, ValueError):
                    pass
            tripped = tripped or value >= limit
    if not read:
        raise FanError("fan_temperatures_unreadable")
    return hottest, tripped


def _record_path(state):
    return Path(state) / RECORD


def _load(state):
    from .. import vault
    path = _record_path(state)
    if not os.path.lexists(path):
        return {}
    try:
        data = json.loads(vault._read_private(path, 65536))
        return data if type(data) is dict else {}
    except (OSError, ValueError):
        return {"__unreadable__": True}


def _save(state, data):
    from .. import vault
    if data:
        vault._write_atomic(Path(state), RECORD, json.dumps(data, sort_keys=True).encode())
    else:
        try:
            os.unlink(_record_path(state))
        except FileNotFoundError:
            pass


def set_duty(state, target, percent, seconds, *, root=HWMON, clock=time.time):
    match = CHANNEL.fullmatch(target or "")
    if not match or type(percent) is not int or type(seconds) is not int or not 30 <= seconds <= MAX_SECONDS:
        raise FanError("fan_request_invalid")
    info = {c["channel"]: c for c in channels(root)}.get(target)
    if info is None:
        raise FanError("fan_channel_not_controllable")
    if not info["floor_percent"] <= percent <= 100:
        raise FanError("fan_value_below_safe_floor")
    hottest, tripped = temperatures(root)
    if tripped:
        raise FanError("fan_temperature_too_high")
    base = Path(root) / match.group(1) / match.group(2)
    records = _load(state)
    if records.get("__unreadable__"):
        raise FanError("fan_supervision_record_unreadable")
    if target not in records:                              # keep the very first original across repeated changes
        records[target] = {"enable": int(_read(str(base) + "_enable")), "duty": int(_read(base))}
    records[target]["until"] = clock() + seconds
    records[target]["floor"] = info["floor_percent"]
    _save(state, records)
    try:
        _write(str(base) + "_enable", 1)
        _write(base, round(percent * 255 / 100))
    except OSError:
        restore_all(state, root=root)
        raise FanError("fan_change_failed") from None
    return {"ok": True, "channel": target, "duty_percent": percent, "until": int(records[target]["until"]),
            "hottest_c": hottest}


def restore_all(state, *, root=HWMON, only=None):
    records = _load(state)
    restored = []
    for target, saved in list(records.items()):
        if target == "__unreadable__" or (only and target not in only):
            continue
        match = CHANNEL.fullmatch(target)
        if match:
            base = Path(root) / match.group(1) / match.group(2)
            try:
                _write(base, saved["duty"])
                _write(str(base) + "_enable", saved["enable"])
            except (OSError, KeyError, TypeError):
                pass
        records.pop(target, None)
        restored.append(target)
    if records.get("__unreadable__"):
        records = {}
    _save(state, records)
    return restored


def supervise(state, *, root=HWMON, clock=time.time):
    """One supervisor pass. Returns the reason anything was restored, or None."""
    records = _load(state)
    if not records:
        return None
    if records.get("__unreadable__"):
        restore_all(state, root=root)
        return "record_unreadable"
    try:
        _, tripped = temperatures(root)
    except (FanError, OSError):
        restore_all(state, root=root)
        return "temperatures_unreadable"
    if tripped:
        restore_all(state, root=root)
        return "temperature_trip"
    now = clock()
    expired = [t for t, r in records.items() if now >= r.get("until", 0)]
    stalled = []
    for target in records:
        match = CHANNEL.fullmatch(target)
        try:
            rpm = int(_read(Path(root) / match.group(1) / ("fan%s_input" % match.group(2)[3:])))
            if rpm == 0:
                stalled.append(target)
        except (OSError, ValueError, AttributeError):
            stalled.append(target)
    if stalled:
        restore_all(state, root=root)
        return "fan_stalled_or_unreadable"
    if expired:
        restore_all(state, root=root, only=expired)
        return "expired"
    return None
