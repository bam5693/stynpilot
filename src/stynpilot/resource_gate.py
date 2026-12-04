"""Dev46: may an autonomous worker start a heavy job on this computer right now?

Read-only, fixed procfs files, fail closed (an unreadable figure means "not now"). The thresholds keep a local model
job from starting while the owner (or another job) is already using most memory or CPU. Nothing here stops anything
already running; it only delays the next start, so a queued task waits instead of spending a retry.
"""
from __future__ import annotations

import math
import os

MIN_AVAILABLE_BYTES = 3 << 30        # the pinned 7B model plus a margin for the desktop
MAX_LOAD_PER_CPU = 1.5
MAX_MEMORY_PRESSURE_AVG10 = 20.0     # percent of time some task stalled on memory, last 10 s


def _read(path, limit=8192):
    with open(path, "rb") as handle:
        return handle.read(limit).decode("ascii", "replace")


def snapshot(root="/proc", cpus=None):
    facts = {}
    try:
        for line in _read(os.path.join(root, "meminfo")).splitlines():
            if line.startswith("MemAvailable:"):
                facts["available_bytes"] = int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        facts["load1"] = float(_read(os.path.join(root, "loadavg")).split()[0])
    except (OSError, ValueError, IndexError):
        pass
    for resource in ("memory", "io"):
        key = resource + "_pressure_avg10"
        try:
            raw = _read(os.path.join(root, "pressure", resource))
        except FileNotFoundError:
            continue  # optional kernel interface not available
        except OSError:
            facts[key] = None
            continue
        try:
            lines = [line for line in raw.splitlines() if line.startswith("some ")]
            if len(lines) != 1:
                raise ValueError("missing or duplicate PSI line")
            fields = [part.split("=", 1) for part in lines[0].split()[1:]]
            if any(len(part) != 2 for part in fields):
                raise ValueError("malformed PSI")
            if len({part[0] for part in fields}) != len(fields):
                raise ValueError("duplicate PSI field")
            value = float(dict(fields)["avg10"])
            facts[key] = value if math.isfinite(value) and 0 <= value <= 100 else None
        except (ValueError, KeyError):
            facts[key] = None
    hottest = cpu_temperature()
    if hottest is not None:
        facts["temperature_c"] = hottest
    facts["cpus"] = cpus or os.cpu_count() or 1
    return facts


_CPU_SENSORS = ("k10temp", "coretemp", "zenpower", "cpu_thermal", "amdgpu")


def cpu_temperature(hwmon="/sys/class/hwmon"):
    """Dev67: the hottest CPU/GPU package sensor in degrees C (vendor-neutral hwmon), or None if there is none."""
    hottest = None
    try:
        names = sorted(os.listdir(hwmon))[:64]
    except OSError:
        return None
    for name in names:
        base = os.path.join(hwmon, name)
        try:
            if _read(os.path.join(base, "name"), 64).strip() not in _CPU_SENSORS:
                continue
            inputs = [f for f in os.listdir(base) if f.startswith("temp") and f.endswith("_input")][:32]
        except OSError:
            continue
        for item in inputs:
            try:
                value = int(_read(os.path.join(base, item), 32).strip()) / 1000.0
            except (OSError, ValueError):
                continue
            if 0 < value < 150 and (hottest is None or value > hottest):
                hottest = value
    return hottest


def check(facts=None):
    """``None`` when a heavy job may start, else a fixed reason code."""
    facts = snapshot() if facts is None else facts
    if "available_bytes" not in facts or "load1" not in facts:
        return "host_resources_unreadable"
    if facts["available_bytes"] < MIN_AVAILABLE_BYTES:
        return "host_memory_low"
    if facts["load1"] > MAX_LOAD_PER_CPU * facts["cpus"]:
        return "host_cpu_busy"
    for key, threshold, reason in (
        ("memory_pressure_avg10", MAX_MEMORY_PRESSURE_AVG10, "host_memory_pressure"),
        ("io_pressure_avg10", 25.0, "host_io_pressure"),
    ):
        value = facts.get(key, 0.0)
        if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 100:
            return "host_resources_unreadable"
        if value > threshold:
            return reason
    return None
