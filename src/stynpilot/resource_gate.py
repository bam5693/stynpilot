"""Dev46: may an autonomous worker start a heavy job on this computer right now?

Read-only, fixed procfs files, fail closed (an unreadable figure means "not now"). The thresholds keep a local model
job from starting while the owner (or another job) is already using most memory or CPU. Nothing here stops anything
already running; it only delays the next start, so a queued task waits instead of spending a retry.
"""
from __future__ import annotations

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
    try:
        for line in _read(os.path.join(root, "pressure", "memory")).splitlines():
            if line.startswith("some "):
                facts["memory_pressure_avg10"] = float(dict(p.split("=", 1) for p in line.split()[1:])["avg10"])
    except (OSError, ValueError, KeyError, IndexError):
        pass                                        # PSI is optional (older kernels): not a refusal by itself
    try:
        for line in _read(os.path.join(root, "pressure", "io")).splitlines():
            if line.startswith("some "):
                facts["io_pressure_avg10"] = float(dict(p.split("=", 1) for p in line.split()[1:])["avg10"])
    except (OSError, ValueError, KeyError, IndexError):
        pass
    facts["cpus"] = cpus or os.cpu_count() or 1
    return facts


def check(facts=None):
    """``None`` when a heavy job may start, else a fixed reason code."""
    facts = snapshot() if facts is None else facts
    if "available_bytes" not in facts or "load1" not in facts:
        return "host_resources_unreadable"
    if facts["available_bytes"] < MIN_AVAILABLE_BYTES:
        return "host_memory_low"
    if facts["load1"] > MAX_LOAD_PER_CPU * facts["cpus"]:
        return "host_cpu_busy"
    if facts.get("memory_pressure_avg10", 0.0) > MAX_MEMORY_PRESSURE_AVG10:
        return "host_memory_pressure"
    return None
