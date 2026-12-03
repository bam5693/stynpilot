"""Nonblocking host telemetry primitives for managed-job performance reports.

No commands, threads, writes, network or privileges. A lifecycle caller owns
sampling cadence, trusted job identity, persistence and access control.
Host measurements are not attributed to individual jobs.
"""
from __future__ import annotations

import math
import os
import time
from pathlib import Path

from . import health

BOUNDS = {
    "cpu_busy_percent": (0, 100),
    "cpu_iowait_percent": (0, 100),
    "memory_used_percent": (0, 100),
    "swap_used_percent": (0, 100),
    "temperature_c": (-40, 150),
    "memory_pressure_avg10": (0, 100),
    "io_pressure_avg10": (0, 100),
    "root_filesystem_used_percent": (0, 100),
    "root_filesystem_available_bytes": (0, (1 << 64) - 1),
    "physical_disk_read_bytes_per_sec": (0, (1 << 64) - 1),
    "physical_disk_write_bytes_per_sec": (0, (1 << 64) - 1),
}


def _read(path):
    try:
        with path.open("r", encoding="ascii") as stream:
            return stream.read(65536)
    except (OSError, UnicodeError):
        return ""


def _cpu(proc):
    # Linux's guest/guest_nice fields are already included in user/nice.
    row = _read(proc / "stat").partition("\n")[0].split()
    if len(row) < 9 or row[0] != "cpu":
        return None
    try:
        values = tuple(int(x) for x in row[1:9])
    except ValueError:
        return None
    return values if all(x >= 0 for x in values) else None


def _memory(proc):
    fields = {}
    for line in _read(proc / "meminfo").splitlines():
        key, _, rest = line.partition(":")
        if key not in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            continue
        bits = rest.split()
        if len(bits) == 2 and bits[1] == "kB" and bits[0].isdigit():
            fields[key] = int(bits[0])
    result = {}
    for name, total, free in (
        ("memory_used_percent", "MemTotal", "MemAvailable"),
        ("swap_used_percent", "SwapTotal", "SwapFree"),
    ):
        capacity, available = fields.get(total), fields.get(free)
        if capacity is not None and available is not None and 0 <= available <= capacity:
            if capacity:
                result[name] = 100 * (capacity - available) / capacity
            elif name == "swap_used_percent":
                result[name] = 0.0
    return result


def _pressure(proc, resource):
    for line in _read(proc / "pressure" / resource).splitlines():
        words = line.split()
        if words and words[0] == "some":
            for field in words[1:]:
                if field.startswith("avg10="):
                    try:
                        return float(field[6:])
                    except ValueError:
                        return None
    return None


def _filesystem():
    # Fixed host root filesystem. f_bavail reflects space available to ordinary
    # users, not reserved blocks; the independent disk watchdog is unchanged.
    try:
        info = os.statvfs("/")
        if info.f_blocks > 0 and 0 <= info.f_bavail <= info.f_bfree <= info.f_blocks:
            return {"root_filesystem_available_bytes": info.f_bavail * info.f_frsize,
                    "root_filesystem_used_percent": 100 * (info.f_blocks - info.f_bfree) / info.f_blocks}
    except OSError:
        pass
    return {}


def _physical_disks(proc, sys_root):
    """Whole hardware-backed devices only, avoiding partitions and stacked dm/loop devices."""
    try:
        devices = {p.name for p in (Path(sys_root) / "block").iterdir()
                   if (p / "device").exists()}
    except OSError:
        return None
    counters = {}
    for line in _read(proc / "diskstats").splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[2] not in devices:
            continue
        if len(fields) < 10 or fields[2] in counters:
            return None
        try:
            # Linux diskstats sectors are 512-byte units, independent of sector size.
            major, minor, read, written = (int(fields[i]) for i in (0, 1, 5, 9))
        except ValueError:
            return None
        if not all(0 <= v <= (1 << 64) - 1 for v in (major, minor, read, written)):
            return None
        counters[fields[2]] = (major, minor, read, written)
    return counters if counters and counters.keys() == devices else None


def _valid(key, value):
    return (type(value) in (float, int) and math.isfinite(value)
            and BOUNDS[key][0] <= value <= BOUNDS[key][1])


class HostSampler:
    """One independent instance per sampling stream; no sleeps or commands."""

    def __init__(self, proc="/proc", sys_root="/sys", *, clock=time.monotonic):
        self.proc, self.sys_root = Path(proc), sys_root
        self.clock = clock
        self.previous_cpu = None
        self.previous_disks = None

    def sample(self):
        current = _cpu(self.proc)
        previous, self.previous_cpu = self.previous_cpu, current
        values = _memory(self.proc)
        values.update(_filesystem())
        now = self.clock()
        disks = _physical_disks(self.proc, self.sys_root)
        prior, self.previous_disks = self.previous_disks, (now, disks)
        if prior is not None:
            then, old = prior
            elapsed = now - then
            if elapsed > 0 and disks and old and disks.keys() == old.keys():
                if all(v[:2] == old[k][:2] and v[2] >= old[k][2] and v[3] >= old[k][3]
                       for k, v in disks.items()):
                    values["physical_disk_read_bytes_per_sec"] = 512 * sum(
                        v[2] - old[k][2] for k, v in disks.items()) / elapsed
                    values["physical_disk_write_bytes_per_sec"] = 512 * sum(
                        v[3] - old[k][3] for k, v in disks.items()) / elapsed
        if current is not None and previous is not None:
            delta = tuple(a - b for a, b in zip(current, previous))
            total = sum(delta)
            # Do not invent utilization across counter resets or missing data.
            if total > 0 and all(x >= 0 for x in delta):
                values["cpu_busy_percent"] = 100 * (total - delta[3] - delta[4]) / total
                values["cpu_iowait_percent"] = 100 * delta[4] / total
        values["temperature_c"] = health.temperature_c(self.sys_root)
        for resource in ("memory", "io"):
            values[resource + "_pressure_avg10"] = _pressure(self.proc, resource)
        return {key: float(value) for key, value in values.items() if _valid(key, value)}


class Summary:
    """Constant-size aggregation; sample means, not time-weighted estimates."""

    def __init__(self):
        self.samples = 0
        self.metrics = {}

    def add(self, values):
        self.samples += 1
        for key in BOUNDS:
            value = values.get(key)
            if not _valid(key, value):
                continue
            item = self.metrics.get(key)
            if item is None:
                self.metrics[key] = {"count": 1, "first": float(value),
                                     "mean": float(value), "peak": float(value)}
            else:
                item["count"] += 1
                item["mean"] += (value - item["mean"]) / item["count"]
                item["peak"] = max(item["peak"], value)

    def report(self):
        return {"samples": self.samples,
                "metrics": {key: {**self.metrics.get(key, {"count": 0, "first": None,
                                                           "mean": None, "peak": None}),
                                  "missing": self.samples - self.metrics.get(key, {}).get("count", 0)}
                            for key in BOUNDS}}
