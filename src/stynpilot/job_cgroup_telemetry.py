"""Read-only cgroup-v2 telemetry for one trusted managed runner job.

The installer lifecycle must supply the job ID from its own records; never
expose this sampler directly as an assistant-selected filesystem read.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path

_ID = re.compile(r"[0-9a-f]{16,32}\Z")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_LIMIT = 65536
_U64 = (1 << 64) - 1


def _read(fd, name):
    try:
        file = os.open(name, _FILE, dir_fd=fd)
        try:
            data = os.read(file, _LIMIT + 1)
            return data.decode("ascii") if len(data) <= _LIMIT else ""
        finally:
            os.close(file)
    except (OSError, UnicodeError):
        return ""


def _number(value):
    value = value.strip()
    if not value.isdigit() or len(value) > 20:
        return None
    n = int(value)
    return n if n <= _U64 else None


def _cpu(fd):
    for line in _read(fd, "cpu.stat").splitlines():
        words = line.split()
        if len(words) == 2 and words[0] == "usage_usec":
            return _number(words[1])
    return None


def _io(fd):
    # Keep each device separate to avoid treating an added/removed device as
    # bytes transferred. Only report rates for identical complete device sets.
    devices = {}
    for line in _read(fd, "io.stat").splitlines():
        words = line.split()
        if not words:
            continue
        if not re.fullmatch(r"[0-9]+:[0-9]+", words[0]) or words[0] in devices:
            return None
        fields = {}
        for word in words[1:]:
            key, _, value = word.partition("=")
            if key in ("rbytes", "wbytes"):
                if key in fields:
                    return None
                fields[key] = _number(value)
        if any(fields.get(k) is None for k in ("rbytes", "wbytes")):
            return None
        devices[words[0]] = (fields["rbytes"], fields["wbytes"])
    return devices or None


class JobSampler:
    """One sampler per job. CPU is measured in equivalents of one busy core.

    No sleeping or commands. Once an observed cgroup disappears or changes
    identity, this sampler never attaches to a replacement.
    """

    def __init__(self, job_id, root="/sys/fs/cgroup", clock=time.monotonic, *, kind="runner"):
        if type(job_id) is not str or not _ID.fullmatch(job_id):
            raise ValueError("invalid managed job ID")
        self.root = Path(root)
        if kind not in ("runner", "lab"):
            raise ValueError("invalid managed job kind")
        self.unit = ("stynpilot-job-" if kind == "runner" else "stynpilot-lab-") + job_id + ".service"
        self.clock = clock
        self.identity = None
        self.previous = None
        self.closed = False
        self.populated = None

    def sample(self):
        if self.closed:
            return {}
        try:
            root_fd = os.open(self.root, _DIR)
            try:
                slice_fd = os.open("system.slice", _DIR, dir_fd=root_fd)
                try:
                    fd = os.open(self.unit, _DIR, dir_fd=slice_fd)
                finally:
                    os.close(slice_fd)
            finally:
                os.close(root_fd)
        except OSError:
            self.closed = self.identity is not None
            self.populated = False if self.closed else None
            return {}
        try:
            info = os.fstat(fd)
            identity = (info.st_dev, info.st_ino)
            if self.identity is not None and identity != self.identity:
                self.closed = True
                self.populated = None
                return {}
            self.identity = identity
            self.populated = None
            for line in _read(fd, "cgroup.events").splitlines():
                if line in ("populated 0", "populated 1"):
                    self.populated = line.endswith("1")
            now = self.clock()
            cpu, io = _cpu(fd), _io(fd)
            result = {}
            for name, file in (("memory_bytes", "memory.current"),
                               ("memory_peak_bytes", "memory.peak"),
                               ("swap_bytes", "memory.swap.current")):
                n = _number(_read(fd, file))
                if n is not None:
                    result[name] = n
            if cpu is not None:
                result["cpu_usage_usec"] = cpu
            if io:
                result["io_reported_read_bytes"] = sum(r for r, w in io.values())
                result["io_reported_write_bytes"] = sum(w for r, w in io.values())
            previous, self.previous = self.previous, (now, cpu, io)
            if previous is not None:
                then, old_cpu, old_io = previous
                elapsed = now - then
                if elapsed > 0:
                    if cpu is not None and old_cpu is not None and cpu >= old_cpu:
                        result["cpu_busy_cores"] = (cpu - old_cpu) / (elapsed * 1_000_000)
                    if io and old_io and io.keys() == old_io.keys():
                        diffs = [(r-old_io[k][0], w-old_io[k][1]) for k, (r,w) in io.items()]
                        if all(r >= 0 and w >= 0 for r,w in diffs):
                            result["io_reported_read_bytes_per_sec"] = sum(r for r,w in diffs) / elapsed
                            result["io_reported_write_bytes_per_sec"] = sum(w for r,w in diffs) / elapsed
            return result
        finally:
            os.close(fd)
