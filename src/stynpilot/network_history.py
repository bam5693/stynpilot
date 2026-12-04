"""Bounded local network history. The owner service chooses the private state directory.

No network actions are performed here. Retention is a validated runtime input;
absolute ceilings bound storage even when the runtime policy is misconfigured.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import math
import os
import stat
import secrets
from pathlib import Path

from . import network_observation as observation
from . import network_diagnostics as diagnostics

MAX_SAMPLES = 2048
MAX_BYTES = 4 << 20


class HistoryError(ValueError):
    pass


def _number(value, low, high):
    return value if type(value) in (int, float) and low <= value <= high else None


def _counter(value):
    return value if type(value) is int and 0 <= value < 2**64 else None


def _sample(raw):
    """Reconstruct the allowed fields; never persist arbitrary strings or metadata."""
    if type(raw) is not dict or raw.get("schema") != 1:
        raise HistoryError("invalid_network_sample")
    at = _number(raw.get("at"), 0, 10**12)
    mono = _number(raw.get("monotonic"), 0, 10**12)
    rows = raw.get("interfaces")
    if at is None or mono is None or type(rows) is not dict or len(rows) > observation._MAX_INTERFACES:
        raise HistoryError("invalid_network_sample")
    boot = raw.get("boot_id")
    boot = boot if type(boot) is str and observation._BOOT.fullmatch(boot) else None
    out = {"schema": 1, "at": at, "monotonic": mono, "boot_id": boot,
           "complete": raw.get("complete") is True, "interfaces": {}}
    for name, row in rows.items():
        if type(name) is not str or not observation._IFACE.fullmatch(name) or type(row) is not dict:
            raise HistoryError("invalid_network_interface")
        kind, state = row.get("kind"), row.get("operstate")
        counters = row.get("counters")
        if type(counters) is not dict or kind not in ("wifi", "physical", "tunnel"):
            raise HistoryError("invalid_network_interface")
        carrier = row.get("carrier")
        clean = {"ifindex": _counter(row.get("ifindex")), "kind": kind,
                 "carrier": carrier if type(carrier) is bool else None,
                 "operstate": state if type(state) is str and state in observation._STATES else None,
                 "link_speed_mbps": _number(row.get("link_speed_mbps"), 0, 10**6),
                 "counters": {k: _counter(counters.get(k)) for k in observation._COUNTERS}}
        if kind == "wifi":
            clean.update(signal_dbm=_number(row.get("signal_dbm"), -127, -0.01),
                         link_quality_raw=_number(row.get("link_quality_raw"), 0, 100))
        out["interfaces"][name] = clean
    if "diagnostics" in raw:
        out["diagnostics"] = _diagnostics(raw["diagnostics"])
    return out


def _diagnostics(raw):
    """Keep only finite, enumerated evidence; never keep command output."""
    if type(raw) is not dict:
        raise HistoryError("invalid_network_diagnostics")
    assessment = raw.get("assessment", {})
    services = raw.get("services", {})
    if type(assessment) is not dict or type(services) is not dict:
        raise HistoryError("invalid_network_diagnostics")
    route = assessment.get("default_route")
    cached = raw.get("cached_connectivity")
    return {
        "assessment": {"default_route": route if route in ("present", "absent") else "unknown"},
        "cached_connectivity": cached if cached in diagnostics._CONNECTIVITY else None,
        "services": {unit: services.get(unit) if services.get(unit) in diagnostics._STATES else None
                     for unit in diagnostics._SERVICES},
        "budget_exhausted": raw.get("budget_exhausted") is True,
        "inventory_complete": raw.get("inventory_complete") is True,
    }


def layer_changes(previous, current):
    """Report confirmed sampled transitions only, not root causes."""
    if not previous or not previous.get("boot_id") or previous["boot_id"] != current.get("boot_id"):
        return []
    if not previous["monotonic"] < current["monotonic"]:
        return []
    old, new = previous.get("diagnostics"), current.get("diagnostics")
    if old is None or new is None:
        return []
    result = []
    a, b = old["assessment"]["default_route"], new["assessment"]["default_route"]
    if (a, b) in (("present", "absent"), ("absent", "present")):
        result.append({"kind": "default_route_changed", "before": a, "after": b})
    a, b = old["cached_connectivity"], new["cached_connectivity"]
    known = ("none", "portal", "limited", "full")
    if a in known and b in known and a != b:
        result.append({"kind": "cached_connectivity_changed", "before": a, "after": b})
    for unit in diagnostics._SERVICES:
        a, b = old["services"][unit], new["services"][unit]
        if (a, b) in (("active", "failed"), ("failed", "active")):
            result.append({"kind": "service_state_changed", "unit": unit, "before": a, "after": b})
    return result


def collect_and_record(history, *, sampler=observation.sample, collector=diagnostics.collect,
                       budget_seconds=12):
    """Use one link snapshot for both layers; caller controls scheduling."""
    snapshot = sampler()
    report = collector(sampler=lambda: snapshot, budget_seconds=budget_seconds)
    return history.record({**snapshot, "diagnostics": report})


class History:
    def __init__(self, folder, *, max_samples=288, max_age_seconds=86400):
        if (type(max_samples) is not int or not 2 <= max_samples <= MAX_SAMPLES or
                type(max_age_seconds) is not int or not 60 <= max_age_seconds <= 30*86400):
            raise HistoryError("invalid_network_retention")
        self.folder = Path(folder)
        self.path = self.folder / "network-history.json"
        self.max_samples, self.max_age_seconds = max_samples, max_age_seconds

    @staticmethod
    def _private(fd, *, directory=False):
        info = os.fstat(fd)
        kind = stat.S_ISDIR if directory else stat.S_ISREG
        if (not kind(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or (not directory and info.st_nlink != 1)):
            raise HistoryError("network_state_not_private")

    def _open_folder(self):
        # The owner service must provision this directory. Never follow a
        # symlink in any component or create state in an arbitrary location.
        if not self.folder.is_absolute() or ".." in self.folder.parts:
            raise HistoryError("invalid_network_state_path")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open("/", flags)
        try:
            for component in self.folder.parts[1:]:
                child = os.open(component, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            self._private(fd, directory=True)
            return fd
        except BaseException:
            os.close(fd)
            raise

    @contextlib.contextmanager
    def _locked(self):
        directory = self._open_folder()
        try:
            fd = os.open(".network-history.lock",
                         os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         0o600, dir_fd=directory)
            try:
                self._private(fd)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                yield directory
            finally:
                os.close(fd)
        finally:
            os.close(directory)

    def _load(self, directory):
        try:
            fd = os.open("network-history.json",
                         os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=directory)
        except FileNotFoundError:
            return []
        with os.fdopen(fd, "rb") as handle:
            self._private(handle.fileno())
            data = handle.read(MAX_BYTES+1)
        if len(data) > MAX_BYTES:
            raise HistoryError("network_history_too_large")
        try:
            obj = json.loads(data)
            if type(obj) is not dict or obj.get("schema") != 1:
                raise ValueError
            rows = obj["samples"]
            if type(rows) is not list or len(rows) > MAX_SAMPLES:
                raise ValueError
            return [_sample(r) for r in rows]
        except (ValueError, KeyError, TypeError, RecursionError) as error:
            raise HistoryError("network_history_invalid") from error

    def _save(self, directory, rows):
        while True:
            data = json.dumps({"schema": 1, "samples": rows}, allow_nan=False,
                              separators=(",", ":")).encode()
            if len(data) <= MAX_BYTES:
                break
            if len(rows) <= 1:
                raise HistoryError("network_sample_too_large")
            rows = rows[max(1, len(rows)//8):]
        name = ".network-history." + secrets.token_hex(16)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(name, "network-history.json", src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            try:
                os.unlink(name, dir_fd=directory)
            except FileNotFoundError:
                pass
        return rows

    def record(self, raw):
        current = _sample(raw)
        with self._locked() as directory:
            old = self._load(directory)
            previous = old[-1] if old else None
            # A backward wall clock cannot purge all evidence. Count/byte ceilings
            # still apply and the monotonic clock is used for same-boot comparisons.
            cutoff = current["at"] - self.max_age_seconds
            rows = [r for r in old if r["at"] >= cutoff]
            rows = self._save(directory, (rows + [current])[-self.max_samples:])
            delta = observation.compare(previous, current) if previous else {}
            return {"retained": len(rows), "sample": current, "changes": delta,
                    "layer_changes": layer_changes(previous, current)}

    def recent(self, limit=60):
        if type(limit) is not int or not 1 <= limit <= MAX_SAMPLES:
            raise HistoryError("invalid_network_history_limit")
        with self._locked() as directory:
            return self._load(directory)[-min(limit, self.max_samples):]
