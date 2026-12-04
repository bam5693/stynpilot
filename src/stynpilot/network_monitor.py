"""Single-flight network observation scheduler and advisory failure detection.

No threads or services started here, no network mutation, no repair authority.
The host scheduler supplies ticks and a trusted history directory.
"""
from __future__ import annotations

import math
import threading
import time

from .network_history import HistoryError, collect_and_record

_MIN_INTERVAL = 10
_MAX_INTERVAL = 3600


def _settings(interval, budget, confirm):
    if (type(interval) is not int or not _MIN_INTERVAL <= interval <= _MAX_INTERVAL
            or type(budget) is not int or not 1 <= budget <= min(30, interval - 1)
            or type(confirm) is not int or not 2 <= confirm <= 10):
        raise ValueError("invalid_network_monitor_policy")


def evidence(sample):
    """Known local symptoms only; no end-to-end connectivity inference."""
    diag = sample.get("diagnostics", {})
    physical = [v for v in sample.get("interfaces", {}).values()
                if v.get("kind") in ("physical", "wifi")]
    if (sample.get("complete") is True and physical
            and all(r.get("carrier") is False for r in physical)):
        return "physical_links_down"
    if any(r.get("carrier") is True for r in physical):
        if diag.get("assessment", {}).get("default_route") == "absent":
            return "default_route_absent"
        if diag.get("assessment", {}).get("default_route") == "present":
            cached = diag.get("cached_connectivity")
            if cached == "full":
                failed = [u for u in ("tailscaled.service", "cloudflared.service")
                          if diag.get("services", {}).get(u) == "failed"]
                if failed:
                    return "tunnel_service_failed:" + ",".join(failed)
                return "local_evidence_healthy"
            if cached in ("none", "portal", "limited"):
                return "cached_connectivity_degraded"
    return "unknown"


class Monitor:
    def __init__(self, history, *, interval=60, budget=12, confirm=3,
                 clock=time.monotonic, collect=collect_and_record):
        _settings(interval, budget, confirm)
        self.history, self.clock, self.collect = history, clock, collect
        self.interval, self.budget, self.confirm = interval, budget, confirm
        self._lock = threading.Lock()
        self._next = None
        self._clock = None
        self._boot = None
        self._sample_time = None
        self._symptom = None
        self._count = 0

    def configure(self, *, interval, budget, confirm):
        """Change cadence within hard bounds, no restart. Do not race a tick."""
        _settings(interval, budget, confirm)
        if not self._lock.acquire(blocking=False):
            return False
        try:
            self.interval, self.budget, self.confirm = interval, budget, confirm
            self._next = None
            self._reset()
            return True
        finally:
            self._lock.release()

    def _reset(self):
        self._boot = self._sample_time = self._symptom = None
        self._count = 0

    def tick(self):
        if not self._lock.acquire(blocking=False):
            return {"state": "busy", "repair_authorized": False}
        try:
            now = self.clock()
            if type(now) not in (int, float) or not math.isfinite(now) or now < 0:
                self._reset()
                return {"state": "clock_invalid", "repair_authorized": False}
            if self._clock is not None and now < self._clock:
                self._next = None
                self._reset()
            self._clock = now
            if self._next is not None and now < self._next:
                return {"state": "not_due", "repair_authorized": False}
            # No catch-up bursts after missed ticks.
            self._next = now + self.interval
            try:
                result = self.collect(self.history, budget_seconds=self.budget)
            except BlockingIOError:
                self._reset()
                return {"state": "history_busy", "repair_authorized": False}
            except (HistoryError, OSError):
                self._reset()
                return {"state": "observation_unavailable", "repair_authorized": False}
            sample = result["sample"]
            boot, at = sample.get("boot_id"), sample.get("monotonic")
            symptom = evidence(sample)
            if (not boot or type(at) not in (int, float) or not math.isfinite(at)
                    or at < 0 or symptom in ("unknown", "local_evidence_healthy")):
                self._reset()
            elif (boot != self._boot or self._sample_time is None
                    or not 0 < at - self._sample_time <= 2 * self.interval
                    or symptom != self._symptom):
                self._count = 1
            else:
                self._count = min(self.confirm, self._count + 1)
            if self._count:
                self._boot, self._sample_time, self._symptom = boot, at, symptom
            confirmed = self._count >= self.confirm
            return {"state": "observed", "symptom": symptom,
                    "boot_id": self._boot, "observed_monotonic": self._sample_time,
                    "consecutive": self._count, "confirmed_local_symptom": confirmed,
                    "recommendation": "review_network_evidence" if confirmed else "observe",
                    "repair_authorized": False, "end_to_end": "not_probed",
                    "root_cause": "not_established"}
        finally:
            self._lock.release()
