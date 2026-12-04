"""Owner-side lifecycle for passive network history.

One collection lock shared by on-demand diagnostics and the periodic sampler.
No service control, external probes, or remote-supplied policy inputs.
"""
from __future__ import annotations

import logging
import threading

from . import network_diagnostics
from .network_history import History, collect_and_record
from .network_monitor import Monitor
from .network_policy import Settings, from_description

_LOG = logging.getLogger("stynpilot.network")


class Observer:
    def __init__(self, state, *, interval=60, budget=12, confirm=3,
                 max_samples=288, max_age_seconds=86400,
                 collector=network_diagnostics.collect, policy_source=None):
        self.history = History(state, max_samples=max_samples, max_age_seconds=max_age_seconds)
        self._collector = collector
        self._policy_source = policy_source
        self._settings = Settings(interval, budget, confirm, max_samples, max_age_seconds)
        self._policy_version = None
        self._policy_status = "not_connected" if policy_source is None else "pending"
        self._collection = threading.Lock()
        self._lifecycle = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self.monitor = Monitor(self.history, interval=interval, budget=budget,
                               confirm=confirm, collect=self._record)

    def refresh_policy(self):
        """Apply a complete snapshot between collections; keep last safe values on error."""
        if self._policy_source is None:
            return False
        try:
            version, settings = from_description(self._policy_source())
        except Exception:
            self._policy_status = "unavailable"
            return False
        if not self.monitor._lock.acquire(blocking=False):
            return False
        try:
            if not self._collection.acquire(blocking=False):
                return False
            try:
                if self._policy_version is not None and (version < self._policy_version
                        or (version == self._policy_version and settings != self._settings)):
                    self._policy_status = "stale"
                    return False
                if settings != self._settings:
                    self.monitor.interval = settings.interval
                    self.monitor.budget = settings.budget
                    self.monitor.confirm = settings.confirm
                    self.history.max_samples = settings.max_samples
                    self.history.max_age_seconds = settings.max_age_seconds
                    self.monitor._next = None
                    self.monitor._reset()
                    self._settings = settings
                self._policy_version = version
                self._policy_status = "ok"
                return True
            finally:
                self._collection.release()
        finally:
            self.monitor._lock.release()

    def _record(self, history, *, budget_seconds):
        if not self._collection.acquire(blocking=False):
            raise BlockingIOError("network_collection_busy")
        try:
            return collect_and_record(history, collector=self._collector,
                                      budget_seconds=budget_seconds)
        finally:
            self._collection.release()

    def diagnostics(self):
        if not self._collection.acquire(blocking=False):
            raise BlockingIOError("network_collection_busy")
        try:
            return self._collector(budget_seconds=self.monitor.budget)
        finally:
            self._collection.release()

    def recent(self, limit=10):
        if type(limit) is not int or not 1 <= limit <= 20:
            raise ValueError("invalid_network_history_limit")
        if not self._collection.acquire(blocking=False):
            raise BlockingIOError("network_collection_busy")
        try:
            rows = self.history.recent(limit)
        finally:
            self._collection.release()
        # Boot identity is for internal correlation, not necessary in the API.
        return {"samples": [{k: v for k, v in row.items() if k != "boot_id"}
                            for row in rows], "end_to_end": "not_probed",
                "repair_authorized": False}

    def _run(self):
        # Delayed first tick avoids competing with startup/approval listeners.
        while not self._stop.wait(5):
            try:
                self.refresh_policy()
                self.monitor.tick()
            except Exception as error:
                _LOG.warning("network monitoring unavailable type=%s", type(error).__name__)

    def start(self):
        with self._lifecycle:
            if self._thread is not None:
                return False
            self._stop.clear()
            self._thread = threading.Thread(target=self._run,
                                            name="stynpilot-network-observer", daemon=True)
            self._thread.start()
            return True

    def stop(self, timeout=5):
        with self._lifecycle:
            self._stop.set()
            if self._thread is None:
                return True
            self._thread.join(timeout)
            if self._thread.is_alive():
                return False
            self._thread = None
            return True
