"""Bounded, best-effort telemetry over a managed runner job's lifetime."""
from __future__ import annotations

import math
import threading
import time

from .job_telemetry import HostSampler, Summary
from .job_cgroup_telemetry import JobSampler

INTERVAL_SECONDS = 5.0
CHECKPOINT_SECONDS = 30.0
JOB_METRICS = (
    "cpu_busy_cores", "cpu_usage_usec", "memory_bytes", "memory_peak_bytes",
    "swap_bytes", "io_reported_read_bytes_per_sec", "io_reported_write_bytes_per_sec",
)


class JobSummary:
    def __init__(self):
        self.samples = 0
        self.metrics = {}

    def add(self, values):
        self.samples += 1
        for key in JOB_METRICS:
            value = values.get(key)
            if (type(value) not in (int, float) or not math.isfinite(value)
                    or not 0 <= value <= (1 << 64) - 1):
                continue
            item = self.metrics.get(key)
            if item is None:
                self.metrics[key] = {"count": 1, "first": value, "last": value,
                                     "mean": float(value), "peak": value}
            else:
                item["count"] += 1
                item["last"] = value
                item["mean"] += (value - item["mean"]) / item["count"]
                item["peak"] = max(item["peak"], value)

    def report(self):
        return {"samples": self.samples,
                "metrics": {key: {**self.metrics.get(key, {
                    "count": 0, "first": None, "last": None, "mean": None, "peak": None}),
                    "missing": self.samples - self.metrics.get(key, {}).get("count", 0)}
                    for key in JOB_METRICS}}


class JobTelemetry:
    """One bounded sampler thread, separate from the runner's safety watchdog.

    The caller owns persistence and job control. A best-effort checkpoint
    callback can preserve partial samples; missing samples are counted.
    """

    def __init__(self, job_id, *, host=None, job=None, clock=time.monotonic,
                 interval=INTERVAL_SECONDS, checkpoint=None):
        self.host = host if host is not None else HostSampler()
        self.job = job if job is not None else JobSampler(job_id)
        self.clock = clock
        self.interval = interval
        self.host_summary, self.job_summary = Summary(), JobSummary()
        self.started = clock()
        self.finished = None
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.thread = None
        self.errors = 0
        self.checkpoint = checkpoint
        self.next_checkpoint = self.started
        self.checkpoint_failures = 0
        self.last_checkpoint_elapsed = None

    def sample(self):
        results, errors = [], 0
        for sampler in (self.host, self.job):
            try:
                values = sampler.sample()
                if not isinstance(values, dict):
                    raise ValueError("invalid sample")
            except Exception:
                values, errors = {}, errors + 1
            results.append(values)
        with self.lock:
            if self.stop_event.is_set():
                return
            self.host_summary.add(results[0])
            self.job_summary.add(results[1])
            self.errors += errors

    def _loop(self):
        while not self.stop_event.is_set():
            self.sample()
            self.maybe_checkpoint()
            self.stop_event.wait(self.interval)

    def maybe_checkpoint(self):
        now = self.clock()
        if self.checkpoint is None or self.stop_event.is_set() or now < self.next_checkpoint:
            return
        self.next_checkpoint = now + CHECKPOINT_SECONDS
        report = self.report()
        # The durable snapshot describes itself, not the preceding checkpoint.
        report["last_checkpoint_elapsed_seconds"] = report["elapsed_seconds"]
        try:
            self.checkpoint(report)
        except Exception:
            with self.lock:
                self.checkpoint_failures += 1
        else:
            with self.lock:
                self.last_checkpoint_elapsed = report["elapsed_seconds"]

    def start(self):
        self.thread = threading.Thread(target=self._loop, daemon=True,
                                       name="stynpilot-job-telemetry")
        self.thread.start()

    def finish(self):
        # Do not delay the runner if a kernel counter read is unexpectedly slow.
        self.stop_event.set()
        with self.lock:
            if self.finished is None:
                self.finished = self.clock()
        if self.thread is not None:
            self.thread.join(timeout=0.05)

    def report(self):
        with self.lock:
            return {"schema": 1, "sample_interval_seconds": self.interval,
                    "elapsed_seconds": max(0, (self.finished if self.finished is not None
                                               else self.clock()) - self.started),
                    "sampling_finished": self.finished is not None,
                    "sample_errors": self.errors,
                    "checkpoint_failures": self.checkpoint_failures,
                    "last_checkpoint_elapsed_seconds": self.last_checkpoint_elapsed,
                    "host": self.host_summary.report(),
                    "job": self.job_summary.report()}
