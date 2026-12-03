"""Bounded, best-effort telemetry over a managed runner job's lifetime."""
from __future__ import annotations

import math
import threading
import time

from .job_telemetry import HostSampler, Summary
from .job_cgroup_telemetry import JobSampler

INTERVAL_SECONDS = 5.0
CHECKPOINT_SECONDS = 30.0
STARTUP_SECONDS, STARTUP_INTERVAL = 10.0, 0.5     # Dev66: dense sampling during a job's first seconds
# Dev66 (review finding 3, scope narrowed explicitly): StyNpilot's own confined units only. The owner's general libvirt
# VMs are not sampled; a lab VM's unit totals are host-side QEMU cost, not guest-internal memory or disk use.
SCOPE = "stynpilot_runner_and_lab_units_only"
JOB_METRICS = (
    "cpu_busy_cores", "cpu_usage_usec", "memory_bytes", "memory_peak_bytes",
    "swap_bytes", "io_reported_read_bytes", "io_reported_write_bytes",
    "io_reported_read_bytes_per_sec", "io_reported_write_bytes_per_sec",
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
        self.stop_event = threading.Event()  # frozen: no more report mutations
        self.finish_requested = threading.Event()
        self.thread = None
        self.sampler_joined = None
        self.first_host_elapsed = self.last_host_elapsed = None
        self.first_job_elapsed = self.last_job_elapsed = None
        self.job_samples_with_data = 0
        self.saw_populated = False
        self.terminal_sample_attempted = False
        self.terminal_sample_has_data = False
        self.empty_cgroup_snapshot = False
        self.errors = 0
        self.checkpoint = checkpoint
        self.next_checkpoint = self.started
        self.checkpoint_failures = 0
        self.last_checkpoint_elapsed = None
        self.unit_accounting = None

    def sample(self, *, terminal=False):
        if self.stop_event.is_set():
            return
        errors = 0
        def collect(sampler):
            nonlocal errors
            try:
                values = sampler.sample()
                if not isinstance(values, dict):
                    raise ValueError("invalid sample")
                return values
            except Exception:
                errors += 1
                return {}
        # Read job first. Never add host observations for a known absent,
        # empty or not-yet-observed cgroup, or for a shutdown attempt.
        elapsed = max(0, self.clock() - self.started)
        values = collect(self.job)
        populated = getattr(self.job, "populated", True)
        host = collect(self.host) if populated is True and not terminal else None
        has_data = any(type(values.get(key)) in (int, float)
                       and math.isfinite(values[key]) and 0 <= values[key] <= (1 << 64) - 1
                       for key in JOB_METRICS)
        with self.lock:
            if self.stop_event.is_set():
                return
            self.saw_populated |= populated is True
            if host is not None:
                self.host_summary.add(host)
                if self.first_host_elapsed is None:
                    self.first_host_elapsed = elapsed
                self.last_host_elapsed = elapsed
            self.job_summary.add(values)
            if has_data:
                self.job_samples_with_data += 1
                if self.first_job_elapsed is None:
                    self.first_job_elapsed = elapsed
                self.last_job_elapsed = elapsed
            if populated is False and has_data:
                self.empty_cgroup_snapshot = True
            if terminal:
                self.terminal_sample_attempted = True
                self.terminal_sample_has_data = has_data
            self.errors += errors

    def _loop(self):
        while not self.finish_requested.is_set() and not self.stop_event.is_set():
            self.sample()
            self.maybe_checkpoint()
            # No late host averages after an observed unit has vanished.
            if getattr(self.job, "closed", False):
                return
            if self.saw_populated and getattr(self.job, "populated", None) is False:
                return
            # Dev66: sample densely while a job starts, so short jobs are observed at all; the steady interval after.
            young = self.clock() - self.started < STARTUP_SECONDS
            self.finish_requested.wait(min(self.interval, STARTUP_INTERVAL) if young else self.interval)
        if self.finish_requested.is_set() and not self.stop_event.is_set():
            self.sample(terminal=True)

    def maybe_checkpoint(self):
        now = self.clock()
        if (self.checkpoint is None or self.stop_event.is_set()
                or self.finish_requested.is_set() or now < self.next_checkpoint):
            return
        self.next_checkpoint = now + CHECKPOINT_SECONDS
        report = self.report()
        # The durable snapshot describes itself, not the preceding checkpoint.
        report["last_checkpoint_elapsed_seconds"] = report["elapsed_seconds"]
        try:
            self.checkpoint(report)
        except Exception:
            with self.lock:
                if not self.stop_event.is_set():
                    self.checkpoint_failures += 1
        else:
            with self.lock:
                if not self.stop_event.is_set():
                    self.last_checkpoint_elapsed = report["elapsed_seconds"]

    def start(self):
        self.thread = threading.Thread(target=self._loop, daemon=True,
                                       name="stynpilot-job-telemetry")
        self.thread.start()

    def finish(self):
        # Request one final job-only sample on the existing worker. Never
        # launch competing reads on the same sampler or wait indefinitely.
        with self.lock:
            if self.finished is not None:
                return
            ended = self.clock()
        self.finish_requested.set()
        if self.thread is not None:
            self.thread.join(timeout=0.05)
        with self.lock:
            self.stop_event.set()
            if self.finished is None:
                self.finished = ended
                self.sampler_joined = self.thread is None or not self.thread.is_alive()

    def attach_unit_accounting(self, accounting):
        """Dev66: systemd's own whole-lifetime totals for the unit (see unit_accounting), recorded after the sampler has
        frozen. Accepted once; samples are never changed by it."""
        with self.lock:
            if self.unit_accounting is None and isinstance(accounting, dict):
                self.unit_accounting = dict(accounting)

    def _lower_bound(self):
        """Without systemd's record (it logs whole-lifetime totals only above its own reporting threshold, about a
        second of CPU or a megabyte of I/O), the last cumulative cgroup counters are a LOWER BOUND, labelled so."""
        metrics = self.job_summary.metrics
        cpu = metrics.get("cpu_usage_usec")
        if cpu is None:
            return None
        last = lambda key: metrics[key]["last"] if key in metrics else None
        peak = metrics.get("memory_peak_bytes", metrics.get("memory_bytes", {})).get("peak")
        return {"source": "last_cgroup_sample", "lower_bound": True, "cpu_seconds": round(cpu["last"] / 1e6, 6),
                "memory_peak_bytes": peak, "memory_swap_peak_bytes": None,
                "io_read_bytes": last("io_reported_read_bytes"), "io_write_bytes": last("io_reported_write_bytes"),
                "io_complete": False, "runtime_seconds": None, "runtime_kind": None}

    def _totals(self):
        acc = self.unit_accounting
        if not acc or acc.get("complete") is not True:
            return None
        cpu = acc.get("cpu_usage_nsec")
        return {"source": acc.get("source"), "cpu_seconds": round(cpu / 1e9, 6) if type(cpu) is int else None,
                "memory_peak_bytes": acc.get("memory_peak_bytes"),
                "memory_swap_peak_bytes": acc.get("memory_swap_peak_bytes"),
                "io_read_bytes": acc.get("io_read_bytes"), "io_write_bytes": acc.get("io_write_bytes"),
                "io_complete": acc.get("io_complete") is True,
                "runtime_seconds": acc.get("unit_active_seconds"), "runtime_kind": acc.get("runtime_kind")}

    def report(self):
        with self.lock:
            totals = self._totals()
            complete = totals is not None
            totals = totals if complete else self._lower_bound()
            return {"schema": 2, "scope": SCOPE, "sample_interval_seconds": self.interval,
                    "elapsed_seconds": max(0, (self.finished if self.finished is not None
                                               else self.clock()) - self.started),
                    "sampling_finished": self.finished is not None and self.sampler_joined is True,
                    "collection_frozen": self.finished is not None,
                    "elapsed_kind": "sampler_lifecycle_not_workload_runtime",
                    # Totals are complete only when systemd's whole-lifetime record was read; the time series of
                    # samples stays best-effort (first and last moments are never sampled) and says so.
                    "coverage_complete": complete,
                    "totals": totals,
                    "workload_runtime_seconds": totals["runtime_seconds"] if complete else None,
                    "samples_coverage": "best_effort_interval_samples",
                    "unit_accounting": self.unit_accounting,
                    "coverage": {"first_host_sample_seconds": self.first_host_elapsed,
                                 "last_host_sample_seconds": self.last_host_elapsed,
                                 "first_job_sample_seconds": self.first_job_elapsed,
                                 "last_job_sample_seconds": self.last_job_elapsed,
                                 "job_samples_with_data": self.job_samples_with_data,
                                 "terminal_sample_attempted": self.terminal_sample_attempted,
                                 "terminal_sample_has_data": self.terminal_sample_has_data,
                                 "empty_cgroup_snapshot": self.empty_cgroup_snapshot},
                    "sample_errors": self.errors,
                    "checkpoint_failures": self.checkpoint_failures,
                    "last_checkpoint_elapsed_seconds": self.last_checkpoint_elapsed,
                    "host": self.host_summary.report(),
                    "job": self.job_summary.report()}
