"""Bounded runner capacity policy; no host changes, no authority expansion.

Capacity is distinct from admission. A pool is an upper bound of unique UIDs,
not a promise that all slots may be active. Reservations are deliberately
conservative: current MemAvailable minus all live job limits avoids admitting
a burst just because those jobs have not allocated their full budgets yet.
"""
from __future__ import annotations

import math

MIB = 1 << 20
GIB = 1 << 30
MAX_POOL = 6
DESKTOP_RESERVE = 3 * GIB
CPU_RESERVE = 2
CPU_PER_JOB = 2
IO_PAUSE_AVG10 = 25.0
IO_RESUME_AVG10 = 10.0
MEMORY_RESUME_AVG10 = 10.0


class PressureGate:
    """Hysteresis for new-job admission only; never changes running jobs.

    Call under the runner admission lock. Preview is side-effect-free.
    Missing optional PSI is tolerated until an observed stall latches the
    gate; recovery then requires a valid low reading.
    """

    def __init__(self, thresholds=None, thermal=None):
        self._latched = set()
        # Dev67: optional temperature limits (callable -> (pause_c, resume_c)); default 90/80 C. A missing sensor
        # never latches; a hot reading pauses NEW work until it cools below the resume point.
        self._thermal = thermal
        # Dev67: thresholds come from runtime policy when given (callable -> (mem_pause, mem_resume, io_pause,
        # io_resume)); a failing or inconsistent source falls back to the compiled defaults below.
        self._thresholds = thresholds

    def _limits(self):
        default = (20.0, MEMORY_RESUME_AVG10, IO_PAUSE_AVG10, IO_RESUME_AVG10)
        if self._thresholds is None:
            return default
        try:
            mem_pause, mem_resume, io_pause, io_resume = (float(v) for v in self._thresholds())
        except Exception:                                   # noqa: BLE001 - never weaker than the defaults by error
            return default
        if not (0 <= mem_resume < mem_pause <= 100 and 0 <= io_resume < io_pause <= 100):
            return default
        return mem_pause, mem_resume, io_pause, io_resume

    def check(self, facts, *, update=False):
        next_latched = set(self._latched)
        mem_pause, mem_resume, io_pause, io_resume = self._limits()
        for key, high, low, reason in (
            ("memory_pressure_avg10", mem_pause, mem_resume, "host_memory_pressure"),
            ("io_pressure_avg10", io_pause, io_resume, "host_io_pressure"),
        ):
            value = facts.get(key)
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 100:
                # An unavailable optional kernel metric is not proof of a stall.
                # An explicitly invalid reading is never treated as recovery.
                if key in facts or reason in next_latched:
                    next_latched.add(reason)
                continue
            if value > high:
                next_latched.add(reason)
            elif value <= low:
                next_latched.discard(reason)
        hot_pause, hot_resume = 90.0, 80.0
        if self._thermal is not None:
            try:
                pause, resume = (float(v) for v in self._thermal())
                if 40 <= resume < pause <= 105:
                    hot_pause, hot_resume = pause, resume
            except Exception:                               # noqa: BLE001 - keep the defaults
                pass
        temperature = facts.get("temperature_c")
        if type(temperature) in (int, float) and math.isfinite(temperature) and 0 < temperature < 150:
            if temperature > hot_pause:
                next_latched.add("host_temperature_high")
            elif temperature <= hot_resume:
                next_latched.discard("host_temperature_high")
        if update:
            self._latched = next_latched
        return next((r for r in ("host_memory_pressure", "host_io_pressure", "host_temperature_high")
                     if r in next_latched), None)


def pool_names(base, slots):
    if type(slots) is not int or not 2 <= slots <= MAX_POOL:
        raise ValueError("runner_pool_size_invalid")
    return [base] + [f"{base}-{i}" for i in range(2, slots + 1)]


def verified_pool(state, names, identities):
    checks = state.get("slot_checks")
    return (state.get("pool_accounts") == names and state.get("pool_ids") == identities
            and len(identities) == len(names)
            and len({item[0] for item in identities}) == len(names)
            and len({item[1] for item in identities}) == len(names)
            and type(checks) is list and len(checks) == len(names)
            and all(type(check) is dict and check.get("ok") is True
                    and check.get("probe") == name
                    and check.get("decoy") == names[(i + 1) % len(names)]
                    for i, (name, check) in enumerate(zip(names, checks))))


def disk_floors(overshoot, start_floor=6 * GIB, kill_floor=4 * GIB):
    """Recalculate the safety margin for the *entire* configured pool."""
    if type(overshoot) is not int or overshoot < 0:
        raise ValueError("runner_disk_bound_invalid")
    kill = max(kill_floor, math.ceil(overshoot / GIB) * GIB)
    return max(start_floor, kill + 2 * GIB), kill


MAX_JOB_QUOTA = 3200          # Dev67: hard ceiling of one job's CPU quota (32 cores); policy chooses below it


def cpu_quota(facts, active_quotas, recipe, max_cores=4):
    """Bound new jobs to spare logical CPU capacity. Existing quotas remain fixed."""
    cpus, load = facts.get("cpus"), facts.get("load1")
    if type(max_cores) is not int or not 1 <= max_cores <= MAX_JOB_QUOTA // 100:
        max_cores = 4                                    # policy trouble keeps the reviewed four cores
    if (type(cpus) is not int or cpus < 1 or type(load) not in (int, float)
            or not math.isfinite(load) or load < 0
            or any(type(q) is not int or not 100 <= q <= MAX_JOB_QUOTA for q in active_quotas)):
        return None
    budget = max(100, (cpus - CPU_RESERVE) * 100)
    spare = budget - sum(active_quotas)
    # Do not promise more CPU than current load or committed quotas permit.
    spare = min(spare, max(0, int((cpus - CPU_RESERVE - load) * 100)))
    if spare < 100:
        return None
    heavy = recipe in ("pytest", "make", "cargo-test", "npm-test", "postgres-pytest",
                       "postgres-npm-test", "browser-test")
    preferred = max_cores * 100 if heavy else min(200, max_cores * 100)
    return min(preferred, (spare // 100) * 100)


def admission(facts, live_memory_mb, new_memory_mb, *, slots):
    """Return a stable reason, or None; fail closed on missing resource data.

    CPU capacity is logical scheduling units, not physical core count.
    Disk and individual job limits are enforced independently by the broker.
    """
    available, cpus, load = (facts.get(k) for k in ("available_bytes", "cpus", "load1"))
    pressure = facts.get("memory_pressure_avg10", 0)
    if (type(available) is not int or available < 0 or type(cpus) is not int or cpus < 1
            or type(load) not in (float, int) or not math.isfinite(load) or load < 0
            or type(pressure) not in (float, int) or not math.isfinite(pressure) or pressure < 0):
        return "host_resources_unreadable"
    if (type(new_memory_mb) is not int or new_memory_mb <= 0
            or any(type(m) is not int or m <= 0 for m in live_memory_mb)):
        return "runner_memory_budget_invalid"
    if len(live_memory_mb) >= slots:
        return "too_many_jobs_running"
    cpu_slots = max(1, (cpus - CPU_RESERVE) // CPU_PER_JOB)
    if len(live_memory_mb) >= cpu_slots or load > max(1, cpus - CPU_RESERVE):
        return "host_cpu_busy"
    if pressure > 20:
        return "host_memory_pressure"
    if available - (sum(live_memory_mb) + new_memory_mb) * MIB < DESKTOP_RESERVE:
        return "host_memory_budget_low"
    return None
