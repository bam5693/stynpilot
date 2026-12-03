"""Dev66: authoritative end-of-unit resource accounting from systemd itself.

Sampling a job's cgroup can never see its whole life: the first sample comes after start, and the cgroup is removed
(``--collect``) as soon as the unit stops, so the last moments of CPU, I/O and the true memory peak are lost. systemd
does not lose them: when a unit deactivates, PID 1 logs one structured unit-resources record (CPU_USAGE_NSEC,
MEMORY_PEAK, MEMORY_SWAP_PEAK, IO_METRIC_READ_BYTES, IO_METRIC_WRITE_BYTES) covering the unit's entire lifetime,
taken before the cgroup is released, and a job-done record when it started. This module reads exactly those two
records for one unit name.

Trust: only records whose trusted journal fields say they came from PID 1 running as root are accepted, so a
workload cannot forge its own accounting by writing to the journal. Every number is validated; anything missing,
malformed or late is reported as absent, never guessed. The read is bounded in time, size and lines and never raises.
"""
from __future__ import annotations

import json
import re
import subprocess
import time

RESOURCES_ID = "ae8f7b866b0347b9af31fe1c80b127c0"   # SD_MESSAGE_UNIT_RESOURCES
JOB_DONE_ID = "39f53479d3a045ac8e11786248231fbf"    # SD_MESSAGE_JOB_DONE (Started ... for JOB_TYPE=start)
UNIT = re.compile(r"stynpilot-(job|lab)-[0-9a-f]{16,32}[.]service")
NUMBER = re.compile(r"[0-9]{1,20}")
FIELDS = {"CPU_USAGE_NSEC": "cpu_usage_nsec", "MEMORY_PEAK": "memory_peak_bytes",
          "MEMORY_SWAP_PEAK": "memory_swap_peak_bytes", "IO_METRIC_READ_BYTES": "io_read_bytes",
          "IO_METRIC_WRITE_BYTES": "io_write_bytes"}
MAX_OUTPUT = 256 * 1024
MIN_CALL, MAX_CALL = 0.2, 5.0     # seconds one journalctl call may take, always within the caller's total budget
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"}


def _number(value):
    if type(value) is not str or not NUMBER.fullmatch(value):
        return None
    number = int(value)
    # systemd uses UINT64_MAX for unknown; never report that as a value.
    return number if number < (1 << 64) - 1 else None


def _run(argv, timeout):
    done = subprocess.run(argv, capture_output=True, timeout=timeout, check=False, env=_ENV)
    if done.returncode != 0 or len(done.stdout) > MAX_OUTPUT:
        raise ValueError("journal_read_failed")
    return done.stdout.decode("utf-8", "replace")


def parse(text, unit):
    """The accounting for ``unit`` from journalctl JSON lines; None when no trusted resources record is present."""
    started, resources = None, None
    for line in text.splitlines()[:64]:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if (not isinstance(entry, dict) or entry.get("UNIT") != unit or entry.get("_PID") != "1"
                or entry.get("_UID") != "0"):
            continue
        if (entry.get("MESSAGE_ID") == JOB_DONE_ID and entry.get("JOB_TYPE") == "start"
                and entry.get("JOB_RESULT") == "done"):
            started = entry                           # the newest start wins (units are unique per job anyway)
        elif entry.get("MESSAGE_ID") == RESOURCES_ID:
            resources = entry
    if resources is None:
        return None
    report = {"source": "systemd_unit_resources", "unit": unit}
    for field, key in FIELDS.items():
        report[key] = _number(resources.get(field))
    report["complete"] = report["cpu_usage_nsec"] is not None and report["memory_peak_bytes"] is not None
    report["io_complete"] = report["io_read_bytes"] is not None and report["io_write_bytes"] is not None
    report["unit_active_seconds"] = None
    if started is not None and started.get("_BOOT_ID") == resources.get("_BOOT_ID"):
        begin, end = _number(started.get("__MONOTONIC_TIMESTAMP")), _number(resources.get("__MONOTONIC_TIMESTAMP"))
        if begin is not None and end is not None and end >= begin:
            report["unit_active_seconds"] = round((end - begin) / 1e6, 3)
    report["runtime_kind"] = "systemd_unit_start_to_stop" if report["unit_active_seconds"] is not None else None
    return report


def read(unit, *, since, wait=2.0, interval=0.2, run=_run, clock=time.monotonic, sleep=time.sleep):
    """Bounded read for one finished unit. ``since`` (wall-clock seconds) limits the search to this job's lifetime.
    Polls briefly because journald may store the record a moment after the unit stops. Never raises."""
    if type(unit) is not str or not UNIT.fullmatch(unit) or type(since) not in (int, float) or not since > 0:
        return {"source": "systemd_unit_resources", "complete": False, "error": "invalid_request"}
    argv = ["journalctl", "--no-pager", "--quiet", "--output=json", "--lines=32",
            "--since=@%d" % max(0, int(since) - 5),
            "--output-fields=MESSAGE_ID,UNIT,JOB_TYPE,JOB_RESULT,_PID,_UID,_BOOT_ID," + ",".join(FIELDS),
            "MESSAGE_ID=" + RESOURCES_ID, "MESSAGE_ID=" + JOB_DONE_ID, "UNIT=" + unit, "_PID=1"]
    # Dev66 review: ``wait`` is the WHOLE budget, journal calls included (each call gets only what is left).
    deadline, error = clock() + max(MIN_CALL, wait), None
    while True:
        remaining = deadline - clock()
        try:
            found = parse(run(argv, max(MIN_CALL, min(MAX_CALL, remaining))), unit)
            error = None
        except subprocess.TimeoutExpired:
            found, error = None, "journal_read_timeout"
        except Exception:                             # noqa: BLE001 - accounting must never change a job's outcome
            found, error = None, "journal_read_failed"
        if found is not None:
            return found
        remaining = deadline - clock()
        if remaining <= 0:
            # Truthful absence: systemd writes this record only above its own reporting threshold (about one second
            # of CPU), so a light job normally has none; callers then label any cgroup totals as a lower bound.
            return {"source": "systemd_unit_resources", "unit": unit, "complete": False,
                    "error": error or "unit_resources_record_not_found"}
        sleep(min(interval, remaining))
