"""Read-only evidence for the fixed, owner-managed Ollama pilot service.

No caller-selected unit, path, command, environment key, or endpoint.
Only bounded numeric/boolean evidence leaves this module. This is a
point-in-time resource check, not a proof of recovery exclusion or egress.
"""
from __future__ import annotations

import http.client
import os
import re
import subprocess
from pathlib import Path

from . import local_ai

UNIT = "stynpilot-local-ollama.service"
GIB = 1024 ** 3
MAX_HIGH = 7 * GIB
MAX_MEMORY = 9 * GIB
MAX_TASKS = 128
MAX_CPU = 4
ENV_REQUIRED = {
    b"OLLAMA_HOST": b"127.0.0.1:11435",
    b"OLLAMA_NO_CLOUD": b"1",
    b"OLLAMA_NUM_PARALLEL": b"1",
    b"OLLAMA_MAX_LOADED_MODELS": b"1",
    b"OLLAMA_MAX_QUEUE": b"1",
    b"OLLAMA_CONTEXT_LENGTH": b"4096",
}
SHOW = ("/usr/bin/systemctl", "--user", "show", "--no-pager",
        "--property=ActiveState,MainPID,ControlGroup,KillMode", UNIT)
LISTEN = ("/usr/bin/ss", "-H", "-ltnp", "sport", "=", ":11435")
# Dev41: the owner service is itself a sandboxed user service, and on the live Ryzen it may not read another
# process's /proc/<pid>/environ (stage "environment" failed). Then the unit's own configured Environment is used.
ENV_SHOW = ("/usr/bin/systemctl", "--user", "show", "--no-pager", "--property=Environment", UNIT)


def unit_environment(run):
    """The unit's configured Environment= as KEY=VALUE bytes entries; refuses quoting it cannot parse exactly."""
    lines = run(ENV_SHOW).splitlines()
    if len(lines) != 1 or not lines[0].startswith("Environment="):
        raise ValueError("unit environment unavailable")
    value = lines[0][len("Environment="):]
    if any(c in value for c in "\"'\\\t"):
        raise ValueError("unit environment not exactly parseable")
    return [item.encode() for item in value.split(" ") if item]


def read_bounded(path, limit=65536):
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversize")
    return data


def command(argv):
    p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, timeout=5, check=True)
    if len(p.stdout) > 16384:
        raise ValueError("oversize")
    return p.stdout.decode("utf-8")


def number(raw):
    if not re.fullmatch(rb"[0-9]{1,20}", raw.strip()):
        raise ValueError("unbounded or invalid control")
    return int(raw)


def _ceiling(raw):
    return None if raw.strip() == b"max" else number(raw)


def ceilings():
    """Dev67: hardware-scaled ceilings (machine RAM minus 2 GiB, its CPUs); the reviewed fixed values if unknown."""
    try:
        from . import resource_plan
        return resource_plan.local_ai_ceilings()
    except Exception:                                       # noqa: BLE001 - fall back to the reviewed fixed ceilings
        return None


def evaluate_limits(values, limits=None):
    limits = limits or {"high": MAX_HIGH, "memory": MAX_MEMORY, "cpu": MAX_CPU, "tasks": MAX_TASKS}
    high = _ceiling(values["memory.high"])
    memory = _ceiling(values["memory.max"])
    swap = _ceiling(values["memory.swap.max"])
    tasks = _ceiling(values["pids.max"])
    raw_quota, raw_period = values["cpu.max"].split()
    quota, period = _ceiling(raw_quota), number(raw_period)
    current = number(values["memory.current"])
    if not period:
        raise ValueError("invalid CPU period")
    checks = {
        "memory_high": high is not None and memory is not None and 0 < high <= min(limits["high"], memory),
        "memory_max": memory is not None and 0 < memory <= limits["memory"],
        "swap_disabled": swap == 0,
        "cpu_quota": quota is not None and 0 < quota <= limits["cpu"] * period,
        "tasks_max": tasks is not None and 0 < tasks <= limits["tasks"],
    }
    return checks, {"memory_high_bytes": high, "memory_max_bytes": memory,
                    "memory_swap_max_bytes": swap, "memory_current_bytes": current,
                    "cpu_quota_us": quota, "cpu_period_us": period,
                    "tasks_max": tasks}


def inspect(*, run=command, read=read_bounded, uid=None, inventory=local_ai.model_catalog, evidence=None):
    """Fail closed if any mandatory observation is missing or inconsistent."""
    uid = os.getuid() if uid is None else uid
    report = {"unit": UNIT, "resource_checks_passed": False, "checks": {},
              "limits": {}, "model_pin_verified": False, "error": None}
    checks = report["checks"]
    stage = "service"
    try:
        if uid <= 0:
            raise ValueError("unprivileged owner required")
        info = dict(line.split("=", 1) for line in run(SHOW).splitlines())
        if info.get("ActiveState") != "active" or info.get("KillMode") != "control-group":
            raise ValueError("inactive or unsafe unit")
        pid = number(info["MainPID"].encode())
        if pid <= 1 or pid > 2**31-1:
            raise ValueError("invalid pid")
        cgroup = info["ControlGroup"]
        expected = f"/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{UNIT}"
        if cgroup != expected:
            raise ValueError("unexpected service cgroup")
        proc = Path("/proc") / str(pid)
        if read(proc / "comm", 128).strip() != b"ollama":
            raise ValueError("unexpected process")
        status = read(proc / "status").splitlines()
        uids = [line.split()[1:] for line in status if line.startswith(b"Uid:")]
        if len(uids) != 1 or uids[0] != [str(uid).encode()] * 4:
            raise ValueError("unexpected service identity")
        if read(proc / "cgroup", 4096).strip() != ("0::" + cgroup).encode():
            raise ValueError("process not in service cgroup")
        checks["service_identity"] = True
        stage = "cgroup_limits"
        root = Path("/sys/fs/cgroup" + cgroup)
        names = ("memory.high", "memory.max", "memory.swap.max",
                 "pids.max", "cpu.max", "memory.current")
        limits, observed = evaluate_limits({name: read(root / name, 128) for name in names}, ceilings())
        checks.update(limits)
        report["limits"] = observed
        # Inspect only these fixed environment settings, never return raw environment.
        # Duplicate keys are refused rather than choosing one.
        stage = "environment"
        try:
            items = read(proc / "environ").split(b"\0")
            report["environment_source"] = "process"
        except PermissionError:
            items = unit_environment(run)
            report["environment_source"] = "unit"
        for key, expected in ENV_REQUIRED.items():
            entries = [item[len(key)+1:] for item in items if item.startswith(key+b"=")]
            checks[key.decode().lower()] = entries == [expected]
        stage = "listener"
        if report.get("environment_source") == "unit" and evidence is not None:
            # Dev42: root reads the RUNNING process's environment and socket ownership (booleans only).
            try:
                proof = evidence(pid)
            except Exception:                          # noqa: BLE001 - no proof means not proven, never a crash
                proof = None
            if (type(proof) is dict and proof.get("process_identified") is True
                    and type(proof.get("environment")) is dict
                    and set(proof["environment"]) == {k.decode().lower() for k in ENV_REQUIRED}):
                for key, ok in proof["environment"].items():
                    checks[key] = ok is True
                checks["loopback_listener"] = proof.get("loopback_listener_owned") is True
                report["environment_source"] = report["listener_source"] = "installer"
        lines = run(LISTEN).splitlines() if report.get("listener_source") != "installer" else None
        if lines is not None:
            fields = lines[0].split() if len(lines) == 1 else []
            owner_shown = "users:" in lines[0] if len(lines) == 1 else True
            checks["loopback_listener"] = (
                len(fields) >= 5 and fields[0] == "LISTEN" and fields[3] == "127.0.0.1:11435"
                and (re.search(r"\bpid=" + str(pid) + r"\b", lines[0]) is not None if owner_shown else True))
            # Without permission to see other processes' sockets, ss shows no owner: reported, never passing.
            report["listener_source"] = "process" if owner_shown else "address_only"
        # Re-read identity after sampling to reject a restart during observation.
        checks["stable_unit"] = dict(line.split("=", 1) for line in run(SHOW).splitlines()) == info
        # Review S2: the unit's configured Environment is not the running process's, and an address-only listener is
        # not proven to belong to the identified PID. Report them, but never as equivalent proof: inference stays
        # refused until process-level evidence is available (installer-side evidence is planned).
        checks["process_evidence"] = (report.get("environment_source"), report.get("listener_source")) in (
            ("process", "process"), ("installer", "installer"))
        report["resource_checks_passed"] = all(checks.values())
        if checks["loopback_listener"] and checks["stable_unit"]:
            try:
                report["model_pin_verified"] = local_ai.pinned_model_present(inventory())
            except (OSError, http.client.HTTPException, local_ai.LocalAIError):
                pass
        if not checks["process_evidence"] and all(v for k, v in checks.items() if k != "process_evidence"):
            report["error"] = "local_ai_process_evidence_unavailable"
        elif not report["resource_checks_passed"]:
            report["error"] = "local_ai_containment_required"
        elif not report["model_pin_verified"]:
            report["error"] = "local_ai_model_pin_mismatch"
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, UnicodeError):
        report["error"] = "local_ai_containment_unverified"
        report["unverified_stage"] = stage          # a fixed word, never the exception text
    return report
