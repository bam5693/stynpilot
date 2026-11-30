"""Fixed Ollama quiescence checks for an explicitly approved settlement.

The enrolled owner is trusted; direct manual service restarts are outside this
protocol. No AI-selected command, unit, path, UID or service name is accepted.
This module never starts the service. Call under exclusive restore admission.
"""
from __future__ import annotations

import os
import pwd
import re
import secrets
import subprocess
import time
from pathlib import Path

from .local_ai_readiness import UNIT, LISTEN, read_bounded
from .managed_activity import ActivityError


def service_cgroup(uid):
    if type(uid) is not int or uid <= 0:
        raise ActivityError("inference_owner_invalid")
    return Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{UNIT}")


def owner_command(uid, operation):
    """Fixed transient helper as the owner; installer retains ProtectHome=yes."""
    if type(uid) is not int or uid <= 0 or operation not in ("show", "stop"):
        raise ActivityError("inference_owner_invalid")
    account = pwd.getpwuid(uid)
    if account.pw_uid != uid:
        raise ActivityError("inference_owner_invalid")
    argv = ["/usr/bin/systemctl", "--user", operation]
    if operation == "show":
        argv += ["--no-pager", "--property=LoadState,ActiveState,MainPID,ControlGroup"]
    argv.append(UNIT)
    timeout = 5 if operation == "show" else 30
    unit = "stynpilot-inference-helper-" + secrets.token_hex(8)
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    cmd = ["/usr/bin/systemd-run", "--pipe", "--wait", "--collect", "--quiet", "--unit", unit,
           "--uid=" + str(uid), "--gid=" + str(account.pw_gid),
           "-p", "RuntimeMaxSec=" + str(timeout), "-p", "TimeoutStopSec=5",
           "-p", "ProtectSystem=strict", "-p", "PrivateNetwork=yes",
           "-p", "PrivateTmp=yes", "-p", "NoNewPrivileges=yes",
           "-p", "CapabilityBoundingSet=", "-p", "RestrictAddressFamilies=AF_UNIX",
           "-p", "MemoryMax=128M", "-p", "TasksMax=32",
           "--setenv=XDG_RUNTIME_DIR=/run/user/" + str(uid),
           "--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/" + str(uid) + "/bus",
           "--", *argv]
    try:
        result = subprocess.run(cmd, cwd="/", env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=timeout + 7, check=True)
    except subprocess.TimeoutExpired:
        # Same bounded helper cleanup pattern as broker/helper.py. Never
        # interpret a lost helper reply as a completed service operation.
        try:
            subprocess.run(["/usr/bin/systemctl", "kill", "--signal=SIGKILL", unit + ".service"],
                           cwd="/", env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=2, check=False)
        except (OSError, subprocess.SubprocessError):
            pass
        raise ActivityError("inference_unit_helper_timed_out") from None
    if len(result.stdout) > 16384:
        raise ActivityError("inference_unit_evidence_invalid")
    return result.stdout.decode("utf-8")


def listeners():
    result = subprocess.run(LISTEN, cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=5, check=True)
    return result.stdout


def empty_group(group, *, read=read_bounded):
    try:
        info = read(group / "cgroup.events", 1024)
    except FileNotFoundError:
        # Missing group is acceptable only if the group itself is gone;
        # a missing control in a still-present group is not evidence.
        try:
            os.lstat(group)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return False
    try:
        fields = dict(line.split() for line in info.decode("ascii").splitlines())
    except (ValueError, UnicodeError):
        return False
    return fields.get("populated") == "0"


def unit_info(uid, command):
    rows = command(uid, "show").splitlines()
    fields = dict(row.split("=", 1) for row in rows)
    if len(rows) != len(fields) or not {"LoadState", "ActiveState", "MainPID", "ControlGroup"} <= fields.keys():
        raise ActivityError("inference_unit_evidence_invalid")
    if fields["LoadState"] not in ("loaded", "not-found"):
        raise ActivityError("inference_unit_evidence_invalid")
    expected = str(service_cgroup(uid)).removeprefix("/sys/fs/cgroup")
    if fields["ControlGroup"] not in ("", expected):
        raise ActivityError("inference_unit_cgroup_mismatch")
    if fields["ActiveState"] == "active" and fields["ControlGroup"] != expected:
        raise ActivityError("inference_unit_cgroup_mismatch")
    return fields


def inactive(info):
    return info["ActiveState"] in ("inactive", "failed") and info["MainPID"] == "0"


def stop_and_verify(uid, *, command=owner_command, scan=listeners, empty=empty_group):
    """Stop only the fixed user unit, then verify its actual cgroup is empty.

    Must be invoked ONLY after the exact claim's independent approval is
    spent. A refused/uncertain check must retain the claim. A stopped service
    is not automatically restarted, even when clearing a failed claim.
    """
    group = service_cgroup(uid)
    try:
        before = unit_info(uid, command)
        if not inactive(before):
            command(uid, "stop")
        first = unit_info(uid, command)
        if not inactive(first) or not empty(group) or scan():
            raise ActivityError("inference_quiescence_unverified")
        second = unit_info(uid, command)
        if first != second or not empty(group) or scan():
            raise ActivityError("inference_quiescence_unverified")
    except ActivityError:
        raise
    except (OSError, KeyError, ValueError, subprocess.SubprocessError, UnicodeError):
        raise ActivityError("inference_quiescence_unverified") from None


RESIDENT_CEILING = 1024**3
IDLE_DEADLINE = 10
PROBE_DEADLINE = 45
REASONS = ("coding_job_active", "unit_not_active", "unit_main_pid_invalid", "unit_stopped_cgroup_populated", "listener_mismatch",
           "model_worker_present", "descendant_cgroup_present", "resident_memory_high", "swap_in_use",
           "samples_changed", "evidence_unreadable")


class IdleUnverified(ActivityError):
    """Typed, bounded quiescence evidence. Contains only enumerations and counters."""
    def __init__(self, evidence):
        super().__init__("inference_quiescence_unverified")
        self.evidence = evidence


def _memory_stat(raw):
    stats = {}
    for line in raw.decode("ascii").splitlines():
        key, value = line.split()
        stats[key] = int(value)
    return stats


def verify_idle(uid, *, command=owner_command, scan=listeners, read=read_bounded,
                clock=time.monotonic, sleep=time.sleep, deadline=IDLE_DEADLINE):
    """Bounded residual-service observation after a successful managed request.

    This is not a proof against direct manual traffic from the trusted owner.
    Keep the claim if the model worker, subgroup or more than 1 GiB of
    non-reclaimable memory remains, or if evidence is ambiguous. Never stop a
    service here. Returns bounded evidence; raises IdleUnverified with the last
    typed reason.

    Dev45: memory.current also counts reclaimable page cache charged while the
    model file was read. That cache stays charged after the model runner exits
    (live Dev44 idle service: about 2 GiB), so it is not activity evidence. The
    ceiling applies to anonymous + shared + currently mapped file memory, which
    still covers weights held or mapped by any process in the unit.
    """
    group = service_cgroup(uid)
    end = clock() + deadline
    evidence = {"reason": "evidence_unreadable", "samples": 0}

    def fail(reason, **observed):
        evidence.update(observed)
        evidence["reason"] = reason
        return None

    def sample():
        evidence["samples"] += 1
        info = unit_info(uid, command)
        evidence["active_state"] = info["ActiveState"] if info["ActiveState"] in (
            "active", "inactive", "failed", "activating", "deactivating", "reloading") else "other"
        if inactive(info):
            if empty_group(group, read=read) and not scan():
                return (info, "stopped")
            return fail("unit_stopped_cgroup_populated")
        if info["ActiveState"] != "active":
            return fail("unit_not_active")
        if not re.fullmatch(r"[1-9][0-9]{0,9}", info["MainPID"]) or info["MainPID"] == "1":
            return fail("unit_main_pid_invalid")
        pid = info["MainPID"]
        # The service must be the sole listener and have no model child process
        # or descendant cgroup.
        lines = scan().decode("utf-8").splitlines()
        evidence["listeners"] = len(lines)
        if len(lines) != 1:
            return fail("listener_mismatch")
        fields = lines[0].split()
        if len(fields) < 6 or fields[0] != "LISTEN" or fields[3] != "127.0.0.1:11435":
            return fail("listener_mismatch")
        if re.findall(r"\bpid=([0-9]+)\b", lines[0]) != [pid]:
            return fail("listener_mismatch")
        procs = read(group / "cgroup.procs", 4096).split()
        evidence["processes"] = len(procs)
        if procs != [pid.encode()]:
            return fail("model_worker_present")
        stats = dict(line.split() for line in read(group / "cgroup.stat", 4096).decode("ascii").splitlines())
        if stats.get("nr_descendants") != "0" or stats.get("nr_dying_descendants") != "0":
            return fail("descendant_cgroup_present")
        memory = _memory_stat(read(group / "memory.stat", 16384))
        resident = memory["anon"] + memory["shmem"] + memory["file_mapped"]
        evidence["memory_current"] = int(read(group / "memory.current", 128))
        evidence["memory_resident"] = resident
        swap = int(read(group / "memory.swap.current", 128))
        evidence["swap_current"] = swap
        if resident > RESIDENT_CEILING:
            return fail("resident_memory_high")
        if swap != 0:
            return fail("swap_in_use")
        return (info, "idle")
    try:
        while True:
            a = sample()
            if a is not None:
                b = sample()
                if b == a:
                    evidence["reason"] = None
                    evidence["outcome"] = a[1]
                    return dict(evidence)
                if b is not None:
                    fail("samples_changed")
            if clock() >= end:
                break
            sleep(0.25)
    except ActivityError:
        raise
    except (OSError, KeyError, ValueError, subprocess.SubprocessError, UnicodeError):
        evidence["reason"] = "evidence_unreadable"
    raise IdleUnverified(dict(evidence))


EVIDENCE = "inference-settlement-evidence.json"
_EVIDENCE_KEYS = {"reason": (str, type(None)), "outcome": str, "samples": int, "active_state": str, "listeners": int,
                  "processes": int, "memory_current": int, "memory_resident": int, "swap_current": int}


def _clean(evidence):
    out = {}
    for key, kinds in _EVIDENCE_KEYS.items():
        value = evidence.get(key) if type(evidence) is dict else None
        if key in evidence and isinstance(value, kinds) and type(value) is not bool:
            if type(value) is str and len(value) > 40:
                continue
            if type(value) is int and not 0 <= value < 1 << 50:
                continue
            out[key] = value
    if out.get("reason") is not None and out["reason"] not in REASONS:
        out["reason"] = "evidence_unreadable"
    return out


def record_evidence(state, job_id, evidence, *, at=None):
    """Durable typed result of the last settlement check for the exact claim (root-only, bounded, no raw output)."""
    import json
    from . import vault
    from .managed_activity import ID
    if type(job_id) is not str or not ID.fullmatch(job_id):
        raise ActivityError("activity_claim_invalid")
    data = {"job_id": job_id, "at": int(time.time() if at is None else at), **_clean(evidence)}
    vault._write_atomic(Path(state), EVIDENCE, json.dumps(data, sort_keys=True).encode("ascii"))


def last_evidence(state):
    """Return the validated last record or None. A damaged record is reported, never trusted."""
    import json
    from . import vault
    from .managed_activity import ID
    path = Path(state) / EVIDENCE
    if not os.path.lexists(path):
        return None
    try:
        data = json.loads(vault._read_private(path, 4096))
    except (OSError, ValueError, vault.VaultError):
        return {"damaged": True}
    if type(data) is not dict or type(data.get("job_id")) is not str or not ID.fullmatch(data["job_id"]) \
            or type(data.get("at")) is not int:
        return {"damaged": True}
    return {"job_id": data["job_id"], "at": data["at"], **_clean(data)}


# Dev45 claim binding (review 80bbdfc B1). Written by the installer in the SAME exclusive admission as the claim, before
# anything can start under it: what the reservation covers (plain text inference, or one exact coding job and its relay)
# and the kernel boot it was made in. The claim file format is unchanged for upgrade compatibility. A claim without a
# valid binding (made by an older build) is never settled by the GREEN paths; the owner passkey settlement remains.
BINDING = "inference-claim-binding.json"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


def boot_id(path=BOOT_ID):
    value = read_bounded(path, 64).decode("ascii").strip()
    if not _UUID.fullmatch(value):
        raise ActivityError("boot_identity_unreadable")
    return value


def bind(state, job_id, coding_job_id=None, *, current=None):
    import json
    from . import vault
    from .managed_activity import ID
    if type(job_id) is not str or not ID.fullmatch(job_id) or (
            coding_job_id is not None and (type(coding_job_id) is not str or not ID.fullmatch(coding_job_id))):
        raise ActivityError("activity_claim_invalid")
    record = {"job_id": job_id, "kind": "coding" if coding_job_id else "text", "coding_job_id": coding_job_id,
              "boot_id": (current or boot_id)()}
    vault._write_atomic(Path(state), BINDING, json.dumps(record, sort_keys=True).encode("ascii"))


def binding(state, job_id):
    """The validated binding of exactly this claim, or None (missing, damaged or another claim's)."""
    import json
    from . import vault
    from .managed_activity import ID
    try:
        data = json.loads(vault._read_private(Path(state) / BINDING, 1024))
    except (OSError, ValueError, vault.VaultError):
        return None
    if (type(data) is not dict or set(data) != {"job_id", "kind", "coding_job_id", "boot_id"}
            or data["job_id"] != job_id or data["kind"] not in ("text", "coding")
            or type(data["boot_id"]) is not str or not _UUID.fullmatch(data["boot_id"])
            or (data["kind"] == "text") != (data["coding_job_id"] is None)
            or (data["coding_job_id"] is not None and (type(data["coding_job_id"]) is not str
                                                       or not ID.fullmatch(data["coding_job_id"])))):
        return None
    return data


def unbind(state):
    from . import vault
    try:
        os.unlink(Path(state) / BINDING)
    except FileNotFoundError:
        return
    vault._fsync_dir(Path(state))


def previous_boot(record, *, current=None):
    """True only for a valid binding made in a different, readable boot. Any doubt: False."""
    if record is None:
        return False
    try:
        return record["boot_id"] != (current or boot_id)()
    except ActivityError:
        return False
