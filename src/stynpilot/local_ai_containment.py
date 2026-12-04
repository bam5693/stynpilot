"""Owner-approved resource containment for the owner's local Ollama user service (Dev40, assignment #4).

One fixed change, no AI-chosen values: the owner's own systemd user manager applies the readiness limits to the fixed
unit with ``systemctl --user set-property`` (live, no restart; the manager itself persists them in the owner's
``~/.config/systemd/user.control``; root never writes in the owner's home). The installer then reads the unit's real
cgroup controls and accepts the change only if every readiness limit holds. Otherwise, and on request later, it puts
back exactly the values it observed before.
"""
from __future__ import annotations

import pwd
from pathlib import Path
from fractions import Fraction
import re
import secrets
import subprocess

from . import inference_settlement, local_ai_readiness
from .local_ai_readiness import UNIT
from .managed_activity import ActivityError

LIMITS = ("MemoryHigh=7G", "MemoryMax=9G", "MemorySwapMax=0", "CPUQuota=400%", "TasksMax=128")
PROPERTIES = ("ActiveState", "ControlGroup", "MemoryHigh", "MemoryMax", "MemorySwapMax", "CPUQuotaPerSecUSec",
              "TasksMax")
_BYTES = re.compile(r"(?:[0-9]{1,20}|infinity)\Z")
_QUOTA = re.compile(r"(?:infinity|([0-9]{1,6})(?:\.([0-9]{1,6}))?(s|ms|us))\Z")
_CONTROLS = ("memory.high", "memory.max", "memory.swap.max", "pids.max", "cpu.max", "memory.current")


def owner_systemctl(uid, argv, *, timeout=20, helper_unit=None, dispatch_dir=None, source=None, startup=None,
                    launch=False):
    """``systemctl --user`` as the owner, in the same fixed transient helper the settlement uses."""
    if type(uid) is not int or uid <= 0:
        raise ActivityError("inference_owner_invalid")
    account = pwd.getpwuid(uid)
    if helper_unit is not None and not re.fullmatch(r"stynpilot-service-change-[a-f0-9]{32}(?:-restore)?", helper_unit):
        raise ActivityError("invalid_service_helper")
    if (helper_unit is None) != (dispatch_dir is None):
        raise ActivityError("invalid_service_helper")
    unit = helper_unit or "stynpilot-ollama-contain-" + secrets.token_hex(8)
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    cmd = ["/usr/bin/systemd-run", "--pipe", "--wait", "--collect", "--quiet", "--unit", unit,
           "--uid=" + str(uid), "--gid=" + str(account.pw_gid),
           "-p", "RuntimeMaxSec=" + str(timeout), "-p", "TimeoutStopSec=5",
           "-p", "ProtectSystem=strict", "-p", "ProtectHome=read-only", "-p", "PrivateNetwork=yes",
           "-p", "PrivateTmp=yes", "-p", "NoNewPrivileges=yes",
           "-p", "CapabilityBoundingSet=", "-p", "RestrictAddressFamilies=AF_UNIX",
           "-p", "MemoryMax=128M", "-p", "TasksMax=32",
           "--setenv=XDG_RUNTIME_DIR=/run/user/" + str(uid),
           "--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/" + str(uid) + "/bus"]
    actor = ["/usr/bin/systemctl", "--user", *argv]
    if launch:
        # Dev45: only the fixed transient start of the managed Ollama unit (broker/ollama_runtime.start_argv).
        from .broker import ollama_runtime
        if helper_unit is not None or startup is not None or not ollama_runtime.launch_allowed(list(argv)):
            raise ActivityError("invalid_service_helper")
        actor = list(argv)
    if startup is not None:
        if dispatch_dir is None or source is None:
            raise ActivityError("invalid_service_helper")
        cmd += ["-p", "ReadWritePaths=" + account.pw_dir, "--setenv=HOME=" + account.pw_dir]
        actor = ["/usr/bin/python3", "-IB", str(Path(__file__).with_name("service_startup.py")), *startup]
    if dispatch_dir is not None:
        cmd += ["-p", f"BindReadOnlyPaths={dispatch_dir}:/run/stynpilot-service-dispatch"]
        code = (
            "import hashlib,os,subprocess,sys\n"
            "if not os.path.isfile('/run/stynpilot-service-dispatch/dispatch'): sys.exit(41)\n"
            "unit,digest=sys.argv[1:3]\n"
            "if unit:\n"
            "    show=subprocess.run(['/usr/bin/systemctl','--user','cat','--no-pager','--',unit],"
            "capture_output=True,timeout=5)\n"
            "    if show.returncode or hashlib.sha256(show.stdout).hexdigest()!=digest: sys.exit(42)\n"
            "if not os.path.isfile('/run/stynpilot-service-dispatch/dispatch'): sys.exit(41)\n"
            "os.execv(sys.argv[3],sys.argv[3:])")
        actor = ["/usr/bin/python3", "-IB", "-c", code, *(source or ("", "")), *actor]
    cmd += ["--", *actor]
    try:
        result = subprocess.run(cmd, cwd="/", env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout + 7, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        if not isinstance(error, subprocess.TimeoutExpired):
            raise ActivityError("local_ai_containment_unverified") from None
        try:
            subprocess.run(["/usr/bin/systemctl", "kill", "--signal=SIGKILL", unit + ".service"], cwd="/", env=env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=2, check=False)
        except (OSError, subprocess.SubprocessError):
            pass
        raise ActivityError("local_ai_containment_unverified") from None
    if result.returncode or len(result.stdout) > 16384:
        raise ActivityError("local_ai_containment_unverified")
    try:
        return result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise ActivityError("local_ai_containment_unverified") from None


def show(uid, systemctl):
    rows = systemctl(uid, ["show", "--no-pager", "--property=" + ",".join(PROPERTIES), UNIT]).splitlines()
    fields = dict(row.split("=", 1) for row in rows if "=" in row)
    if len(fields) != len(rows) or set(fields) != set(PROPERTIES):
        raise ActivityError("local_ai_containment_unverified")
    expected = str(inference_settlement.service_cgroup(uid)).removeprefix("/sys/fs/cgroup")
    if fields["ActiveState"] != "active" or fields["ControlGroup"] != expected:
        raise ActivityError("local_ai_service_not_running")
    return fields


def restorable(before):
    """The exact ``set-property`` arguments that put the observed values back; refuses anything unexpected."""
    if type(before) is not dict or set(before) != set(PROPERTIES) - {"ActiveState", "ControlGroup"}:
        raise ActivityError("local_ai_containment_rollback_invalid")
    args = []
    for name in ("MemoryHigh", "MemoryMax", "MemorySwapMax", "TasksMax"):
        value = before[name]
        if type(value) is not str or not _BYTES.fullmatch(value):
            raise ActivityError("local_ai_containment_rollback_invalid")
        args.append("%s=%s" % (name, value))
    quota = before["CPUQuotaPerSecUSec"]
    found = _QUOTA.fullmatch(quota) if type(quota) is str else None
    if found is None:
        raise ActivityError("local_ai_containment_rollback_invalid")
    if quota == "infinity":
        args.append("CPUQuota=")                       # systemd: empty = no quota
    else:
        whole, fraction, unit = found.groups()
        exact = Fraction(whole + "." + (fraction or "0")) * {"s": 10 ** 6, "ms": 10 ** 3, "us": 1}[unit]
        if exact.denominator != 1:
            raise ActivityError("local_ai_containment_rollback_invalid")
        micro = int(exact)
        if not 0 < micro <= 10 ** 9 or micro % 10 ** 4:
            raise ActivityError("local_ai_containment_rollback_invalid")
        args.append("CPUQuota=%d%%" % (micro // 10 ** 4))
    return args


def contained(uid, read=local_ai_readiness.read_bounded):
    group = inference_settlement.service_cgroup(uid)
    try:
        checks, observed = local_ai_readiness.evaluate_limits({name: read(group / name, 128) for name in _CONTROLS},
                                                              local_ai_readiness.ceilings())
    except (OSError, ValueError, KeyError):
        raise ActivityError("local_ai_containment_unverified") from None
    return all(checks.values()), observed


def controls_match(uid, before, read=local_ai_readiness.read_bounded):
    """Do the unit's REAL cgroup controls equal the recorded systemd values? (review S2: not just systemd's fields)"""
    group = inference_settlement.service_cgroup(uid)
    try:
        def control(name):
            return read(group / name, 128).decode("ascii").strip()
        for prop, name in (("MemoryHigh", "memory.high"), ("MemoryMax", "memory.max"),
                           ("MemorySwapMax", "memory.swap.max"), ("TasksMax", "pids.max")):
            if control(name) != ("max" if before[prop] == "infinity" else before[prop]):
                return False
        quota, period = control("cpu.max").split()
        wanted = [a for a in restorable(before) if a.startswith("CPUQuota=")][0][len("CPUQuota="):]
        if wanted == "":
            return quota == "max"
        return quota != "max" and int(quota) * 100 == int(wanted[:-1]) * int(period)
    except (OSError, ValueError, KeyError, IndexError, UnicodeError, ActivityError):
        return False


def _put_back(uid, before, back, systemctl, read):
    try:
        systemctl(uid, ["set-property", UNIT, *back])
        fields = show(uid, systemctl)
    except Exception:                                    # noqa: BLE001 - any failure here is "not proven"
        raise ActivityError("local_ai_containment_rollback_unverified") from None
    if {k: v for k, v in fields.items() if k in before} != before or not controls_match(uid, before, read):
        raise ActivityError("local_ai_containment_rollback_unverified")


def apply(uid, *, persist, systemctl=owner_systemctl, read=local_ai_readiness.read_bounded, limits=None):
    """Apply the fixed limits live. ``persist(before)`` must durably record the current values BEFORE anything is
    changed (review S2), so they survive a crash and can be put back by a later approved rollback. Any failure after
    the change was dispatched, of any type, triggers the put-back; a put-back that cannot be proven on the real
    cgroup raises ``local_ai_containment_rollback_unverified`` (the caller raises owner attention)."""
    try:
        fields = show(uid, systemctl)
    except ActivityError as error:                     # nothing dispatched yet: proven unchanged
        raise ActivityError("local_ai_service_not_running" if error.code == "local_ai_service_not_running"
                            else "local_ai_containment_unverified_before_change") from None
    before = {k: fields[k] for k in PROPERTIES if k not in ("ActiveState", "ControlGroup")}
    back = restorable(before)                          # refuse up front if we could not undo it
    persist(before)                                    # durable before the first change
    try:
        # Dev67: ``limits`` (resource_plan.local_ai_limits) replaces the fixed values; None keeps the reviewed LIMITS.
        if limits is None:
            wanted = LIMITS
        else:
            from . import resource_plan
            wanted = resource_plan.local_ai_properties(limits)
        systemctl(uid, ["set-property", UNIT, *wanted])
        ok, observed = contained(uid, read)
        if ok and show(uid, systemctl)["ActiveState"] == "active":
            return {"limits": observed, "before": before}
    except Exception:                                    # noqa: BLE001 - every post-dispatch failure is put back
        pass
    _put_back(uid, before, back, systemctl, read)
    raise ActivityError("local_ai_containment_not_applied_restored")


def roll_back(uid, before, *, systemctl=owner_systemctl, read=local_ai_readiness.read_bounded):
    back = restorable(before)
    _put_back(uid, before, back, systemctl, read)
    return {"restored": before}
