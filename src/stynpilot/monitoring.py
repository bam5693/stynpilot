"""Dev61: proactive health and security monitoring with actionable alerts, plus automatic recovery of StyNpilot's own
sessions after an unexpected restart.

Read-only checks with fixed commands (no shell, short timeouts, bounded output, no value from an assistant reaches a
command). Each alert says what is wrong and which StyNpilot operation fixes or explains it (``next``). The owner
service runs ``Monitor.tick`` every few minutes; results persist in ``alerts.json`` (owner state folder) so an
assistant sees what changed since it last looked (``monitor.alerts``): active alerts with first/last seen, recently
resolved ones, and the recovery actions taken.

Automatic recovery only touches what StyNpilot itself started for the owner (today: the libvirt session service that
runs the owner's VMs). It never restarts system services, never changes settings and never starts a VM.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

from . import health

LEVELS = ("info", "warning", "critical")
DISK_WARN, DISK_CRIT = 90.0, 95.0
MEMORY_WARN = 92.0
TEMP_WARN, TEMP_CRIT = 85.0, 95.0
SSH_FAILURES_WARN = 20
MAX_FAILED_UNITS = 10
RESOLVED_KEEP = 20
EVENTS_KEEP = 30
INTERVAL = 300.0
_UNIT = re.compile(r"[A-Za-z0-9@_.:\\-]{1,120}\.(service|socket|mount|timer|target|path|swap|scope|slice|automount)\Z")
_ALERT_ID = re.compile(r"[A-Za-z0-9_.:@\-\\]{1,160}\Z")
CRITICAL_SYSTEM_UNITS = ("stynpilot-installer.service", "NetworkManager.service", "tailscaled.service")
REBOOT_FLAG = "/var/run/reboot-required"
APT_CHECK = "/usr/lib/update-notifier/apt-check"


def real_run(argv, timeout=10):
    """(returncode, stdout, stderr), fixed argv, quiet environment, bounded output."""
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"}
    for keep in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "HOME"):
        if keep in os.environ:
            env[keep] = os.environ[keep]
    try:
        done = subprocess.run(argv, capture_output=True, timeout=timeout, env=env, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return 127, "", ""
    return done.returncode, done.stdout[:65536].decode("utf-8", "replace"), done.stderr[:4096].decode("utf-8", "replace")


def alert(alert_id, level, title, detail, next_step=None):
    return {"id": alert_id, "level": level, "title": title, "detail": detail, "next": next_step}


# -- checks ---------------------------------------------------------------------------------------------------------
def check_health(snapshot):
    found = []
    disk = snapshot.get("disk_used_percent")
    if disk is not None and disk >= DISK_WARN:
        found.append(alert("disk.full", "critical" if disk >= DISK_CRIT else "warning", "Disk almost full",
                           "The fullest disk is %.0f%% used." % disk,
                           "files_search / software.installed-any to find what to remove; ask the owner before deleting"))
    memory = snapshot.get("memory_used_percent")
    if memory is not None and memory >= MEMORY_WARN:
        found.append(alert("memory.high", "warning", "Memory nearly used up", "%.0f%% of memory is in use." % memory,
                           "computer_system_status to see what is running; stop idle VMs or containers"))
    temp = snapshot.get("cpu_temperature_c")
    if temp is not None and temp >= TEMP_WARN:
        found.append(alert("temperature.high", "critical" if temp >= TEMP_CRIT else "warning", "Running hot",
                           "Highest CPU/system temperature is %.0f C." % temp,
                           "fan.status and hardware.inventory; check the pump/radiator if it stays high"))
    return found


def failed_units(run, user=False):
    argv = ["/usr/bin/systemctl"] + (["--user"] if user else []) + ["--failed", "--no-legend", "--plain", "--no-pager"]
    code, out, _ = run(argv)
    if code != 0:
        return None
    units = []
    for line in out.splitlines():
        name = (line.split() or [""])[0]
        if _UNIT.fullmatch(name) and name not in units:
            units.append(name)
    return units[:MAX_FAILED_UNITS]


class CheckUnavailable(Exception):
    """A check could not establish a result."""


def check_units(run, user=None):
    found = []
    groups = (False, True) if user is None else (user,)
    for user in groups:
        units = failed_units(run, user=user)
        if units is None:
            raise CheckUnavailable("service inventory unavailable")
        for unit in units:
            critical = not user and unit in CRITICAL_SYSTEM_UNITS
            found.append(alert("unit.failed:%s%s" % ("user:" if user else "", unit), "critical" if critical else "warning",
                               "A %s service failed" % ("user" if user else "system"), "%s is in the failed state." % unit,
                               ("services.status unit=%s, then services.change restart (user-services grant)" if user else
                                "services.system-status unit=%s, then services.system-change restart (owner grant)")
                               % unit))
    return found


def check_stynpilot(run):
    code, out, _ = run(["/usr/bin/systemctl", "is-active", "stynpilot-installer.service"])
    state = out.strip()[:32]
    if code == 127 or not state:
        raise CheckUnavailable("installer status unavailable")
    if state != "active":
        return [alert("stynpilot.installer", "critical", "StyNpilot's installer service is not running",
                      "stynpilot-installer.service is %s: approvals, installs and grants cannot run." % (state or "unknown"),
                      "system.doctor; the owner may need to restart the computer")]
    return []


def check_reboot(reboot_flag=REBOOT_FLAG):
    try:
        os.stat(reboot_flag)
    except FileNotFoundError:
        return []
    except OSError as error:
        raise CheckUnavailable("reboot status unavailable") from error
    return [alert("system.reboot_required", "warning", "Restart needed",
                  "Installed updates take effect after a restart.",
                  "power.request-change mode=reboot (owner fingerprint) when nothing is running")]


def check_security_updates(run):
    if not os.access(APT_CHECK, os.X_OK):
        raise CheckUnavailable("apt security check unavailable")
    code, _, err = run([APT_CHECK], timeout=60)
    match = re.fullmatch(r"\s*([0-9]{1,6});([0-9]{1,6})\s*", err or "")
    if code != 0 or not match:
        raise CheckUnavailable("apt security check failed")
    if int(match.group(2)) > 0:
        return [alert("updates.security", "warning", "Security updates waiting",
                      "%s security update(s) of %s pending." % (match.group(2), match.group(1)),
                      "commander_request_software_install / software.install-routine within a software grant")]
    return []


def check_updates(run, reboot_flag=REBOOT_FLAG):
    return check_reboot(reboot_flag) + check_security_updates(run)

def check_ssh(run):
    code, out, err = run(["/usr/bin/journalctl", "--no-pager", "-o", "cat", "--since", "-24h",
                        "_SYSTEMD_UNIT=ssh.service"], timeout=15)
    if code != 0 or err.strip():
        raise CheckUnavailable("SSH journal unavailable or incomplete")
    failures = sum(1 for line in out.splitlines() if "Failed password" in line or "Invalid user" in line)
    if failures >= SSH_FAILURES_WARN:
        return [alert("security.ssh_failures", "warning", "Many failed SSH logins",
                      "%d failed SSH login attempts in the last 24 hours." % failures,
                      "computer_logs unit=ssh.service; consider limiting SSH to Tailscale")]
    return []


def boot_id(proc="/proc"):
    try:
        value = Path(proc, "sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return None
    return value if re.fullmatch(r"[0-9a-f-]{36}", value) else None


# -- persistence ----------------------------------------------------------------------------------------------------
class AlertLog:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.path = self.folder / "alerts.json"

    def load(self):
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            data = {}
        if type(data) is not dict:
            data = {}
        data.setdefault("active", {})
        data.setdefault("resolved", [])
        data.setdefault("events", [])
        data.setdefault("boot_id", None)
        data.setdefault("checked", None)
        data.setdefault("expect", {})
        data.setdefault("checks", {})
        return data

    @contextlib.contextmanager
    def locked(self):
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.folder / ".monitor.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def save(self, data):
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(prefix=".alerts.", suffix=".tmp", dir=self.folder)
        try:
            with os.fdopen(fd, "w") as handle:
                json.dump(data, handle, sort_keys=True)
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    @staticmethod
    def merge(data, found, now, unavailable=()):
        """New alerts get first_seen; ones no longer found move to resolved. Returns the ids that are new."""
        active, new = data["active"], []
        current = {}
        for item in found:
            if type(item) is not dict or not _ALERT_ID.fullmatch(str(item.get("id"))) or item.get("level") not in LEVELS:
                continue
            old = active.get(item["id"])
            current[item["id"]] = {**item, "first_seen": old["first_seen"] if old else now, "last_seen": now}
            if old is None:
                new.append(item["id"])
        for alert_id, old in active.items():
            if alert_id not in current and any(
                (alert_id.startswith("unit.failed:") and not alert_id.startswith("unit.failed:user:"))
                if prefix == "unit.failed:system:" else alert_id.startswith(prefix)
                for prefix in unavailable
            ):
                current[alert_id] = old
            elif alert_id not in current:
                data["resolved"] = ([{**old, "resolved": now}] + data["resolved"])[:RESOLVED_KEEP]
        data["active"] = current
        data["checked"] = now
        return new

    @staticmethod
    def event(data, now, kind, detail):
        data["events"] = ([{"at": now, "kind": kind, "detail": detail}] + data["events"])[:EVENTS_KEEP]


# -- the monitor ----------------------------------------------------------------------------------------------------
class Monitor:
    """One pass: run every check, merge into the log, recover StyNpilot's own sessions after a restart."""

    def __init__(self, folder, *, run=real_run, clock=time.time, uid=None, snapshot=None, proc="/proc",
                 reboot_flag=REBOOT_FLAG, recover_vm_session=None):
        self.log = AlertLog(folder)
        self.run, self.clock, self.proc, self.reboot_flag = run, clock, proc, reboot_flag
        self.uid = os.getuid() if uid is None else uid
        self.snapshot = snapshot or (lambda: health.snapshot(storage_paths=("/", os.path.expanduser("~"))))
        self.recover_vm_session = recover_vm_session or self._vm_session

    def _vm_session(self):
        from . import vms
        vms.ensure_session(self.uid)

    def checks(self):
        found, unavailable, coverage = [], [], {}
        try:
            snapshot = self.snapshot()
        except Exception:
            snapshot = {}
        def observe(name, prefix, check):
            try:
                found.extend(check())
                coverage[name] = "ok"
            except Exception:
                unavailable.append(prefix)
                coverage[name] = "unavailable"
        def metric(key):
            value = snapshot.get(key)
            if value is None:
                raise CheckUnavailable("metric missing")
            return check_health({key: value})
        for name, key, prefix in (("disk", "disk_used_percent", "disk."),
                                  ("memory", "memory_used_percent", "memory."),
                                  ("temperature", "cpu_temperature_c", "temperature.")):
            observe(name, prefix, lambda key=key: metric(key))
        observe("system_units", "unit.failed:system:", lambda: check_units(self.run, user=False))
        observe("user_units", "unit.failed:user:", lambda: check_units(self.run, user=True))
        observe("installer", "stynpilot.installer", lambda: check_stynpilot(self.run))
        observe("reboot", "system.reboot_required", lambda: check_reboot(self.reboot_flag))
        observe("updates", "updates.security", lambda: check_security_updates(self.run))
        observe("ssh", "security.ssh_failures", lambda: check_ssh(self.run))
        return found, unavailable, coverage

    def expect(self, name, value=True):
        """Remember that the owner uses something StyNpilot should bring back after a restart (e.g. VMs)."""
        with self.log.locked():
            data = self.log.load()
            if bool(data["expect"].get(name)) != bool(value):
                data["expect"][name] = bool(value)
                self.log.save(data)

    def tick(self):
        with self.log.locked():
            return self._tick()

    def _tick(self):
        now = self.clock()
        data = self.log.load()
        current_boot = boot_id(self.proc)
        restarted = data["boot_id"] is not None and current_boot is not None and current_boot != data["boot_id"]
        if restarted:
            AlertLog.event(data, now, "restart_detected", "The computer restarted since the last check.")
        data["boot_id"] = current_boot or data["boot_id"]
        if data["expect"].get("vm_session"):
            try:
                from . import vms
                if not vms._socket_ready(self.uid):
                    self.recover_vm_session()
                    AlertLog.event(data, now, "recovered", "Started the VM session service again.")
            except Exception as error:                  # noqa: BLE001 - reported as an alert, never raised
                code = getattr(error, "code", type(error).__name__)
                data.setdefault("recovery_errors", {})["vm_session"] = str(code)[:80]
        found, unavailable, coverage = self.checks()
        for name, status in coverage.items():
            old = data['checks'].get(name, {})
            data['checks'][name] = {'status': status, 'checked_at': now,
                                    'last_success': now if status == 'ok' else old.get('last_success')}
        if data.get("recovery_errors", {}).get("vm_session"):
            found.append(alert("recovery.vm_session", "warning", "VM service could not be restarted",
                               "Automatic recovery failed: %s." % data["recovery_errors"]["vm_session"], "vm.list"))
            data["recovery_errors"].pop("vm_session", None)
        new = AlertLog.merge(data, found, now, unavailable)
        self.log.save(data)
        return {"new": new, "active": len(data["active"]), "restarted": restarted}

    def report(self):
        data = self.log.load()
        order = {level: i for i, level in enumerate(reversed(LEVELS))}
        active = sorted(data["active"].values(), key=lambda a: (order.get(a.get("level"), 9), a.get("first_seen") or 0))
        return {"checked_at": data["checked"], "checks": data["checks"], "active": active, "resolved": data["resolved"][:10],
                "events": data["events"][:10], "counts": {level: sum(1 for a in active if a.get("level") == level)
                                                          for level in LEVELS},
                "note": "Checked every %d minutes by StyNpilot; monitor.check runs a pass now." % int(INTERVAL // 60)}


def start(folder, *, interval=INTERVAL, **options):
    """Background thread in the owner service. Never raises; a failed pass waits for the next one."""
    import threading
    monitor = Monitor(folder, **options)
    stop = threading.Event()

    def loop():
        while True:
            try:
                monitor.tick()
            except Exception:                           # noqa: BLE001
                pass
            if stop.wait(interval):
                return
    thread = threading.Thread(target=loop, name="stynpilot-monitor", daemon=True)
    thread.start()
    return monitor, stop
