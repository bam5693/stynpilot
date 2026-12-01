"""Dev46: owner-approved lifecycle for existing SYSTEM (root) systemd services.

Same shape as the Dev44 user-service profiles: the owner approves, with a passkey, ONE assistant to run a fixed set of
operations on a fixed set of existing system services for at most 30 days. Each unit is pinned by an identity digest
of its loaded definition (fragment path, unit text, executables, user, type). After that, each operation is GREEN
for that assistant and runs from the installer as fixed ``systemctl --system`` commands; a changed definition, an
expired, revoked or suspended grant, paused automation or a changed client authority stops it. Every operation is
recorded with its outcome.

Not delegated: creating, editing, masking or removing units; drop-ins; resource limits; services that keep the
computer reachable, secure, updated or able to sign in (``PROTECTED``); StyNpilot's own units; units generated at
run time. Starting a service runs its existing configuration with its existing privileges: the owner is told so.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import subprocess
from datetime import datetime, timezone

from .. import managed_activity
from .automation_policy import require_enabled
from .software_profiles import CLIENT, MAX_DAYS, MODES, SHA256, ProfileError

ACTION = "system_service_profile"
ACTIVITY = "service_change"
SERVICE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,95}\.service\Z")
OPERATIONS = ("start", "stop", "restart", "reload", "enable", "disable")
MAX_UNITS = 12
# Prefixes (case-insensitive) of services that are never delegated: remote access, networking and VPN, sign-in and
# display, system integrity and updates, security, StyNpilot itself and the separately managed local AI service.
PROTECTED = ("stynpilot", "ssh", "sshd", "openssh", "systemd-", "dbus", "polkit", "networkmanager", "network",
             "wpa_supplicant", "iwd", "tailscale", "wireguard", "wg-quick", "openvpn", "gdm", "sddm", "lightdm",
             "display-manager", "getty", "serial-getty", "console-", "user@", "user-runtime-dir@", "accounts-daemon",
             "apparmor", "auditd", "ufw", "firewalld", "nftables", "iptables", "netfilter", "fail2ban", "apt-",
             "unattended-upgrades", "packagekit", "snapd", "fwupd", "rsyslog", "udev", "udisks", "cryptsetup",
             "plymouth", "kmod", "ollama", "emergency", "rescue", "reboot", "poweroff", "halt", "kexec", "shutdown",
             "sudo", "pkexec", "login", "logind", "lvm", "mdadm", "multipathd", "zfs", "grub", "secureboot", "tpm")
FRAGMENT_DIRS = ("/usr/lib/systemd/system/", "/lib/systemd/system/", "/etc/systemd/system/")
IDENTITY = ("Id", "Names", "LoadState", "FragmentPath", "DropInPaths", "Type", "User", "Group", "ExecStart",
            "ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload", "Transient", "CanStart", "CanStop", "CanReload")
EXEC_RUNTIME = re.compile(r" ; start_time=\[[^\]]*\] ; stop_time=\[[^\]]*\] ; pid=[0-9]+ ; code=[^;{}]* ; status=[^;{}]* \}")
ACTIVE = frozenset({"active", "reloading", "inactive", "failed", "activating", "deactivating", "maintenance"})
STARTUP = frozenset({"enabled", "enabled-runtime", "disabled", "static", "indirect", "generated", "masked",
                     "masked-runtime", "linked", "linked-runtime", "alias", "transient", "bad", ""})
MAX_OUTPUT = 65536


def allowed_unit(unit):
    return bool(type(unit) is str and SERVICE.fullmatch(unit) and not unit.endswith("@.service")
                and not unit.lower().startswith(PROTECTED))


def require(ok, code="system_service_profile_invalid"):
    if not ok:
        raise ProfileError(code)


def check(payload, owner, device, now):
    keys = {"kind", "action", "name", "owner", "device", "client", "mode", "days", "revision", "expires_at"}
    if payload.get("mode") == "grant":
        keys |= {"authority", "targets", "operations"}
    require(payload.keys() == keys and payload["kind"] == "runner" and payload["action"] == ACTION
            and payload["name"] == "system-services" and (payload["owner"], payload["device"]) == (owner, device)
            and type(payload["client"]) is str and CLIENT.fullmatch(payload["client"])
            and type(payload["mode"]) is str and payload["mode"] in MODES
            and type(payload["days"]) is int and type(payload["revision"]) is int and payload["revision"] >= 0)
    if payload["mode"] == "grant":
        targets, operations = payload["targets"], payload["operations"]
        require(1 <= payload["days"] <= MAX_DAYS and type(payload["authority"]) is str
                and SHA256.fullmatch(payload["authority"]) and type(targets) is dict
                and 1 <= len(targets) <= MAX_UNITS
                and all(allowed_unit(unit) and type(value) is str and SHA256.fullmatch(value)
                        for unit, value in targets.items())
                and type(operations) is list and 1 <= len(operations) <= len(OPERATIONS)
                and all(type(value) is str and value in OPERATIONS for value in operations)
                and len(set(operations)) == len(operations))
    else:
        require(payload["days"] == 0)
    try:
        until = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise ProfileError("system_service_profile_invalid") from None
    require(0 < until.timestamp() - now <= 3600, "plan_invalid_or_expired")


def summary(payload):
    if payload["mode"] != "grant":
        return ["%s system service permissions on device ending %s."
                % (payload["mode"].capitalize(), payload["device"][-4:])]
    return ["Authorize %s to manage these existing SYSTEM services for %d days on device ending %s."
            % (payload["client"], payload["days"], payload["device"][-4:]),
            "Permitted operations are %s." % ", ".join(payload["operations"]),
            *["Service definition recorded for %s (%s)." % (name, digest[:12])
              for name, digest in sorted(payload["targets"].items())],
            "Starting a system service runs its existing configuration with its existing (often administrator) "
            "privileges. Enable/disable changes what starts when the computer boots.",
            "Services for remote access, networking, sign-in, security, updates and StyNpilot itself are never "
            "included. A changed service definition stops the grant for that service.",
            "The grant can be revoked or suspended. An operation already admitted may finish."]


def _run_fixed(argv, timeout=120):
    try:
        result = subprocess.run(argv, cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SYSTEMD_COLORS": "0"},
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise ProfileError("system_service_manager_unavailable") from None
    if len(result.stdout) > MAX_OUTPUT:
        raise ProfileError("system_service_output_too_large")
    return result.returncode, result.stdout.decode("utf-8", "replace")


class SystemServices:
    def __init__(self, runs, state, *, run=None):
        self.runs, self.state, self._runner = runs, state, run
        with runs._tx() as db:
            db.execute("CREATE TABLE IF NOT EXISTS system_service_policy (id INTEGER PRIMARY KEY CHECK(id=1), "
                       "revision INTEGER NOT NULL, suspended INTEGER NOT NULL)")
            db.execute("INSERT OR IGNORE INTO system_service_policy VALUES (1, 0, 0)")
            db.execute("CREATE TABLE IF NOT EXISTS system_service_grants (client TEXT PRIMARY KEY, expires REAL NOT NULL,"
                       " approval TEXT NOT NULL, authority TEXT NOT NULL, targets TEXT NOT NULL, operations TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS system_service_history (id TEXT PRIMARY KEY, started REAL NOT NULL, "
                       "client TEXT NOT NULL, approval TEXT NOT NULL, unit TEXT NOT NULL, operation TEXT NOT NULL, "
                       "outcome TEXT NOT NULL)")

    def _systemctl(self, *argv):
        return (self._runner or _run_fixed)(["/usr/bin/systemctl", "--system", "--no-pager", *argv])

    def _show(self, unit, properties):
        require(allowed_unit(unit), "system_service_is_protected_or_invalid")
        code, text = self._systemctl("show", "--property=" + ",".join(properties), "--", unit)
        require(code == 0, "system_service_status_unverified")
        try:
            fields = dict(line.split("=", 1) for line in text.splitlines() if line)
        except ValueError:
            raise ProfileError("system_service_status_unverified") from None
        require(fields.keys() <= set(properties), "system_service_status_unverified")
        return {key: fields.get(key, "") for key in properties}

    def inspect(self, unit):
        row = self._show(unit, ("Id", "LoadState", "ActiveState", "UnitFileState"))
        require(row["Id"] == unit and row["ActiveState"] in ACTIVE and row["UnitFileState"] in STARTUP,
                "system_service_status_unverified")
        return {"unit": unit, "load": row["LoadState"], "activity": row["ActiveState"],
                "startup": row["UnitFileState"] or "not-found"}

    def _definition(self, unit):
        fields = self._show(unit, IDENTITY)
        require(fields["Id"] == unit and fields["LoadState"] == "loaded" and fields["Transient"] == "no"
                and fields["FragmentPath"].startswith(FRAGMENT_DIRS) and ".." not in fields["FragmentPath"],
                "system_service_definition_not_delegable")
        require(all(path.startswith(("/etc/systemd/system/", "/usr/lib/systemd/system/", "/lib/systemd/system/"))
                    for path in fields["DropInPaths"].split()), "system_service_definition_not_delegable")
        for key in ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload"):
            fields[key] = EXEC_RUNTIME.sub(" }", fields[key])
        code, text = self._systemctl("cat", "--", unit)
        require(code == 0 and text.strip(), "system_service_definition_not_delegable")
        fields["source_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return fields

    def identity(self, unit):
        return hashlib.sha256(json.dumps(self._definition(unit), sort_keys=True).encode()).hexdigest()

    def targets(self, units):
        require(type(units) is list and 1 <= len(units) <= MAX_UNITS and len(set(units)) == len(units)
                and all(allowed_unit(unit) for unit in units), "system_service_is_protected_or_invalid")
        return {unit: self.identity(unit) for unit in units}

    @staticmethod
    def _state(db):
        return db.execute("SELECT revision,suspended FROM system_service_policy WHERE id=1").fetchone()

    def status(self, client):
        with self.runs._tx() as db:
            revision, paused = self._state(db)
            found = db.execute("SELECT expires,approval,targets,operations FROM system_service_grants WHERE client=?",
                               (client,)).fetchone()
            grant = dict(found) if found is not None else None
            if grant is not None:
                for key in ("targets", "operations"):
                    grant[key] = json.loads(grant[key])
                grant["active"] = grant["expires"] > self.runs.clock() and not paused
            audit = [dict(row) for row in db.execute(
                "SELECT id,started,unit,operation,approval,outcome FROM system_service_history WHERE client=? "
                "ORDER BY started DESC LIMIT 20", (client,))]
            return {"revision": revision, "suspended": bool(paused), "grant": grant, "history": audit}

    def apply(self, payload, approval):
        mode, client = payload["mode"], payload["client"]
        with self.runs._tx() as db:
            revision, paused = self._state(db)
            require(revision == payload["revision"], "system_service_profile_changed")
            if mode == "grant":
                db.execute("INSERT OR REPLACE INTO system_service_grants VALUES (?,?,?,?,?,?)",
                           (client, self.runs.clock() + payload["days"] * 86400, approval, payload["authority"],
                            json.dumps(payload["targets"]), json.dumps(payload["operations"])))
            elif mode == "revoke":
                db.execute("DELETE FROM system_service_grants WHERE client=?", (client,))
            else:
                paused = int(mode == "suspend")
            db.execute("UPDATE system_service_policy SET revision=?,suspended=? WHERE id=1", (revision + 1, paused))
        return {"ok": True, "revision": revision + 1, "mode": mode}

    def change(self, client, unit, mode, confirm):
        """Caller holds exclusive admission and the state operation lock, with no other change running."""
        require(type(mode) is str and mode in OPERATIONS and allowed_unit(unit))
        before = self.inspect(unit)
        if mode in ("enable", "disable"):
            require(before["startup"] in ("enabled", "disabled"), "system_service_startup_change_unsupported")
        authority = confirm()
        identity = self.identity(unit)
        job = secrets.token_hex(16)
        with self.runs._tx() as db:
            require_enabled(db)
            _, paused = self._state(db)
            grant = db.execute("SELECT * FROM system_service_grants WHERE client=?", (client,)).fetchone()
            require(not paused and grant is not None and grant["expires"] > self.runs.clock()
                    and grant["authority"] == authority and json.loads(grant["targets"]).get(unit) == identity
                    and mode in json.loads(grant["operations"]), "system_service_profile_inactive_or_changed")
            db.execute("INSERT INTO system_service_history VALUES (?,?,?,?,?,?,?)",
                       (job, self.runs.clock(), client, grant["approval"], unit, mode, "admitted"))
        outcome = "unverified"
        managed_activity.claim(self.state, ACTIVITY, job)
        try:
            argv = (mode, "--", unit) if mode in ("enable", "disable") else ("--job-mode=fail", mode, "--", unit)
            code, _ = self._systemctl(*argv)
            require(code == 0, "system_service_operation_failed")
            after = self.inspect(unit)
            desired = {"start": ("activity", "active"), "restart": ("activity", "active"),
                       "reload": ("activity", "active"), "stop": ("activity", "inactive"),
                       "enable": ("startup", "enabled"), "disable": ("startup", "disabled")}[mode]
            require(after[desired[0]] == desired[1], "system_service_outcome_unverified")
            outcome = "done"
            return {"ok": True, "audit_id": job, **after}
        except ProfileError as error:
            outcome = error.code if error.code.startswith("system_service_") else "failed"
            raise
        finally:
            with self.runs._tx() as db:
                db.execute("UPDATE system_service_history SET outcome=? WHERE id=?", (outcome, job))
            managed_activity.finish(self.state, ACTIVITY, job)
