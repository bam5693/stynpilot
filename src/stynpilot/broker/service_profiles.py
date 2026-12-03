"""Owner-approved lifecycle for existing user systemd services."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import pwd
import re
import secrets
import subprocess
import time
from datetime import datetime, timezone

from ..local_ai_containment import owner_systemctl, restorable
from ..local_ai_readiness import UNIT as MANAGED_OLLAMA
from .. import managed_activity, vault
from ..managed_activity import ActivityError
from .fetch_lifecycle import proven_stopped
from .automation_policy import require_enabled
from .software_profiles import CLIENT, MAX_DAYS, MODES, SHA256, ProfileError

ACTION = "service_profile"
SERVICE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,95}\.service\Z")
STATES = frozenset({"loaded", "not-found", "masked", "error", "bad-setting", "merged"})
ACTIVE = frozenset({"active", "reloading", "inactive", "failed", "activating", "deactivating", "maintenance", "refreshing"})
STARTUP = frozenset({"enabled", "enabled-runtime", "linked", "linked-runtime", "alias", "masked", "masked-runtime",
                     "static", "disabled", "indirect", "generated", "transient", "bad", "not-found", ""})
CONTROL = frozenset({"start", "stop", "restart", "enable", "disable", "configure"})
LIFECYCLE = ("Id", "LoadState", "ActiveState", "UnitFileState")
IDENTITY = ("FragmentPath", "DropInPaths", "NeedDaemonReload", "Type", "User", "NoNewPrivileges", "ExecCondition",
            "ExecStartPre", "ExecStart", "ExecStartPost", "ExecStop", "ExecStopPost", "ExecReload", "Environment",
            "EnvironmentFiles", "WorkingDirectory", "RootDirectory", "RootImage", "Requires", "Requisite", "BindsTo",
            "PartOf", "Conflicts", "Wants", "PropagatesStopTo", "OnFailure", "OnSuccess", "JoinsNamespaceOf",
            "FailureAction", "SuccessAction", "Restart", "Names", "KillMode",
            "ConflictedBy", "RequiredBy", "WantedBy", "BoundBy", "RequisiteOf", "ConsistsOf", "StopPropagatedFrom",
            "Triggers", "TriggeredBy", "Upholds", "UpheldBy")
EXEC_FIELDS = tuple(field for field in IDENTITY if field.startswith("Exec"))
EXEC_PATH = re.compile(r"\{ path=([^; ]+) ; ")
EXEC_RUNTIME = re.compile(r" ; start_time=\[[^\]]*\] ; stop_time=\[[^\]]*\] ; pid=[0-9]+ ; code=[^;{}]* ; status=[^;{}]* \}")
EMPTY_IF_OMITTED = frozenset((*EXEC_FIELDS, "EnvironmentFiles"))
UNIT_SETS = {"Requires": {"app.slice", "basic.target"}, "Conflicts": {"shutdown.target"}, "WantedBy": {"default.target"},
             **dict.fromkeys(("Requisite", "BindsTo", "PartOf", "Wants", "PropagatesStopTo", "OnFailure", "OnSuccess",
                              "JoinsNamespaceOf", "ConflictedBy", "RequiredBy", "BoundBy", "RequisiteOf", "ConsistsOf",
                              "StopPropagatedFrom", "Triggers", "TriggeredBy", "Upholds", "UpheldBy"), frozenset())}
ACTIVITY = "service_change"
HELPER = re.compile(r"stynpilot-service-change-[a-f0-9]{32}(?:-restore)?\.service\Z")
COMMAND_RUNNERS = re.compile(r"(?:ba|da|fi|z|tc|c|k)?sh|env|node(js)?|deno|bun|python[0-9.]*|perl|ruby|php|lua|"
                             r"systemctl|systemd.*|sudo|pkexec|doas|make|gmake|nix|git|flatpak|docker|podman", re.I)
# Dev62: services installed by system packages (Podman, OBEX, Baloo, ...). Their unit files and drop-ins live in
# root-owned folders the owner's account cannot change, so the package's own choices (dependencies, Type, privileges,
# helper programs under /usr) are accepted as they are; an assistant can only run that exact, package-defined unit.
VENDOR_DIRS = (Path("/usr/lib/systemd/user"), Path("/usr/share/systemd/user"), Path("/etc/systemd/user"),
               Path("/usr/local/lib/systemd/user"))
VENDOR_TYPES = frozenset({"simple", "exec", "notify", "notify-reload", "forking", "oneshot", "dbus"})


# Dev62.1 (review dev62-vendor-service-review): what a package service's operations can reach. Starting it pulls in
# (and stopping/restarting it affects) other units; every one of those must be package-defined too, is fingerprinted
# into the service's identity (a change after the grant is detected), and may not be protected.
PULLS_IN = ("Requires", "Requisite", "BindsTo", "Wants", "Upholds", "OnFailure", "OnSuccess", "PropagatesStopTo",
            "JoinsNamespaceOf", "Triggers", "TriggeredBy")
STOPPED_WITH = ("RequiredBy", "BoundBy", "ConsistsOf")          # units that stop when this one stops
DEPENDENCY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:@\\-]{0,150}\.(service|socket|target|slice|path|timer|mount|automount|"
                        r"scope|device|swap)\Z")
PASSIVE = frozenset({"target", "slice", "device", "mount", "automount", "swap", "scope"})   # no program of their own
ORDINARY = frozenset({"dbus.socket", "dbus.service"})        # the user bus every desktop service relies on
MAX_DEPENDENCIES, MAX_DEPTH = 24, 3
DEP_FIELDS = ("Id", "LoadState", "FragmentPath", "DropInPaths", "NeedDaemonReload", *PULLS_IN, *STOPPED_WITH)


def root_owned(path):
    """The file and every folder above it belong to root and nobody else can write them."""
    import os
    import stat as stat_module
    try:
        path = Path(path)
        for item in (path, *path.parents):
            info = os.lstat(item)
            if stat_module.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return False
    except OSError:
        return False
    return True


def vendor_unit(fragment, drop_ins, *, owned=root_owned):
    if not fragment:
        return False
    paths = [Path(fragment)] + [Path(p) for p in (drop_ins or "").split()]
    return all(any(p.parent == d or d in p.parents for d in VENDOR_DIRS) and ".." not in p.parts and owned(p)
               for p in paths)


LIMITS = {"memory_mib": (16, 32768, "MemoryMax", lambda v: f"{v}M"),
          "cpu_percent": (10, 1600, "CPUQuota", lambda v: f"{v}%"),
          "tasks": (4, 4096, "TasksMax", str)}


def allowed_unit(unit):
    return bool(type(unit) is str and SERVICE.fullmatch(unit)
                and (unit == MANAGED_OLLAMA or not unit.lower().startswith(("stynpilot", "dbus", "systemd", "gpg-agent",
                                                                            "ssh-agent", "pipewire", "wireplumber"))))


def require(ok, code="service_profile_invalid"):
    if not ok:
        raise ProfileError(code)


def check(payload, owner, device, now):
    modes = {"kind", "action", "name", "owner", "device", "client", "mode", "days", "revision", "expires_at"}
    if payload.get("mode") == "grant":
        modes |= {"authority", "targets", "operations"}
    require(payload.keys() == modes and payload["kind"] == "runner" and payload["action"] == ACTION
            and payload["name"] == "user-services" and (payload["owner"], payload["device"]) == (owner, device)
            and type(payload["client"]) is str and CLIENT.fullmatch(payload["client"])
            and type(payload["mode"]) is str and payload["mode"] in MODES
            and type(payload["days"]) is int and type(payload["revision"]) is int and payload["revision"] >= 0)
    if payload["mode"] == "grant":
        targets, operations = payload["targets"], payload["operations"]
        require(1 <= payload["days"] <= MAX_DAYS and type(payload["authority"]) is str
                and SHA256.fullmatch(payload["authority"]) and type(targets) is dict and 1 <= len(targets) <= 12
                and all(allowed_unit(unit) and type(value) is str and SHA256.fullmatch(value)
                        for unit, value in targets.items())
                and type(operations) is list and 1 <= len(operations) <= len(CONTROL)
                and all(type(value) is str and value in CONTROL for value in operations)
                and len(set(operations)) == len(operations))
        require(MANAGED_OLLAMA not in targets or not set(operations) & {"enable", "disable", "configure"},
                "managed_service_startup_or_limits_require_review")
    else:
        require(payload["days"] == 0)
    try:
        until = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise ProfileError("service_profile_invalid") from None
    require(0 < until.timestamp() - now <= 3600, "plan_invalid_or_expired")


def summary(payload):
    if payload["mode"] != "grant":
        return ["%s user service permissions on device ending %s."
                % (payload["mode"].capitalize(), payload["device"][-4:])]
    return ["Authorize %s to manage these existing user services for %d days on device ending %s."
            % (payload["client"], payload["days"], payload["device"][-4:]),
            "Permitted operations are %s." % ", ".join(payload["operations"]),
            *["Service definition recorded for %s (%s)." % (name, digest[:12])
              for name, digest in sorted(payload["targets"].items())],
            "Starting a service runs its existing configuration as your user. Startup changes affect your next sign-in.",
            "The grant can be revoked or suspended. A service operation already admitted may finish."]


class Services:
    def __init__(self, runs, uid, *, systemctl=owner_systemctl, manager=subprocess.run):
        self.runs, self.uid, self.systemctl, self.manager = runs, uid, systemctl, manager
        self.state = Path(runs.path).parent
        with runs._tx() as db:
            db.execute("CREATE TABLE IF NOT EXISTS service_policy (id INTEGER PRIMARY KEY CHECK(id=1), "
                       "revision INTEGER NOT NULL, suspended INTEGER NOT NULL)")
            db.execute("INSERT OR IGNORE INTO service_policy VALUES (1, 0, 0)")
            db.execute("CREATE TABLE IF NOT EXISTS service_grants (client TEXT PRIMARY KEY, expires REAL NOT NULL, "
                       "approval TEXT NOT NULL, authority TEXT NOT NULL, targets TEXT NOT NULL, operations TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS service_history (id TEXT PRIMARY KEY, started REAL NOT NULL, "
                       "client TEXT NOT NULL, approval TEXT NOT NULL, unit TEXT NOT NULL, operation TEXT NOT NULL, "
                       "outcome TEXT NOT NULL)")

    def _call(self, *argv, helper_unit=None, dispatch_dir=None, source=None, startup=None):
        try:
            options = {} if helper_unit is None else {"helper_unit": helper_unit, "dispatch_dir": dispatch_dir,
                                                       "source": source, "startup": startup}
            return self.systemctl(self.uid, list(argv), **options)
        except (ActivityError, OSError, ValueError):
            raise ProfileError("user_service_manager_unavailable") from None

    def _show(self, unit, properties):
        require(allowed_unit(unit), "service_is_protected_or_invalid")
        rows = self._call("show", "--all", "--no-pager", "--property=" + ",".join(properties), "--", unit).splitlines()
        try:
            fields = dict(line.split("=", 1) for line in rows)
        except ValueError:
            raise ProfileError("service_status_unverified") from None
        missing = set(properties) - fields.keys()
        require(len(fields) == len(rows) and fields.keys() <= set(properties) and missing <= EMPTY_IF_OMITTED,
                "service_status_unverified")
        fields.update(dict.fromkeys(missing, ""))
        return fields

    def list(self):
        installed = self._call("list-unit-files", "--type=service", "--no-pager", "--no-legend")
        live = self._call("list-units", "--type=service", "--all", "--plain", "--no-pager", "--no-legend")
        found = {}
        for line in installed.splitlines():
            fields = line.split()
            if len(fields) >= 2 and allowed_unit(fields[0]) and fields[1] in STARTUP:
                found[fields[0]] = {"unit": fields[0], "startup": fields[1]}
        for line in live.splitlines():
            fields = line.split(maxsplit=4)
            if len(fields) >= 4 and allowed_unit(fields[0]) and fields[1] in STATES and fields[2] in ACTIVE:
                found.setdefault(fields[0], {"unit": fields[0]}).update(load=fields[1], activity=fields[2])
        return {"services": [found[name] for name in sorted(found)[:128]], "truncated": len(found) > 128}

    def inspect(self, unit):
        row = self._show(unit, LIFECYCLE)
        require(row["Id"] == unit and row["LoadState"] in STATES and row["ActiveState"] in ACTIVE
                and row["UnitFileState"] in STARTUP, "service_status_unverified")
        return {"unit": unit, "load": row["LoadState"], "activity": row["ActiveState"],
                "startup": row["UnitFileState"] or "not-found"}

    vendor_check = staticmethod(vendor_unit)

    def _definition(self, unit):
        fields = self._show(unit, LIFECYCLE + IDENTITY)
        vendor = self.vendor_check(fields["FragmentPath"], fields["DropInPaths"])
        require(fields["Id"] == unit and fields["LoadState"] == "loaded" and fields["NeedDaemonReload"] in ("yes", "no")
                and (vendor or fields["NoNewPrivileges"] == "yes") and fields["User"] == "" and fields["ExecStart"]
                and fields["SuccessAction"] == fields["FailureAction"] == "none"
                and unit in fields["Names"].split() and (vendor or fields["Names"] == unit)
                and (fields["KillMode"] == "control-group" or vendor and fields["KillMode"] in ("mixed", "process"))
                and fields["Type"] in (VENDOR_TYPES if vendor else ("simple", "exec", "notify"))
                and not any(fields[name] for name in ("RootDirectory", "RootImage", "EnvironmentFiles")),
                "service_definition_requires_owner_setup")
        require(vendor or all(set(fields[key].split()) <= safe for key, safe in UNIT_SETS.items()),
                "service_has_external_lifecycle_dependencies")
        for key in UNIT_SETS:
            fields[key] = " ".join(sorted(fields[key].split()))
        home = Path(pwd.getpwuid(self.uid).pw_dir)
        for key in EXEC_FIELDS:
            if fields[key]:
                programs = [Path(path) for path in EXEC_PATH.findall(fields[key])]
                stable, observations = EXEC_RUNTIME.subn(" }", fields[key])
                require(bool(programs) and len(programs) == fields[key].count("{ path=")
                        and len(programs) == observations and " ; start_time=" not in stable
                        and all(".." not in path.parts
                                and (path.is_relative_to("/usr") and root_owned(path) if vendor else
                                     not COMMAND_RUNNERS.fullmatch(path.name)
                                     and (path.parent == Path("/usr/bin") or path.is_relative_to(home / ".local/opt")))
                                for path in programs), "service_executable_requires_owner_setup")
                fields[key] = stable
        protected = ("stynpilot", "StyNpilot-Projects", "deckplay")
        for key in IDENTITY:
            if key not in ("FragmentPath", "DropInPaths", "Conflicts", "WorkingDirectory"):
                require(not any(part.casefold() in fields[key].casefold() for part in protected),
                        "service_definition_depends_on_protected_state")
        require(not any(part.casefold() in fields["WorkingDirectory"].casefold() for part in protected),
                "service_definition_depends_on_protected_state")
        source, startup = self._source_definition(unit, vendor=vendor)
        extra = {"vendor": True, "dependencies": self._dependencies(unit, fields)} if vendor else {}
        return {**{key: value for key, value in fields.items()
                   if key in IDENTITY and key not in ("DropInPaths", "WantedBy", "NeedDaemonReload")},
                "source": source, "startup_supported": startup, **extra}

    def _dependencies(self, unit, fields):
        """Every unit a package service's start/stop/restart can pull in or stop, to a bounded depth, each package-defined,
        not protected and fingerprinted (definition files and their exact text). Targets, slices and the user bus are
        the manager's own and are recorded by name. Anything unknown, user-written, protected or too large: refused."""
        found, queue = {}, [(name, 1) for key in (*PULLS_IN, *STOPPED_WITH) for name in fields[key].split()]
        while queue:
            name, depth = queue.pop(0)
            if name == unit or name in found:
                continue                                              # cycles end here
            require(type(name) is str and DEPENDENCY.fullmatch(name) and ".." not in name,
                    "service_dependency_unverified")
            require(len(found) < MAX_DEPENDENCIES and depth <= MAX_DEPTH, "service_dependencies_too_many_to_verify")
            kind = name.rsplit(".", 1)[1]
            if kind in PASSIVE or name in ORDINARY:
                found[name] = kind
                continue
            require(allowed_unit(name.rsplit(".", 1)[0] + ".service"), "service_depends_on_protected_unit")
            info = self._show_dependency(name)
            require(info["Id"] == name and info["LoadState"] == "loaded" and info["NeedDaemonReload"] == "no",
                    "service_dependency_unverified")
            require(self.vendor_check(info["FragmentPath"], info["DropInPaths"]), "service_dependency_not_package_defined")
            text = self._call("cat", "--no-pager", "--", name)
            found[name] = {"fragment": info["FragmentPath"], "drop_ins": info["DropInPaths"],
                           "text": hashlib.sha256(text.encode("utf-8")).hexdigest()}
            queue += [(child, depth + 1) for key in (*PULLS_IN, *STOPPED_WITH) for child in info[key].split()]
        return found

    def _show_dependency(self, name):
        rows = self._call("show", "--all", "--no-pager", "--property=" + ",".join(DEP_FIELDS), "--", name).splitlines()
        try:
            fields = dict(line.split("=", 1) for line in rows)
        except ValueError:
            raise ProfileError("service_dependency_unverified") from None
        require(fields.keys() <= set(DEP_FIELDS) and {"Id", "LoadState", "FragmentPath"} <= fields.keys(),
                "service_dependency_unverified")
        return {key: fields.get(key, "") for key in DEP_FIELDS}

    def _source_definition(self, unit, vendor=False):
        return self._interpret_source(self._call("cat", "--no-pager", "--", unit), vendor=vendor)

    @staticmethod
    def _interpret_source(text, vendor=False):
        sections = ("[Unit]", "[Service]", "[Install]")
        kept, section, startup, side_effects = [], None, False, False
        for row in text.splitlines():
            line = row.strip()
            if not line or line.startswith(("#", ";")):
                continue
            require(not line.endswith("\\"), "service_definition_requires_owner_setup")
            if line in sections:
                section = line
                continue
            key, sep, value = line.partition("=")
            require(section is not None and key.isascii() and sep, "service_definition_requires_owner_setup")
            key, value = key.strip(), value.strip()
            if section == "[Install]":
                if vendor:
                    # A package unit installs where its package says (graphical session, sockets ...); StyNpilot
                    # only turns startup on or off when that is plainly the user's default target.
                    startup = startup or (key == "WantedBy" and value == "default.target")
                    # Also= makes enable/disable change OTHER units too: startup changes are then left to the owner.
                    side_effects = side_effects or key == "Also"
                    kept.append([section, key, value])
                    continue
                require(key == "WantedBy" and value == "default.target", "service_startup_definition_not_isolated")
                startup = True
            elif section == "[Service]":
                require("Credential" not in key and key != "PAMName"
                        and (vendor or key not in ("Sockets", "BusName")),
                        "service_definition_requires_owner_setup")
                if key in ("MemoryMax", "TasksMax", "CPUQuota"):
                    continue
            kept.append([section, key, value])
        require(bool(kept), "service_definition_requires_owner_setup")
        return hashlib.sha256(json.dumps(kept).encode()).hexdigest(), startup and not side_effects

    def identity(self, unit):
        return hashlib.sha256(json.dumps(self._definition(unit), sort_keys=True).encode()).hexdigest()

    @staticmethod
    def _state(db):
        return db.execute("SELECT revision,suspended FROM service_policy WHERE id=1").fetchone()

    def status(self, client):
        with self.runs._tx() as db:
            revision, paused = self._state(db)
            found = db.execute("SELECT expires,approval,targets,operations FROM service_grants WHERE client=?",
                               (client,)).fetchone()
            grant = dict(found) if found is not None else None
            if grant is not None:
                for key in ("targets", "operations"):
                    grant[key] = json.loads(grant[key])
            audit = [dict(row) for row in db.execute("SELECT id,started,unit,operation,approval,outcome FROM service_history "
                                                     "WHERE client=? ORDER BY started DESC LIMIT 20", (client,))]
            return {"revision": revision, "suspended": bool(paused), "grant": grant, "history": audit}

    def apply(self, payload, approval):
        mode, client = payload["mode"], payload["client"]
        with self.runs._tx() as db:
            revision, paused = self._state(db)
            require(revision == payload["revision"], "service_profile_changed")
            if mode == "grant":
                db.execute("INSERT OR REPLACE INTO service_grants VALUES (?,?,?,?,?,?)",
                           (client, self.runs.clock() + payload["days"] * 86400, approval, payload["authority"],
                            json.dumps(payload["targets"]), json.dumps(payload["operations"])))
            elif mode == "revoke":
                db.execute("DELETE FROM service_grants WHERE client=?", (client,))
            else:
                paused = int(mode == "suspend")
            db.execute("UPDATE service_policy SET revision=?,suspended=? WHERE id=1", (revision + 1, paused))
        return {"ok": True, "revision": revision + 1, "mode": mode}

    def change(self, client, unit, mode, settings, confirm):
        require(type(mode) is str and mode in CONTROL and allowed_unit(unit) and type(settings) is dict)
        require(not settings if mode != "configure" else bool(settings) and settings.keys() <= LIMITS.keys())
        if unit == MANAGED_OLLAMA:
            require(mode in {"start", "stop", "restart"}, "managed_service_startup_or_limits_require_review")
        properties = {}
        for key, value in settings.items():
            low, high, native, encode = LIMITS[key]
            require(type(value) is int and low <= value <= high)
            properties[native] = encode(value)
        before = self.inspect(unit)
        authority = confirm()
        definition = self._definition(unit)
        identity = hashlib.sha256(json.dumps(definition, sort_keys=True).encode()).hexdigest()
        source = None
        if mode in ("enable", "disable"):
            require(definition["startup_supported"] and before["startup"] in ("enabled", "disabled"),
                    "service_startup_change_unsupported")
            raw = self._call("cat", "--no-pager", "--", unit)
            require(self._interpret_source(raw, vendor=definition.get("vendor", False)) == (definition["source"], True),
                    "service_definition_changed")
            source = (unit, hashlib.sha256(raw.encode("utf-8")).hexdigest())
        job = secrets.token_hex(16)
        with self.runs._tx() as db:
            require_enabled(db)
            _, paused = self._state(db)
            grant = db.execute("SELECT * FROM service_grants WHERE client=?", (client,)).fetchone()
            require(not paused and grant is not None and grant["expires"] > self.runs.clock()
                    and grant["authority"] == authority and json.loads(grant["targets"]).get(unit) == identity
                    and mode in json.loads(grant["operations"]), "service_profile_inactive_or_changed")
            db.execute("INSERT INTO service_history VALUES (?,?,?,?,?,?,?)",
                       (job, self.runs.clock(), client, grant["approval"], unit, mode, "admitted"))
        outcome = "unverified"
        try:
            managed_activity.claim(self.state, ACTIVITY, job)
            helper = "stynpilot-service-change-" + job
            dispatch = self._dispatch_directory(job)
            dispatch.mkdir(mode=0o755, parents=True)
            vault._write_atomic(dispatch, "dispatch", b"authorized\n", mode=0o444)
            if mode == "configure":
                outcomes = self._configure(unit, properties, helper, dispatch)
            elif mode in ("enable", "disable"):
                self._call(helper_unit=helper, dispatch_dir=dispatch, source=source,
                           startup=(mode, unit, definition["FragmentPath"]))
            else:
                self._call("--job-mode=fail", mode, "--", unit, helper_unit=helper, dispatch_dir=dispatch)
            after = self.inspect(unit)
            if mode in ("enable", "disable"):
                entry = self._call("list-unit-files", "--no-pager", "--no-legend", "--", unit).split()
                require(len(entry) >= 2 and entry[0] == unit, "service_startup_outcome_unverified")
                after["startup"] = entry[1]
            if mode != "configure":
                key = "startup" if mode in ("enable", "disable") else "activity"
                desired = {"start": "active", "restart": "active", "stop": "inactive",
                           "enable": "enabled", "disable": "disabled"}
                require(after[key] == desired[mode], "service_outcome_unverified")
            outcome = "done"
            return {"ok": True, "audit_id": job, **after,
                    **({"effective_properties": outcomes} if mode == "configure" else {})}
        finally:
            with self.runs._tx() as db:
                db.execute("UPDATE service_history SET outcome=? WHERE id=?", (outcome, job))
            self.reconcile()

    def reconcile(self):
        claim = managed_activity.current(self.state)
        if claim is None or claim["kind"] != ACTIVITY:
            return
        with self.runs._tx() as db:
            row = db.execute("SELECT unit FROM service_history WHERE id=?", (claim["job_id"],)).fetchone()
        if row is None:
            return
        dispatch = self._dispatch_directory(claim["job_id"])
        if dispatch.is_dir():
            (dispatch / "dispatch").unlink(missing_ok=True)
            vault._fsync_dir(dispatch)
        helper = "stynpilot-service-change-" + claim["job_id"]
        if any(not proven_stopped(helper + suffix, self.manager, trusted_pattern=HELPER)
               for suffix in (".service", "-restore.service")):
            return
        keys = ("Id", "Job", "LoadState", "ActiveState")
        try:
            first = self._show(row["unit"], keys)
            if (first["Id"] != row["unit"] or first["Job"] not in ("", "0")
                    or first["LoadState"] not in ("loaded", "not-found")
                    or first["ActiveState"] not in ("active", "inactive", "failed")):
                return
            time.sleep(.05)
            if first == self._show(row["unit"], keys):
                managed_activity.finish(self.state, ACTIVITY, claim["job_id"])
                if dispatch.is_dir():
                    dispatch.rmdir()
        except (OSError, ProfileError):
            pass

    def _dispatch_directory(self, job):
        return self.state / "service-launch" / job

    def _configure(self, unit, requested, helper, dispatch):
        names = ("MemoryHigh", "MemoryMax", "MemorySwapMax", "TasksMax", "CPUQuotaPerSecUSec")
        before = self._show(unit, names)
        try:
            previous = dict(arg.split("=", 1) for arg in restorable(before))
        except ActivityError:
            raise ProfileError("service_configuration_baseline_unverified") from None
        baseline = {key: previous[key] for key in requested}

        def apply(settings, name):
            self._call("set-property", "--", unit, *(key + "=" + value for key, value in settings.items()),
                       helper_unit=name, dispatch_dir=dispatch)

        try:
            apply(requested, helper)
            returned = self._show(unit, names)
            current = dict(arg.split("=", 1) for arg in restorable(returned))
            expected = requested.copy()
            if "MemoryMax" in expected:
                expected["MemoryMax"] = str(int(expected["MemoryMax"][:-1]) << 20)
            require(all(current[key] == value for key, value in expected.items()), "service_configuration_unverified")
            return expected
        except (ActivityError, ProfileError):
            try:
                require(proven_stopped(helper + ".service", self.manager, trusted_pattern=HELPER),
                        "service_configuration_recovery_unverified")
                apply(baseline, helper + "-restore")
                require(self._show(unit, names) == before, "service_configuration_recovery_unverified")
            except ProfileError:
                raise ProfileError("service_configuration_recovery_unverified") from None
            raise ProfileError("service_configuration_failed_previous_limits_restored") from None
