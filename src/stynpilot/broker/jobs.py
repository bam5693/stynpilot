"""S3b core (root side): workspaces, the runner user, and sandboxed jobs. No door/approval wiring here (S3b-2): this class
is what the installer will call AFTER it has checked who is asking and what was approved.

* ``ensure_user``   creates the locked-down ``stynpilot-run`` account (YELLOW at the door, once).
* ``enroll``        a workspace becomes usable: the run user (and the owner, for files the run user creates later) get an
                    ACL on the folder's contents. Never on links, hard-linked files (their inode may live outside),
                    credential-named files, other file systems, or anything but plain files and folders.
* ``run``           validated recipe -> transient unit as the run user; output captured (bounded) and redacted on read.
* ``status/output/cancel/reconcile``  poll, page, stop, and recover after an installer restart.

Backends: ``SystemdBackend`` is production (the hardened unit from runner.unit_command). ``LocalBackend`` runs the same
validated argv as the run user with setpriv; it exists so the privilege separation and the ACL behaviour are tested for
REAL in a root sandbox, and is never used on the owner's machine.
"""
from __future__ import annotations

from contextlib import nullcontext
from functools import wraps
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from .. import managed_activity, redact, repo_git, resource_gate, runner, runner_capacity, safefs, vault
from . import apt
from ..job_performance import JobTelemetry
from ..projects_helper import block_devices
from .helper import MEASURE_TIMEOUT, SLACK, STOP_WAIT, HelperError, LocalHelper, SystemdHelper, checkout_unit
from .lab import CLIENT, LabError, SystemdLab

MAX_OUT = 256 * 1024
MAX_ENTRIES = 50000
MAX_JOBS_KEPT = 200
BATCH = 100
LIB = str(Path(__file__).resolve().parents[2])      # where the stynpilot package lives (the sandbox imports acl_repair from here)
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
_WORKSPACE_REVISION = re.compile(r"[a-f0-9]{64}\Z")


_CLIENT_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
CGROUP_ROOT = "/sys/fs/cgroup/system.slice"


def _unit_usage(job_id, root=None):
    """Live memory and CPU time of one job's systemd unit, from its cgroup (empty when not readable)."""
    folder = os.path.join(root or CGROUP_ROOT, "stynpilot-job-%s.service" % job_id)
    usage = {}
    try:
        with open(os.path.join(folder, "memory.current"), "rb") as handle:
            usage["memory_mb_used"] = int(handle.read(32).strip()) // (1 << 20)
    except (OSError, ValueError):
        pass
    try:
        with open(os.path.join(folder, "cpu.stat"), "rb") as handle:
            for line in handle.read(4096).decode("ascii", "replace").splitlines():
                key, _, value = line.partition(" ")
                if key == "usage_usec":
                    usage["cpu_seconds_used"] = int(value) // 1_000_000
    except (OSError, ValueError):
        pass
    return usage


class JobError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


JOB_CGROUPS = "/sys/fs/cgroup/system.slice"


class SystemdBackend:
    enforces_limits = True          # the self-test must SEE the limits from inside, or it fails

    def start(self, job_id, argv, workspace, limits, run_user, masked=(), io_devices=(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE):
        cmd = runner.unit_command(job_id, argv, workspace, run_user=run_user, masked=masked, io_devices=io_devices, **limits)
        return subprocess.Popen(cmd, stdout=stdout, stderr=subprocess.STDOUT, stdin=stdin, env=_ENV,
                                start_new_session=True)

    def cancel(self, job_id, proc):
        """Bounded termination: SIGKILL the whole unit first (a few seconds at most), then stop it, then the local client process."""
        unit = "stynpilot-job-" + job_id + ".service"
        for argv, wait in ((["systemctl", "kill", "--signal=SIGKILL", "--kill-whom=all", unit], 3), (["systemctl", "stop", unit], 5)):
            try:
                subprocess.run(argv, capture_output=True, timeout=wait, check=False, env=_ENV)
            except (subprocess.TimeoutExpired, OSError):
                pass
        _kill_group(proc)

    def stop_unit(self, job_id, pid=None):
        """Kill and stop exactly one job unit by name (a job left by an earlier installer process)."""
        unit = "stynpilot-job-" + job_id + ".service"
        for argv, wait in ((["systemctl", "kill", "--signal=SIGKILL", "--kill-whom=all", unit], 3),
                           (["systemctl", "stop", unit], 10)):
            try:
                subprocess.run(argv, capture_output=True, timeout=wait, check=False, env=_ENV)
            except (subprocess.TimeoutExpired, OSError):
                pass

    def stopped(self, job_id, pid=None):
        """Confirmed only when systemd reports the unit inactive with no pending job AND its cgroup has no process left
        (a missing unit and cgroup also count: --collect removes finished units). Any doubt is "not stopped"."""
        unit = "stynpilot-job-" + job_id + ".service"
        try:
            done = subprocess.run(["systemctl", "show", "--no-pager", "--property=ActiveState,Job,ControlGroup", unit],
                                  capture_output=True, text=True, timeout=5, check=False, env=_ENV)
        except (subprocess.SubprocessError, OSError):
            return False
        data = dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)
        if done.returncode not in (0, 1) or data.get("ActiveState") not in ("inactive", "failed") \
                or data.get("Job") not in ("", "0", None):
            return False
        events = Path(JOB_CGROUPS) / unit / "cgroup.events"
        try:
            values = dict(line.split() for line in events.read_text().splitlines())
        except FileNotFoundError:
            return True
        except (OSError, ValueError):
            return False
        return values.get("populated") == "0"


class LocalBackend:
    """Root sandbox only: same argv, same fixed environment, real uid/gid drop, no systemd."""
    enforces_limits = False

    def start(self, job_id, argv, workspace, limits, run_user, masked=(), io_devices=(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE):
        pw = pwd.getpwnam(run_user)
        cmd = ["setpriv", "--reuid=%d" % pw.pw_uid, "--regid=%d" % pw.pw_gid, "--clear-groups", "--no-new-privs", "--bounding-set=-all", "--inh-caps=-all", "--"] + list(argv)
        return subprocess.Popen(cmd, cwd=workspace, env=dict(runner.ENV), stdout=stdout, stderr=subprocess.STDOUT,
                                stdin=stdin, start_new_session=True)

    def cancel(self, job_id, proc):
        _kill_group(proc)

    def stop_unit(self, job_id, pid=None):
        if pid is not None:
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                pass

    def stopped(self, job_id, pid=None):
        """The job's whole process group is gone."""
        if pid is None:
            return False
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return True
        except OSError:
            return False
        return False


def _kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


# Dev56.1: which runners THIS thread already holds the edit fence for. The production fence is a non-blocking
# exclusive flock on a fresh descriptor, so a fenced method calling another fenced method (promote -> _start) refused
# itself with workspace_edit_or_admission_busy: every promotion and teammate pull failed live. A nested call on the
# same thread now runs under the fence its caller already holds; other threads and processes are still excluded.
_FENCE_HELD = threading.local()


def _fenced(method):
    """Serialize short admission and checkout-changing broker operations with owner edits."""
    @wraps(method)
    def call(self, *args, **kwargs):
        held = _FENCE_HELD.__dict__.setdefault("runners", set())
        if id(self) in held:
            return method(self, *args, **kwargs)
        try:
            with self.edit_fence():
                held.add(id(self))
                try:
                    return method(self, *args, **kwargs)
                finally:
                    held.discard(id(self))
        except managed_activity.ActivityError as error:
            raise JobError(error.code) from None
    return call


class JobRunner:
    def __init__(self, state_dir, *, owner_uid, home, backend=None, run=apt.real_run, run_user=runner.RUN_USER, clock=time.time,
                 max_running=2, extra_deny=(), projects_dir=None, disk_start_free=6 << 30, disk_kill_free=4 << 30, disk_growth=4 << 30,
                 inode_start=0.05, inode_kill=0.02, inode_growth=0.15, disk_poll=1.0, measure_timeout=MEASURE_TIMEOUT, version="0", gate=True,
                 selftest_root="/var/lib/stynpilot-run", python="/usr/bin/python3", helper=None):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        # projects_dir: when set, a workspace must be a DIRECT child of it (production: ~/StyNpilot-Projects).
        # gate: general jobs refuse to start until the live confinement self-test passed for THIS version.
        # A symlinked base is REFUSED (not canonicalised first), so the folder the owner approved is the folder that is used.
        self.projects_dir = os.path.abspath(projects_dir) if projects_dir else None
        self.version, self.gate, self.selftest_root, self.python = str(version), bool(gate), str(selftest_root), python
        (self.dir / "jobs").mkdir(parents=True, exist_ok=True, mode=0o700)
        self.owner_uid, self.home, self.run_user = owner_uid, os.path.abspath(home), run_user
        # Separate, bounded identities. Capacity is a ceiling, not permission
        # to oversubscribe the host; resource admission is checked per job.
        self.pool = runner_capacity.pool_names(run_user, max(2, int(max_running)))
        self.max_running = min(int(max_running), len(self.pool))
        self._resource_admission = max_running > 2 and bool(
            getattr(backend or SystemdBackend(), "enforces_limits", False))
        self._pressure_admission = bool(getattr(backend or SystemdBackend(), "enforces_limits", False))
        self._user_of, self._info = {}, {}
        self._pressure_gate = runner_capacity.PressureGate(thresholds=self._pressure_thresholds, thermal=lambda: (
                self._policy_value("pressure.temperature_pause_c", 90.0),
                self._policy_value("pressure.temperature_resume_c", 80.0)))
        owner = pwd.getpwuid(owner_uid)
        self.owner_name = owner.pw_name
        self.helper = helper or (SystemdHelper(owner.pw_name) if isinstance(backend or SystemdBackend(), SystemdBackend)
                                 else LocalHelper(owner_uid, owner.pw_gid))
        self.backend, self.runcmd, self.clock = backend or SystemdBackend(), run, clock
        self.extra_deny = tuple(str(p) for p in extra_deny) + (str(self.dir),)
        self._lock = threading.Lock()
        self.disk_growth, self.disk_poll = int(disk_growth), float(disk_poll)
        self.inode_start, self.inode_kill, self.inode_growth, self.measure_timeout = inode_start, inode_kill, inode_growth, float(measure_timeout)
        if disk_start_free is None and disk_kill_free is None:
            self.disk_start_free, self.disk_kill_free = runner_capacity.disk_floors(self.worst_overshoot())
        else:
            self.disk_start_free, self.disk_kill_free = int(disk_start_free), int(disk_kill_free)
        if getattr(self.backend, "enforces_limits", False) and self.disk_kill_free < self.worst_overshoot():
            raise ValueError("disk_reserve_smaller_than_what_two_writers_can_add_before_they_are_stopped")   # production never starts so configured
        self.edit_fence = nullcontext  # fixed production service replaces this with the root-owned fence
        self._ws_lock = threading.RLock()                 # enrol/unenrol/job start never interleave
        self._launch = threading.local()                  # Dev62: the options of the job this thread is starting
        self._live = {}                                   # job id -> (thread, process)
        self._pids = {}                                   # job id -> process (group) id, kept until confirmed stopped
        self._confirmed = set()                           # job ids proven stopped (no process left anywhere)
        self._db = sqlite3.connect(self.dir / "jobs.sqlite3", check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.executescript("""
            create table if not exists workspaces(path text primary key, enrolled_at integer, skipped integer);
            create table if not exists workspace_clients(workspace text not null, client text not null,
                primary key(workspace,client));
            create table if not exists jobs(id text primary key, workspace text, recipe text, argv text, state text,
                created integer, started integer, ended integer, exit_code integer, truncated integer default 0);""")
        if "quiesced" not in {r[1] for r in self._db.execute("pragma table_info(jobs)")}:
            # Dev43 review: 1 = proven stopped (unit inactive, cgroup empty). Recorded durably; never assumed from time.
            self._db.execute("alter table jobs add column quiesced integer")
        columns = {r[1] for r in self._db.execute("pragma table_info(jobs)")}
        if "run_user" not in columns:
            self._db.execute("alter table jobs add column run_user text")
        if "repair_id" not in columns:
            self._db.execute("alter table jobs add column repair_id text")
        if "args" not in columns:
            # Dev62: the recipe options a job was started with, so an interrupted job can be run again exactly.
            self._db.execute("alter table jobs add column args text")
        if "rerun_id" not in columns:
            self._db.execute("alter table jobs add column rerun_id text")
        if "client" not in columns:
            # Dev54: which assistant started the job (for the owner's live runner view). Older rows stay NULL.
            self._db.execute("alter table jobs add column client text")
        if "performance_json" not in columns:
            self._db.execute("alter table jobs add column performance_json text")
        self._workspace_policy = self.dir / "deckplay-workspace-authority.json"
        # Older releases read this table. Keep it empty even if a legacy
        # runner database was carried forward. A new grant needs a passkey.
        self._db.execute("delete from workspace_clients")

    # -- the runner user ----------------------------------------------------------------------------------
    def ensure_user(self):
        """Create (once) and verify every sandbox account; returns the primary account's (uid, gid)."""
        primary = None
        seen_uids, seen_gids = set(), set()
        owner_gid = pwd.getpwuid(self.owner_uid).pw_gid
        for name in self.pool:
            try:
                pw = pwd.getpwnam(name)
            except KeyError:
                code, out = self.runcmd(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "--user-group", name], 60)
                if code != 0:
                    raise JobError("could_not_create_the_runner_user") from None
                pw = pwd.getpwnam(name)
            if pw.pw_uid in (0, self.owner_uid) or pw.pw_shell not in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/nologin"):
                raise JobError("runner_user_is_not_locked_down")
            if (pw.pw_uid in seen_uids or pw.pw_gid in seen_gids
                    or pw.pw_gid in (0, owner_gid)):
                raise JobError("runner_identity_not_unique")
            seen_uids.add(pw.pw_uid)
            seen_gids.add(pw.pw_gid)
            primary = primary or (pw.pw_uid, pw.pw_gid)
        return primary

    def ids(self, name):
        pw = pwd.getpwnam(name)
        return pw.pw_uid, pw.pw_gid

    # -- workspaces ---------------------------------------------------------------------------------------
    def _ask(self, op, _timeout=None, **fields):
        request = {"op": op, "home": self.home, "projects": self.projects_dir, "run_users": list(self.pool), "owner_user": self.owner_name}
        request.update(fields)
        try:
            return self.helper.call(request) if _timeout is None else self.helper.call(request, timeout=_timeout)
        except HelperError as error:
            raise JobError(error.code) from None

    def _acl_scratch(self, folder, *, owner_only=False):
        """ONLY for the self-test's own root-owned scratch folders (never anything in the owner's home). Same model as a real
        workspace: named entries now, no default entry for the sandbox accounts, nothing for "other"."""
        users = [] if owner_only else list(self.pool)
        access = ",".join("u:%s:rwX" % u for u in users + [self.owner_name])
        steps = [["-m", access], ["-d", "-m", "u:%s:rwX,g::---,o::---" % self.owner_name]]
        for step in steps:
            if self.runcmd(["setfacl"] + step + ["--", folder], 60)[0] != 0:
                raise JobError("could_not_set_permissions_on_the_workspace")

    def _workspace_ok(self, path):
        """The workspace path as the helper (running as the owner) sees it: a REAL folder directly inside the projects folder."""
        if self.projects_dir is None:
            return runner.check_workspace(path, home=self.home, extra_deny=self.extra_deny)
        try:
            runner.check_workspace_text(path)
        except runner.RunnerError as error:
            raise JobError(str(error)) from None
        if os.path.dirname(path) != self.projects_dir:
            raise JobError("workspace_must_be_a_folder_directly_inside_the_projects_folder")
        return self._ask("check", name=os.path.basename(path))["path"]

    def python_lock(self, path):
        import base64
        import hashlib
        from .. import python_lock
        real = self._workspace_ok(path)
        answer = self._ask("python_lock", 20, name=os.path.basename(real))
        try:
            raw = base64.b64decode(answer.get("data", ""), validate=True)
            if hashlib.sha256(raw).hexdigest() != answer.get("sha256"):
                raise ValueError
            python_lock.parse(raw)
        except (ValueError, TypeError, python_lock.LockRefused):
            raise JobError("python_lock_snapshot_invalid") from None
        return raw

    def dependency_files(self, path):
        """Dev43: the workspace's npm manifest/lock as owner-read byte snapshots (root never opens workspace paths)."""
        import base64
        import hashlib
        real = self._workspace_ok(path)
        answer = self._ask("dependency_files", 20, name=os.path.basename(real))
        files = {}
        for name in ("package.json", "package-lock.json"):
            entry = (answer.get("files") or {}).get(name) or {}
            data = base64.b64decode(entry.get("data", ""), validate=True)
            if hashlib.sha256(data).hexdigest() != entry.get("sha256"):
                raise JobError("dependency_snapshot_invalid")
            files[name] = data
        if type(answer.get("npmrc")) is not bool:
            raise JobError("dependency_snapshot_invalid")
        return files, answer["npmrc"]

    def compose_files(self, path, rel):
        """Dev58: a compose file and its sibling .env as owner-read byte snapshots (the installer has ProtectHome=yes
        and never opens workspace paths). Returns (compose bytes, .env bytes or None)."""
        import base64
        import hashlib
        real = self._workspace_ok(path)
        answer = self._ask("compose_files", 20, name=os.path.basename(real), rel=rel)
        out = []
        for key in ("compose", "env"):
            entry = answer.get(key) if type(answer) is dict else None
            if entry is None and key == "env":
                out.append(None)
                continue
            try:
                data = base64.b64decode((entry or {}).get("data", ""), validate=True)
            except (ValueError, TypeError):
                raise JobError("container_compose_snapshot_invalid") from None
            if type(entry) is not dict or hashlib.sha256(data).hexdigest() != entry.get("sha256") or len(data) > 262144:
                raise JobError("container_compose_snapshot_invalid")
            out.append(data)
        return out[0], out[1]

    def claimed_paths(self, path, names):
        """Dev43 #5: absolute paths of the board-claimed files/folders a delegated coding job may write, each checked
        owner-side (no links, plain file or folder, same file system). Root never opens the workspace itself."""
        real = self._workspace_ok(path)
        if type(names) not in (list, tuple) or not 1 <= len(names) <= 8 or len(set(names)) != len(names) \
                or not all(type(n) is str and runner._relpath(n) for n in names):
            raise JobError("claimed_paths_invalid")
        answer = self._ask("claimed_paths", 20, name=os.path.basename(real), paths=list(names))
        kinds = answer.get("kinds")
        if type(kinds) is not dict or set(kinds) != set(names) or any(k not in ("dir", "file") for k in kinds.values()):
            raise JobError("claimed_paths_invalid")
        return [os.path.join(real, n) for n in sorted(names)]

    @_fenced
    def enroll(self, path, *, empty_only=False):
        """The workspace folder is created (if missing), checked and given its access by the OWNER-side helper in one step; this
        root-side code never looks at the home folder."""
        if not self.enabled():
            raise JobError("runner_not_set_up")
        if self.projects_dir is None:
            raise JobError("projects_folder_not_configured")
        try:
            runner.check_workspace_text(path)
        except runner.RunnerError as error:
            raise JobError(str(error)) from None
        if os.path.dirname(path) != self.projects_dir:
            raise JobError("workspace_must_be_a_folder_directly_inside_the_projects_folder")
        self.ensure_user()
        with self._ws_lock:
            with self._lock:
                if self._db.execute("select 1 from workspaces where path=?", (path,)).fetchone():
                    raise JobError("already_enrolled")
                for other in self._db.execute("select path from workspaces"):
                    o = other["path"]
                    if path.startswith(o + "/") or o.startswith(path + "/"):
                        raise JobError("overlaps_an_enrolled_workspace")
            done = self._ask("private_enroll" if empty_only else "enroll", name=os.path.basename(path))
            if done["path"] != path:
                raise JobError("workspace_path_is_or_contains_a_link")
            with self._lock:
                self._db.execute("insert into workspaces values(?,?,?)", (path, int(self.clock()), done["skipped"]))
        return {"workspace": path, "entries": done["entries"], "skipped": done["skipped"]}

    @_fenced
    def unenroll(self, path):
        with self._ws_lock:
            self._exclusion(path, "unenroll", {})
            with self._lock:
                if self._db.execute("select 1 from jobs j where j.workspace=? and j.state='running'", (path,)).fetchone():
                    raise JobError("a_job_is_running_in_this_workspace")
                if not self._db.execute("select 1 from workspaces where path=?", (path,)).fetchone():
                    raise JobError("not_enrolled")
                if os.path.basename(path) == repo_git.DECKPLAY_WORKSPACE:
                    self._save_workspace_authority([])
                # The row goes FIRST: from this instant no job can start here, then the access is taken away.
                self._db.execute("delete from workspaces where path=?", (path,))
                name = os.path.basename(path)
                project = repo_git.project_workspaces.project_for(name)
                if project == repo_git.DECKPLAY_WORKSPACE:
                    (self.dir / ("private-" + name + ".json")).unlink(missing_ok=True)
                    vault._fsync_dir(self.dir)
                elif project is not None and project not in repo_git.project_workspaces.PROJECTS:
                    # Explicit removal of enrollment invalidates the old completion record.
                    # The actual project files remain untouched.
                    (self.dir / ("generic-private-" + name + ".json")).unlink(missing_ok=True)
                    vault._fsync_dir(self.dir)
            try:
                self._ask("unenroll", name=os.path.basename(path))
            except JobError as error:
                if error.code not in ("workspace_name_invalid", "path_contains_a_link", "folder_must_be_a_real_folder_owned_by_the_owner",
                                      "os_error_FileNotFoundError"):
                    raise
        return {"workspace": path, "removed": True}

    def workspace_authority(self):
        try:
            row = json.loads(vault._read_private(self._workspace_policy, 4096))
        except FileNotFoundError:
            return {"revision": "0" * 64, "clients": None}
        except (OSError, ValueError, vault.VaultError):
            raise JobError("workspace_authority_untrusted") from None
        if (type(row) is not dict or set(row) != {"revision", "clients"}
                or type(row["revision"]) is not str or not _WORKSPACE_REVISION.fullmatch(row["revision"])
                or not self._valid_workspace_clients(row["clients"])):
            raise JobError("workspace_authority_untrusted")
        return row

    @staticmethod
    def _valid_workspace_clients(clients):
        return (type(clients) is list and len(clients) <= 8
                and all(type(c) is str and CLIENT.fullmatch(c) for c in clients)
                and sorted(set(clients)) == clients)

    def _save_workspace_authority(self, clients):
        state = {"revision": secrets.token_hex(32), "clients": clients}
        try:
            vault._write_atomic(self.dir, self._workspace_policy.name, json.dumps(state).encode())
        except (OSError, vault.VaultError):
            raise JobError("workspace_authority_untrusted") from None

    @_fenced
    def set_workspace_clients(self, path, clients, revision):
        """Write current authority independently of recoverable runner records."""
        if os.path.basename(path) != repo_git.DECKPLAY_WORKSPACE or not self._valid_workspace_clients(clients):
            raise JobError("workspace_access_invalid")
        with self._ws_lock:
            self._exclusion(path, "workspace-access", {})
            with self._lock:
                if revision != self.workspace_authority()["revision"]:
                    raise JobError("workspace_access_changed")
                if not self._db.execute("select 1 from workspaces where path=?", (path,)).fetchone():
                    raise JobError("workspace_not_enrolled")
                if self._db.execute("select 1 from jobs where workspace=? and state='running'", (path,)).fetchone():
                    raise JobError("workspace_git_busy")
                self._save_workspace_authority(clients)

    def deckplay_private_ready(self, path):
        """Only a completed, owner-approved snapshot is visible. Derive its owner from current project grants."""
        name = os.path.basename(path)
        if repo_git.project_workspaces.project_for(name) != repo_git.DECKPLAY_WORKSPACE:
            return False
        try:
            row = json.loads(vault._read_private(self.dir / ("private-" + name + ".json"), 4096))
            owner, root = row["client"], row["snapshot_commit"]
            if (row != {"client": owner, "workspace": name, "snapshot_commit": root}
                    or type(root) is not str or not re.fullmatch(r"[0-9a-f]{40}", root)
                    or not repo_git.project_workspaces.owned_by(name, owner)
                    or owner not in (self.workspace_authority()["clients"] or [])):
                return False
            with self._lock:
                return bool(self._db.execute("select 1 from workspaces where path=?", (path,)).fetchone())
        except (OSError, ValueError, KeyError, TypeError, vault.VaultError, JobError):
            return False

    def project_grants(self):
        from .project_grants import Book
        return Book(self.dir)

    def generic_private_owner(self, path):
        pw = repo_git.project_workspaces
        name = os.path.basename(path)
        project = pw.project_for(name)
        if project is None or project in pw.PROJECTS:
            return None
        owner = self.project_grants().owner(name)
        if owner is None:
            return None
        try:
            marker = json.loads(vault._read_private(self.dir / ("generic-private-" + name + ".json"), 4096))
            if marker != {"project": project, "client": owner, "workspace": name}:
                return None
            with self._lock:
                if not self._db.execute("select 1 from workspaces where path=?", (path,)).fetchone():
                    return None
            return owner
        except (OSError, ValueError, TypeError, vault.VaultError):
            return None

    def set_project_grant(self, project, clients, revision):
        """Apply one owner-approved group authorization. Never import or overwrite existing work."""
        from .project_grants import GrantError, validate
        pw = repo_git.project_workspaces
        book = self.project_grants()
        try:
            validate(project, clients)
            current = book.read(project)
            if current["revision"] != revision:
                raise GrantError("project_grant_changed")
            if not self.projects_dir:
                raise JobError("projects_folder_not_configured")
            with self._ws_lock:
                for removed in set(current["clients"]) - set(clients):
                    path = os.path.join(self.projects_dir, pw.private_name(project, removed))
                    self._exclusion(path, "workspace-access", {"writable": True})
                for client in clients:
                    name = pw.private_name(project, client)
                    path = os.path.join(self.projects_dir, name)
                    marker_path = self.dir / ("generic-private-" + name + ".json")
                    expected = {"project": project, "client": client, "workspace": name}
                    try:
                        marker = json.loads(vault._read_private(marker_path, 4096))
                    except FileNotFoundError:
                        marker = None
                    except (OSError, ValueError, vault.VaultError):
                        raise JobError("project_grant_untrusted") from None
                    with self._lock:
                        enrolled = bool(self._db.execute("select 1 from workspaces where path=?", (path,)).fetchone())
                    if marker is not None and marker != expected:
                        raise JobError("project_grant_untrusted")
                    if marker == expected and enrolled:
                        continue
                    if enrolled:
                        self._exclusion(path, "workspace-access", {"writable": True})
                        self._ask("private_enroll", name=name)
                    else:
                        self.enroll(path, empty_only=True)
                    vault._write_atomic(self.dir, marker_path.name, json.dumps(expected).encode())
                return book.replace(project, clients, revision)
        except GrantError as error:
            raise JobError(error.code) from None

    # -- Dev67 workspace pool (the owner's bathroom rule) ------------------------------------------------------------
    # A pooled workspace has exactly one holder; only the holder may write or run in it (others keep Dev55 read-all).
    # Vacant (released, or the holder's lease lapsed with no job running) means any project member may claim it, GREEN.
    # Workspaces never put in the pool keep the reviewed per-name rules unchanged.
    # Review 6506a3e: the pool lives in the runner's own database (same durability as enrolment and job rows), so a
    # pooled workspace can never silently fall back to per-name rules because a separate file went missing.
    def _pool_table(self):
        self._db.execute("create table if not exists workspace_pool(name text primary key, record text not null)")

    def _pool_read(self):
        with self._lock:
            self._pool_table()
            rows = self._db.execute("select name, record from workspace_pool").fetchall()
        out = {}
        for row in rows:
            try:
                record = json.loads(row["record"])
            except ValueError:
                record = None
            if type(record) is not dict:
                raise JobError("workspace_pool_untrusted")
            out[row["name"]] = record
        return out

    def _pool_write(self, data):
        with self._lock:
            self._pool_table()
            for name, record in data.items():
                self._db.execute("insert into workspace_pool(name, record) values(?, ?) on conflict(name) do update "
                                 "set record=excluded.record", (name, json.dumps(record, sort_keys=True)))

    def pool_holder(self, path):
        """The client holding a pooled workspace, '' for a pooled workspace nobody holds (or an unreadable record:
        nobody writes), None if it was never pooled."""
        if getattr(self, "_db", None) is None:
            return None                                  # a runner without state (tests' partial stand-ins)
        with self._lock:
            self._pool_table()
            row = self._db.execute("select record from workspace_pool where name=?",
                                   (os.path.basename(path),)).fetchone()
        if row is None:
            return None
        try:
            record = json.loads(row["record"])
        except ValueError:
            return ""
        return (record.get("holder") or "") if type(record) is dict else ""

    @staticmethod
    def _pool_project(name):
        pw = repo_git.project_workspaces
        project = pw.project_for(name)
        if name == repo_git.WORKSPACE:
            return repo_git.WORKSPACE                     # the legacy shared checkout can be imported into the pool
        if project is None or project == repo_git.DECKPLAY_WORKSPACE or not repo_git.reserved_checkout(name):
            return None                                  # DeckPlay keeps its owner-approved snapshot rules
        return project

    def _pool_member(self, name, client, project):
        if type(client) is not str or not CLIENT.fullmatch(client):
            return False
        if project in repo_git.project_workspaces.PROJECTS or project == repo_git.WORKSPACE:
            # A StyNpilot developer is anyone with their own enrolled private StyNpilot checkout.
            if repo_git.checkout_allowed(name, client):
                return True
            if not self.projects_dir:
                return False
            own = os.path.join(self.projects_dir, repo_git.checkout_name(client))
            with self._lock:
                return bool(self._db.execute("select 1 from workspaces where path=?", (own,)).fetchone())
        return self.project_grants().permits(project, client)

    def _pool_lease_seconds(self):
        try:
            value = int(self._policy_value("workspace.lease_seconds", 1800))
        except (TypeError, ValueError):
            value = 1800
        return value if 300 <= value <= 86400 else 1800

    def _pool_idle_seconds(self):
        """Dev68: how long a holder may be inactive (no use of the workspace, no job) before a project member may take
        over. Live policy workspace.idle_seconds; any doubt keeps 300 s."""
        try:
            value = int(self._policy_value("workspace.idle_seconds", 300))
        except (TypeError, ValueError):
            value = 300
        return value if 60 <= value <= 86400 else 300

    def _pool_last_activity(self, path, rec):
        """The holder's latest sign of life: its last use of the workspace (any read, write or job request passes
        workspace_allowed) or the start/end of any job there."""
        with self._lock:
            row = self._db.execute("select max(max(coalesce(ended,0), coalesce(started,0), coalesce(created,0))) as t "
                                   "from jobs where workspace=?", (path,)).fetchone()
        job = row["t"] if row is not None and row["t"] is not None else 0
        return max(rec.get("active") or rec.get("since") or 0, job)

    def _pool_idle(self, path, rec, now):
        """An occupied workspace whose holder is idle: no job running and no activity for idle_seconds."""
        return (not self._pool_running(path)
                and now - self._pool_last_activity(path, rec) >= self._pool_idle_seconds())

    def _pool_cas(self, name, expect, record):
        """Review 7c920e3: atomic compare-and-set of ONE pool record. ``record`` is written only if the stored record is
        still exactly ``expect`` (None = no record), checked and written under one lock hold. A delayed writer working from a stale read can therefore never resurrect a holder after a takeover
        or release. Returns whether it wrote."""
        with self._lock:
            self._pool_table()
            row = self._db.execute("select record from workspace_pool where name=?", (name,)).fetchone()
            try:
                current = json.loads(row["record"]) if row is not None else None
            except ValueError:
                return False
            # The WHOLE record must be unchanged (holder, lease id, times, checkpoint, history): nothing written in
            # between - a takeover, a release or a checkpoint - is ever lost to a stale writer.
            if current != expect:
                return False
            self._db.execute("insert into workspace_pool(name, record) values(?, ?) on conflict(name) do update "
                             "set record=excluded.record", (name, json.dumps(record, sort_keys=True)))
            return True

    def pool_review_project(self, path):
        """Dev68: True for the pooled legacy shared checkout (which has no per-client project name), so enrolled
        developers can READ it for review whoever holds it. Never grants writes or jobs."""
        return os.path.basename(path) == repo_git.WORKSPACE and self.pool_holder(path) is not None

    def _pool_update(self, name, client, change):
        """The holder's own change to its ONE record (release, checkpoint), as a compare-and-set retried if the holder's
        concurrent activity renewed it meanwhile. Never writes other workspaces' records."""
        for _ in range(5):
            rec = self._pool_read().get(name)
            if rec is None or rec.get("holder") != client:
                raise JobError("workspace_not_held_by_you")
            new = change(dict(rec))
            if self._pool_cas(name, rec, new):
                return new
        raise JobError("workspace_pool_busy_retry")

    def _pool_touch(self, path, client):
        """Dev68: activity-aware lease. The holder's use renews its lease (at most every 30 s), so an active assistant
        never loses its workspace and nobody has to remember to renew. Conditional on the SAME holder and lease id."""
        name, now = os.path.basename(path), self.clock()
        try:
            rec = self._pool_read().get(name)
        except JobError:
            return
        if rec is None or rec.get("holder") != client or now - (rec.get("active") or 0) < 30:
            return
        self._pool_cas(name, rec, dict(rec, active=now,
                                       expires=max(rec.get("expires") or 0, now + self._pool_lease_seconds())))

    def _pool_target(self, client, name):
        if type(name) is not str or not name or "/" in name or not self.projects_dir:
            raise JobError("workspace_not_found")
        project = self._pool_project(name)
        if project is None:
            raise JobError("workspace_not_poolable")
        path = os.path.join(self.projects_dir, name)
        with self._lock:
            if not self._db.execute("select 1 from workspaces where path=?", (path,)).fetchone():
                raise JobError("workspace_not_found")
        if not self._pool_member(name, client, project):
            raise JobError("workspace_not_authorized")
        return path, project

    def _pool_quiet(self, path):
        """Caller holds _ws_lock (and the edit fence): refuse unless every job of the workspace is PROVEN stopped."""
        try:
            self._exclusion(path, "workspace-pool", {"writable": True})
        except JobError:
            raise JobError("workspace_busy_with_job") from None

    def _pool_running(self, path):
        with self._lock:
            return self._db.execute("select count(*) from jobs where workspace=? and (state='running' or "
                                    "quiesced is not 1 and state in ('starting','running'))", (path,)).fetchone()[0]

    def pool_status(self, client):
        """Every poolable workspace the caller may use: occupied or vacant, by whom, until when, last checkpoint."""
        now, pool, out = self.clock(), self._pool_read(), []
        for row in self.workspaces():
            name = os.path.basename(row["path"])
            project = self._pool_project(name)
            if project is None or not self._pool_member(name, client, project):
                continue
            rec = pool.get(name)
            holder = (rec or {}).get("holder") or None
            if rec is None:
                state = "yours_by_name" if repo_git.checkout_allowed(name, client) else "not_pooled"
            elif holder is None:
                state = "vacant"
            elif holder == client:
                state = "yours"
            elif rec["expires"] <= now:
                state = "lease_lapsed"
            else:
                state = "idle_takeover_allowed" if self._pool_idle(row["path"], rec, now) else "occupied"
            out.append({"workspace": name, "project": project, "state": state, "holder": holder,
                        "expires": (rec or {}).get("expires"), "running_jobs": self._pool_running(row["path"]),
                        "checkpoint": (rec or {}).get("checkpoint"), "previous_holder": (rec or {}).get("previous_holder")})
        return {"workspaces": out, "lease_seconds": self._pool_lease_seconds(),
                "idle_seconds": self._pool_idle_seconds()}

    @_fenced
    def pool_claim(self, client, name):
        """Knock and enter: claim (or renew) a vacant workspace. Never enters an occupied one, never while a job of the
        previous holder still runs. The previous holder is fenced at once (its writes and runs are refused)."""
        path, project = self._pool_target(client, name)
        now, lease = self.clock(), self._pool_lease_seconds()
        with self._ws_lock:
            pool = self._pool_read()
            rec = pool.get(name)
            original = None if rec is None else dict(rec)
            holder = (rec or {}).get("holder") or None
            if holder == client:
                rec["expires"], rec["active"] = now + lease, now
                if not self._pool_cas(name, original, rec):
                    raise JobError("workspace_occupied")       # changed since read: decide again
                return {"workspace": name, "state": "yours", "lease_id": rec["lease_id"], "expires": rec["expires"],
                        "renewed": True}
            # Dev68: an occupied workspace may be taken over once its lease lapsed OR its holder is idle (no job running
            # and no use for workspace.idle_seconds). In-flight edits hold the edit fence (this method is fenced) and every
            # job must still be PROVEN stopped below, so active work is never taken.
            if holder is not None and rec["expires"] > now and not self._pool_idle(path, rec, now):
                raise JobError("workspace_occupied")
            previous = holder
            if rec is None and name != repo_git.WORKSPACE and not repo_git.checkout_allowed(name, client):
                # Review 6506a3e: silence is not a verified release. Someone's never-pooled private checkout enters the
                # pool only when its named owner claims it (and later releases it, or lets its lease lapse).
                raise JobError("workspace_not_pooled_owner_must_claim_first")
            # Proven quiescence, exactly as for an exclusive job admission: EVERY job of this workspace not yet proven
            # stopped (running, failed, cancelled, lost, repairing) blocks the handover; the backend is asked again.
            self._pool_quiet(path)
            history = ((rec or {}).get("history") or [])[-19:] + [{"holder": client, "at": now, "from": previous}]
            pool[name] = {"holder": client, "lease_id": secrets.token_hex(16), "since": now, "active": now,
                          "expires": now + lease,
                          "project": project, "previous_holder": previous,
                          "checkpoint": (rec or {}).get("checkpoint"), "history": history}
            # Review 7c920e3: only if nobody (e.g. the holder's own activity) changed the record since it was judged.
            if not self._pool_cas(name, original, pool[name]):
                raise JobError("workspace_occupied")
            row = pool[name]
        return {"workspace": name, "state": "yours", "lease_id": row["lease_id"], "expires": row["expires"],
                "previous_holder": previous, "checkpoint": row["checkpoint"],
                "next": "Run git-status here first; unfinished work of the previous holder is preserved in place."}

    @_fenced
    def pool_release(self, client, name):
        """Leave: the workspace becomes vacant for any project member. Refused while one of your jobs runs there."""
        path, _ = self._pool_target(client, name)
        with self._ws_lock:
            pool = self._pool_read()
            rec = pool.get(name)
            if rec is None or rec.get("holder") != client:
                raise JobError("workspace_not_held_by_you")
            self._pool_quiet(path)                       # proven stopped, not just a label
            now = self.clock()
            self._pool_update(name, client, lambda r: dict(r, holder=None, expires=now, history=(
                (r.get("history") or [])[-19:] + [{"released_by": client, "at": now}])))
        return {"workspace": name, "state": "vacant"}

    @_fenced
    def pool_checkpoint(self, client, name, head, dirty):
        """The holder records where work stands (commit and unfinished files) for whoever enters next."""
        self._pool_target(client, name)
        if (type(head) is not str or not re.fullmatch(r"[0-9a-f]{40}", head) or type(dirty) is not list
                or len(dirty) > 500 or any(type(p) is not str or not 0 < len(p) <= 300 for p in dirty)):
            raise JobError("workspace_checkpoint_invalid")
        with self._ws_lock:
            pool = self._pool_read()
            rec = pool.get(name)
            if rec is None or rec.get("holder") != client:
                raise JobError("workspace_not_held_by_you")
            point = {"head": head, "dirty": sorted(set(dirty)), "at": self.clock(), "by": client}
            self._pool_update(name, client, lambda r: dict(r, checkpoint=point))
        return {"workspace": name, "checkpoint": point}

    def workspace_allowed(self, path, client):
        holder = self.pool_holder(path)
        if holder is not None:
            # Dev67: pooled. Only the current holder, and only while still a member of the project.
            name = os.path.basename(path)
            project = self._pool_project(name)
            allowed = (bool(holder) and client == holder and project is not None
                       and self._pool_member(name, client, project))
            if allowed:
                self._pool_touch(path, client)           # Dev68: use is activity; renews the lease
            return allowed
        pw = repo_git.project_workspaces
        name = os.path.basename(path)
        project = pw.project_for(name)
        if project == repo_git.DECKPLAY_WORKSPACE:
            return pw.owned_by(name, client) and self.deckplay_private_ready(path)
        if project is not None and project not in pw.PROJECTS:
            return client is not None and self.generic_private_owner(path) == client
        if repo_git.reserved_checkout(name):
            return repo_git.checkout_allowed(name, client)
        return name != repo_git.DECKPLAY_WORKSPACE or client in (self.workspace_authority()["clients"] or [])

    def record_deckplay_private(self, path, client, snapshot_commit):
        name = os.path.basename(path)
        if (repo_git.project_workspaces.project_for(name) != repo_git.DECKPLAY_WORKSPACE
                or not repo_git.project_workspaces.owned_by(name, client)
                or client not in (self.workspace_authority()["clients"] or [])
                or type(snapshot_commit) is not str or not re.fullmatch(r"[0-9a-f]{40}", snapshot_commit)):
            raise JobError("workspace_not_authorized")
        vault._write_atomic(self.dir, "private-" + name + ".json",
                            json.dumps({"client": client, "workspace": name,
                                        "snapshot_commit": snapshot_commit}).encode())

    def deckplay_private_basis(self, path, client, basis):
        if not self.workspace_allowed(path, client):
            return False
        try:
            row = json.loads(vault._read_private(self.dir / ("private-" + os.path.basename(path) + ".json"), 4096))
            return row["client"] == client and row["snapshot_commit"] == basis
        except (OSError, ValueError, KeyError, TypeError, vault.VaultError):
            return False

    @_fenced
    def import_checkout(self, workspace, commit, digest, bundle, *, client=None):
        self.require_ready()
        real = self._workspace_ok(workspace)
        name = os.path.basename(real)
        if name != repo_git.WORKSPACE and not repo_git.checkout_allowed(name, client):
            raise JobError("git_workspace_not_bound")
        with self._ws_lock:
            self._exclusion(real, "checkout-operation", {})
            with self._lock:
                if not self._db.execute("select 1 from workspaces where path=?", (real,)).fetchone():
                    raise JobError("workspace_not_enrolled")
                if self._db.execute("select 1 from jobs where workspace=? and state='running'", (real,)).fetchone():
                    raise JobError("workspace_git_busy")
            base = self._measure(real, local=False)
            if base["free"] < self.disk_start_free:
                raise JobError("not_enough_free_disk_space_to_start_a_job")
            request = {"op": "import_checkout", "home": self.home, "projects": self.projects_dir,
                       "name": os.path.basename(real), "commit": commit, "digest": digest}
            if repo_git.reserved_checkout(name):
                request["client"] = client
            try:
                return self.helper.call(request, timeout=90, data=bundle)
            except HelperError as error:
                raise JobError(error.code) from None

    def deckplay_private_preview(self, client, archive_id, ref, commit):
        """Review an exact archive tree for a caller's private folder, without enrolling or writing it."""
        self.require_ready()
        name = repo_git.project_workspaces.private_name(repo_git.DECKPLAY_WORKSPACE, client)
        if client not in (self.workspace_authority()["clients"] or []):
            raise JobError("workspace_not_authorized")
        request = {"op": "deckplay_snapshot_preview", "home": self.home, "projects": self.projects_dir,
                   "name": name, "client": client, "archive_id": archive_id, "ref": ref, "commit": commit}
        try:
            return self.helper.call(request, timeout=90)
        except HelperError as error:
            raise JobError(error.code) from None

    @_fenced
    def deckplay_snapshot(self, workspace, client, archive_id, ref, commit, plan_sha256=None):
        """Owner-side review or approved materialization under workspace exclusion."""
        self.require_ready()
        real = self._workspace_ok(workspace)
        name = os.path.basename(real)
        if name != repo_git.DECKPLAY_WORKSPACE:
            if (repo_git.project_workspaces.project_for(name) != repo_git.DECKPLAY_WORKSPACE
                    or not repo_git.project_workspaces.owned_by(name, client)
                    or client not in (self.workspace_authority()["clients"] or [])):
                raise JobError("git_workspace_not_bound")
        with self._ws_lock:
            self._exclusion(real, "checkout-operation", {})
            with self._lock:
                if not self._db.execute("select 1 from workspaces where path=?", (real,)).fetchone():
                    raise JobError("workspace_not_enrolled")
                if self._db.execute("select 1 from jobs where workspace=? and state='running'", (real,)).fetchone():
                    raise JobError("workspace_git_busy")
            if self._measure(real, local=False)["free"] < self.disk_start_free:
                raise JobError("not_enough_free_disk_space_to_start_a_job")
            request = {"op": "deckplay_snapshot_preview" if plan_sha256 is None else "deckplay_snapshot_checkout",
                       "home": self.home, "projects": self.projects_dir, "name": name,
                       "client": client, "archive_id": archive_id, "ref": ref, "commit": commit}
            if plan_sha256 is not None:
                return self._dispatch_deckplay_checkout(request, plan_sha256)
            try:
                return self.helper.call(request, timeout=90)
            except HelperError as error:
                raise JobError(error.code) from None

    @_fenced
    def deckplay_publication(self, workspace, client, plan, plan_sha256, snapshot_commit, branch, work_commit, work_tree,
                             expected_remote, work_bundle):
        """Owner-uid helper, no network, under workspace exclusion: the reviewed publication bundle on original ancestry."""
        import base64
        self.require_ready()
        real = self._workspace_ok(workspace)
        if os.path.basename(real) != repo_git.DECKPLAY_WORKSPACE:
            raise JobError("git_workspace_not_bound")
        request = {"op": "deckplay_publication_stage", "home": self.home, "client": client, "plan": plan,
                   "plan_sha256": plan_sha256, "snapshot_commit": snapshot_commit, "branch": branch,
                   "work_commit": work_commit, "work_tree": work_tree, "expected_remote": expected_remote}
        with self._ws_lock:
            self._exclusion(real, "publication", {})
            with self._lock:
                if self._db.execute("select 1 from jobs where workspace=? and state='running'", (real,)).fetchone():
                    raise JobError("workspace_git_busy")
            try:
                done = self.helper.call(request, timeout=90, data=work_bundle)
            except HelperError as error:
                raise JobError(error.code) from None
        try:
            bundle = base64.b64decode(done["bundle"], validate=True)
        except (KeyError, TypeError, ValueError):
            raise JobError("deckplay_publication_bundle_invalid") from None
        if not 0 < len(bundle) <= repo_git.BUNDLE_LIMIT or any(
                type(done.get(k)) is not str or not re.fullmatch(r"[0-9a-f]{40}", done[k]) for k in ("commit", "tree", "parent")):
            raise JobError("deckplay_publication_bundle_invalid")
        return {"commit": done["commit"], "tree": done["tree"], "parent": done["parent"], "bundle": bundle}

    def _dispatch_deckplay_checkout(self, request, plan_sha256):
        job = secrets.token_hex(16)
        kind = "deckplay_checkout"
        dispatch = self.dir / ("deckplay-dispatch-" + job)
        managed_activity.claim(self.dir, kind, job)
        try:
            vault._write_atomic(self.dir, dispatch.name, (plan_sha256 + "\n").encode("ascii"), mode=0o644)
            return self.helper.call(dict(request, plan_sha256=plan_sha256, checkout_job=job, dispatch=str(dispatch)), timeout=180)
        except HelperError as error:
            raise JobError(error.code) from None
        finally:
            self.reconcile_deckplay_checkout()

    def reconcile_deckplay_checkout(self):
        """Called under exclusive restore admission. Never replay a spent checkout."""
        claim = managed_activity.current(self.dir)
        if not claim or claim["kind"] != "deckplay_checkout":
            return
        job = claim["job_id"]
        dispatch = self.dir / ("deckplay-dispatch-" + job)
        dispatch.unlink(missing_ok=True)
        vault._fsync_dir(self.dir)
        try:
            SystemdLab(unit_name=checkout_unit).stop(job)
        except (LabError, OSError, subprocess.SubprocessError):
            raise JobError("deckplay_checkout_quiescence_unverified") from None
        self._ask("deckplay_checkout_cleanup", _timeout=10, checkout_job=job)
        managed_activity.finish(self.dir, "deckplay_checkout", job)

    def fetch_checkout(self, workspace, commit, digest, bundle):
        self.require_ready()
        real = self._workspace_ok(workspace)
        limits = {"seconds": 90, "memory_mb": 768, "tasks": 32, "writes": True}
        argv = [self.python, "-IB", "-c", runner._GIT_WORKER[-1], repo_git.FETCH, commit, digest]
        job = self._start(real, repo_git.FETCH, argv, limits, 90, input_data=bundle)
        return {"job_id": job["job_id"], "verified_ref": repo_git.VERIFIED_REF_PREFIX + commit}

    @_fenced
    def export_push(self, workspace, branch, commit):
        argv = [self.python, "-IB", "-c", runner._GIT_WORKER[-1], repo_git.EXPORT, branch, commit]
        return self._export_bundle(workspace, argv)

    @_fenced
    def promote(self, source, target, source_branch, commit, basis, branch, expected):
        """Dev55: copy one exact reviewed commit from an assistant's private checkout into the shared checkout as a
        work/ or test/ branch (create, or fast-forward only). Only basis..commit travels; HEAD, the index and the
        working tree of the shared checkout are never touched. Returns the import job."""
        project = repo_git.project_workspaces.project_for(os.path.basename(source))
        # Built-in projects: private checkout -> that project's shared checkout. Dev56 generic projects (no shared
        # checkout): one assistant's private folder -> ANOTHER assistant's private folder of the same project.
        generic = repo_git.generic_project(os.path.basename(target))
        if project is None or not (os.path.basename(target) == project
                                   or (generic == project and os.path.basename(target) != os.path.basename(source))):
            raise JobError("git_promote_workspace_invalid")
        argv = [self.python, "-IB", "-c", runner._GIT_WORKER[-1], repo_git.PROMOTE_EXPORT, source_branch, commit, basis]
        bundle = self._export_bundle(source, argv, label="git_promote")
        real = self._workspace_ok(target)
        digest = hashlib.sha256(bundle).hexdigest()
        limits = {"seconds": 60, "memory_mb": 768, "tasks": 32, "writes": True}
        argv = [self.python, "-IB", "-c", runner._GIT_WORKER[-1], repo_git.PROMOTE_IMPORT, branch, expected, commit,
                digest]
        job = self._start(real, repo_git.PROMOTE_IMPORT, argv, limits, 60, input_data=bundle)
        return {"job_id": job["job_id"], "branch": branch, "commit": commit, "bundle_sha256": digest}

    @_fenced
    def import_bundle(self, target, bundle, commit, branch, expected):
        """Dev62: land a bundle fetched from a project's registered repository in an assistant's OWN private checkout
        as a work/ branch (create, or fast-forward only). HEAD, the index and the files are never touched."""
        if repo_git.generic_project(os.path.basename(target)) is None:
            raise JobError("git_import_workspace_invalid")
        real = self._workspace_ok(target)
        digest = hashlib.sha256(bundle).hexdigest()
        limits = {"seconds": 120, "memory_mb": 768, "tasks": 32, "writes": True}
        argv = [self.python, "-IB", "-c", runner._GIT_WORKER[-1], repo_git.PROMOTE_IMPORT, branch, expected, commit,
                digest]
        job = self._start(real, repo_git.PROMOTE_IMPORT, argv, limits, 120, input_data=bundle)
        return {"job_id": job["job_id"], "branch": branch, "commit": commit, "bundle_sha256": digest}

    def _export_bundle(self, workspace, argv, label="git_push"):
        self.require_ready()
        real = self._workspace_ok(workspace)
        with self._ws_lock:
            self._exclusion(real, "export", {})
            with self._lock:
                if not self._db.execute("select 1 from workspaces where path=?", (real,)).fetchone():
                    raise JobError("workspace_not_enrolled")
                busy = set(self._user_of.values())
                user = next((account for account in self.pool if account not in busy), None)
                if user is None or self._db.execute(
                    "select 1 from jobs where workspace=? and state='running'", (real,)
                ).fetchone():
                    raise JobError("workspace_git_busy")
            done = self._ask("grant", name=os.path.basename(real))
            masked = self._safe_masked(real, [real + "/" + p for p in done["protected"]])
            limits = {"seconds": 55, "memory_mb": 768, "tasks": 32, "writes": False}
            job = secrets.token_hex(16)
            with tempfile.TemporaryFile() as stream:
                proc = self.backend.start(job, argv, real, limits, user, masked=masked, stdout=stream)
                try:
                    if proc.wait(timeout=65) != 0:
                        raise JobError(label + "_export_refused")
                except subprocess.TimeoutExpired:
                    self.backend.cancel(job, proc)
                    raise JobError(label + "_export_timed_out") from None
                stream.seek(0)
                bundle = stream.read(repo_git.BUNDLE_LIMIT + 1)
            if not bundle.startswith(b"# v2 git bundle\n") and not bundle.startswith(b"# v3 git bundle\n"):
                raise JobError(label + "_bundle_invalid")
            if len(bundle) > repo_git.BUNDLE_LIMIT:
                raise JobError(label + "_bundle_invalid")
            return bundle

    def workspaces(self):
        return [dict(r) for r in self._db.execute("select * from workspaces order by path")]

    # -- jobs ---------------------------------------------------------------------------------------------
    def coding_binds(self, relay_id):
        """Dev43: the owner's relay socket for this one job and the root-held, re-hashed OpenCode binary."""
        from . import tools
        if type(relay_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", relay_id):
            raise JobError("coding_relay_invalid")
        relay = os.path.join(self.home, ".local", "state", "stynpilot", "relay", relay_id + ".sock")
        try:
            info = os.lstat(relay)
        except OSError:
            raise JobError("coding_relay_not_running") from None
        if (os.path.realpath(relay) != relay or not stat.S_ISSOCK(info.st_mode) or info.st_uid != self.owner_uid):
            raise JobError("coding_relay_invalid")
        try:
            return relay, tools.verified_opencode()
        except tools.ToolError as error:
            raise JobError(error.code) from None

    def run(self, workspace, recipe_id, args, *, relay_id=None, writable=None, job_id=None, client=None,
            _reserved_id=None):
        """``_reserved_id`` (Dev62, rerun only): the id durably reserved for this launch before it was attempted."""
        self.require_ready()
        real = self._workspace_ok(workspace)                                                      # still the same real folder
        if real != workspace:
            raise JobError("workspace_changed")
        argv = runner.build_argv(recipe_id, args, real)
        recipe = runner.RECIPES[recipe_id]
        seconds, memory_mb = recipe.seconds, recipe.memory_mb
        policy_value = getattr(self, "_policy_value", None) or (lambda _key, fallback: fallback)
        if not recipe.coding_worker:
            # Dev67: owner-adjustable time and memory scale for every ordinary recipe (live policy, next job; the
            # delegated coding worker keeps its reviewed timing). Bad or missing policy => the reviewed values.
            try:
                time_scale = int(policy_value("runner.time_scale_percent", 100))
                memory_scale = int(policy_value("runner.memory_scale_percent", 100))
            except (TypeError, ValueError):
                time_scale = memory_scale = 100
            if 25 <= time_scale <= 1000:
                seconds = max(30, recipe.seconds * time_scale // 100)
            if 50 <= memory_scale <= 800:
                memory_mb = max(recipe.tmp_mb + 256, recipe.memory_mb * memory_scale // 100)
        limits = {"seconds": seconds, "memory_mb": memory_mb, "tasks": recipe.tasks, "writes": recipe.writes}
        if getattr(getattr(self, "backend", None), "enforces_limits", False):
            # Dev67: low CPU and disk priority (live policy; out-of-range or missing => leave the weights unset).
            for key, prop in (("resources.cpu_weight", "cpu_weight"), ("resources.io_weight", "io_weight")):
                try:
                    weight = int(policy_value(key, 25))
                except (TypeError, ValueError):
                    continue
                if 1 <= weight <= 100:
                    limits[prop] = weight
        if recipe.tmp_mb != runner.TMP_MB:
            limits["tmp_mb"] = recipe.tmp_mb
        if recipe.coding_worker != (relay_id is not None):
            raise JobError("coding_worker_needs_the_owner_coordinator")     # never via the ordinary job tool
        if recipe.coding_worker:
            if not getattr(self.backend, "enforces_limits", False):
                raise JobError("coding_worker_needs_the_systemd_sandbox")
            limits["coding"] = self.coding_binds(relay_id)
            if writable is not None:
                # Delegated board task: the workspace is read-only except exactly the task's claimed paths.
                limits["writable"] = self.claimed_paths(real, writable)
        elif writable is not None:
            raise JobError("writable_paths_only_for_coding")
        if recipe.browser:
            from . import tools
            if not getattr(self.backend, "enforces_limits", False):
                raise JobError("browser_needs_the_systemd_sandbox")
            try:
                limits["browser"] = tools.verified_browser()            # every file re-hashed now, bound read-only
            except tools.ToolError as error:
                raise JobError(error.code) from None
        if recipe.python_cache:
            from . import python_fetch
            from .. import python_lock
            if not getattr(self.backend, "enforces_limits", False):
                raise JobError("python_cache_needs_the_systemd_sandbox")
            raw = self.python_lock(real)
            try:
                plan = python_fetch.checked_plan(os.path.basename(real), raw)
            except python_lock.LockRefused as error:
                raise JobError(error.code) from None
            if plan is None:
                raise JobError("python_plan_missing_for_exact_lock")
            limits["python_cache"] = str(plan)
        if recipe.npm_cache:
            # Admission: re-snapshot the files NOW and bind only the plan published for exactly these bytes.
            from . import npm_plans
            if not getattr(self.backend, "enforces_limits", False):
                raise JobError("npm_cache_needs_the_systemd_sandbox")
            files, npmrc = self.dependency_files(real)
            try:
                npm_plans.validated(files, npmrc)
            except npm_plans.PlanRefused as error:
                raise JobError(error.code) from None
            plan = npm_plans.Plans().published(npm_plans.plan_id(os.path.basename(real), files))
            if plan is None:
                raise JobError("npm_plan_missing_run_deps_fetch_for_these_exact_files")
            limits["npm_cache"] = str(plan)
        if job_id is not None and not recipe.coding_worker:
            raise JobError("job_id_only_for_coding")
        if _reserved_id is not None:
            job_id = _reserved_id
        owner = {"client": client} if client is not None else {}
        # The options go into the job's row in the same insert that creates it (no window where a job exists
        # without them). Thread-local: concurrent starts never see each other's options.
        launch = getattr(self, "_launch", None)
        if launch is not None:
            launch.args = list(args)
        try:
            if job_id is not None:
                return self._start(real, recipe_id, argv, limits, seconds, job_id=job_id, **owner)
            return self._start(real, recipe_id, argv, limits, seconds, **owner)
        finally:
            if launch is not None:
                launch.args = None

    def _launched(self, job_id):
        return self._db.execute("select 1 from jobs where id=?", (job_id,)).fetchone() is not None

    @staticmethod
    def _rerun_blocker(row, client, allowed):
        if row["state"] != "lost":
            return "job_not_interrupted"
        if row["client"] is None or row["client"] != client:
            return "job_not_yours"
        if row["recipe"] not in allowed:
            return "job_recipe_not_rerunnable"
        if row["args"] is None:
            return "job_options_not_recorded"
        return None

    def rerun(self, job_id, client, allowed, check=None):
        """Dev62: start an INTERRUPTED job (state 'lost': the computer or StyNpilot restarted under it) again, with the
        same recipe and options, in the same workspace, for the same assistant, against the workspace's CURRENT files
        (not a pinned earlier revision). Exactly once, also across restarts: the new job's id is reserved durably on the
        interrupted job BEFORE the launch is attempted, and the launch uses exactly that id. A reserved id with no job
        means the launch never happened (it may be tried again with the same id); a reserved id that exists was
        launched. Every admission check of ``run`` applies again. ``allowed``: re-runnable recipes."""
        with self._ws_lock:
            row = self._db.execute("select * from jobs where id=?", (job_id,)).fetchone() if _is_id(job_id) else None
            if row is None or (check is not None and not check(row["workspace"])):
                raise JobError("unknown_job")
            blocker = self._rerun_blocker(row, client, allowed)
            if blocker:
                raise JobError(blocker)
            child = row["rerun_id"]
            if child is not None and self._launched(child):
                raise JobError("job_already_rerun")
            if child is None:
                child = secrets.token_hex(16)
                with self._lock:
                    reserved = self._db.execute("update jobs set rerun_id=? where id=? and rerun_id is null",
                                                (child, job_id)).rowcount
                if reserved != 1:
                    raise JobError("job_already_rerun")
            try:
                started = self.run(row["workspace"], row["recipe"], json.loads(row["args"]), client=client,
                                   _reserved_id=child)
            except JobError as error:
                if error.code == "job_id_in_use":
                    raise JobError("job_already_rerun") from None
                raise                                     # not launched: the reservation stays, a retry reuses it
            return {**started, "rerun_of": job_id, "note": "Runs on the workspace's current files."}

    def interrupted(self, client, allowed, limit=20):
        """Dev62: this assistant's interrupted jobs that were not run again, each with whether it can be (and why not)."""
        rows = self._db.execute("select id,workspace,recipe,state,client,args,rerun_id,created from jobs "
                                "where state='lost' and client=? order by created desc limit ?",
                                (client, max(1, min(int(limit), 50)))).fetchall()
        out = []
        for row in rows:
            if row["rerun_id"] is not None and self._launched(row["rerun_id"]):
                continue                                          # already run again
            blocker = self._rerun_blocker(row, client, allowed)
            out.append({"id": row["id"], "workspace": row["workspace"], "recipe": row["recipe"], "created": row["created"],
                        "args": None if row["args"] is None else json.loads(row["args"]),
                        "can_rerun": blocker is None, "why_not": blocker})
        return out

    @staticmethod
    def _safe_masked(real, paths):
        for m in paths:
            if not runner._PATH_CHARS.fullmatch(m) or ".." in m.split("/") or not m.startswith(real + "/"):
                raise JobError("a_protected_file_has_a_name_that_cannot_be_hidden_safely")   # fail closed: no job
        return paths

    def _measure(self, real, local):
        """Free bytes/inodes and the disks under the workspace, with a HARD deadline (a slow measurement counts as a failed one)."""
        if local:
            info = os.statvfs(real)
            return {"free": info.f_bavail * info.f_frsize, "ifree": info.f_favail, "itotal": info.f_files, "devices": block_devices(real)}
        got = self._ask("disk", _timeout=self.measure_timeout, path=self.projects_dir)
        return {k: got[k] for k in ("free", "ifree", "itotal", "devices")}

    def worst_overshoot(self):
        """Most bytes two concurrent writers can add between the disk filling past the kill line and both jobs being dead:
        poll interval + measurement (deadline + slack + cleanup) + termination (kill + stop), at the per-job write cap, plus the
        dirty (buffered) pages each job's memory limit can hold before the kernel throttles it (20% of the limit)."""
        seconds = self.disk_poll + self.measure_timeout + SLACK + STOP_WAIT + 3 + 5
        per_writer = runner.IO_WRITE_BPS * seconds + int(0.2 * max(r.memory_mb for r in runner.RECIPES.values()) * (1 << 20))
        return len(self.pool) * int(per_writer)

    def _low(self, m, base):
        """True when the host disk is too full, or this job has used too much of it. ``base`` is the measurement at job start."""
        if m["free"] < self.disk_kill_free or base["free"] - m["free"] > self.disk_growth:
            return True
        if m["itotal"] > 0 and (m["ifree"] < self.inode_kill * m["itotal"] or base["ifree"] - m["ifree"] > self.inode_growth * m["itotal"]):
            return True
        return False

    # A coding job, and above all a board-delegated one, owns its workspace's writes: it never starts beside another
    # job there that is not PROVEN stopped, and no writable job starts beside it until it is proven stopped. Both
    # directions are decided here, under the workspace admission lock. "Proven stopped" is the backend's own check
    # (unit inactive and cgroup empty), never the database state ('cancelled' is written before the kill).
    EXCLUSIVE = ("opencode-run",)

    def stopped(self, job_id):
        if job_id in self._confirmed:
            return True
        row = self._db.execute("select quiesced,repair_id from jobs where id=?", (job_id,)).fetchone()
        if row is not None and row["quiesced"] == 1:
            self._confirmed.add(job_id)
            return True
        with self._lock:
            if job_id in self._live:
                return False
            pid = self._pids.get(job_id)
        try:
            done = self.backend.stopped(job_id, pid)
            if done is True and row is not None and row["repair_id"] is not None:
                # A second unit can still be repairing ACLs in this checkout.
                done = self.backend.stopped(row["repair_id"], None)
        except Exception:                                 # noqa: BLE001 - doubt is "not stopped"
            done = False
        if done is True:
            self._db.execute("update jobs set quiesced=1 where id=?", (job_id,))
            self._confirmed.add(job_id)
            self._pids.pop(job_id, None)
            # Dev67: the one place a job becomes PROVEN stopped (crashed, cancelled, timed out or found after a restart)
            # also frees its ledger booking, so nothing stays reserved for a job that no longer runs.
            self._release(job_id)
        return done is True

    def _reap_finished_slots(self):
        """Do not reuse an identity until the old job AND its repair have stopped.

        The installer can restart while a systemd unit survives. Legacy rows
        without a known runner identity conservatively hold all slots until
        proven stopped. Live jobs already have their resource reservations.
        """
        rows = self._db.execute(
            "select id,run_user from jobs where quiesced is not 1").fetchall()
        for row in rows:
            with self._lock:
                if row["id"] in self._live:
                    continue
            if not self.stopped(row["id"]):
                raise JobError("runner_previous_job_stop_unverified")
            with self._lock:
                self._user_of.pop(row["id"], None)
                self._info.pop(row["id"], None)

    def check_edit_idle(self, path):
        """Called while the owner holds the same cross-process admission fence."""
        with self._ws_lock:
            if not self._db.execute("select 1 from workspaces where path=?", (path,)).fetchone():
                raise JobError("workspace_not_enrolled")
            if os.path.basename(path) == repo_git.DECKPLAY_WORKSPACE:
                claim = managed_activity.current(self.dir)
                if claim and claim["kind"] == "deckplay_checkout":
                    raise JobError("deckplay_checkout_in_progress")
            self._exclusion(path, "owner-edit", {"writes": True})
            return {"idle": True}

    def _exclusion(self, real, label, limits):
        exclusive = label in self.EXCLUSIVE or bool(limits.get("writable"))
        # Every job of this workspace not yet PROVEN stopped, however old (no time-based release, Dev43 review).
        rows = self._db.execute("select id, recipe from jobs where workspace=? and quiesced is not 1",
                                (real,)).fetchall()
        for row in rows:
            if row["id"] in self._confirmed or self.stopped(row["id"]):
                continue
            if exclusive:
                raise JobError("workspace_busy_for_delegated_coding")
            if row["recipe"] in self.EXCLUSIVE:
                raise JobError("workspace_busy_with_delegated_coding")
            # Even a read-only recipe performs the admission ACL sweep. It
            # must not touch a checkout used by a live or unproven job.
            # Parallel jobs belong in independently enrolled checkouts.
            raise JobError("workspace_busy_with_job")

    @_fenced
    def _start(self, real, label, argv, limits, seconds, need_enrolled=True, masked=None, run_user=None, input_data=None,
               job_id=None, client=None):
        with self._ws_lock:
            if isinstance(self.backend, SystemdBackend):
                self._reap_finished_slots()
            self.ensure_user()
            if need_enrolled:
                self.require_ready()
            if (need_enrolled and type(client) is str and self.pool_holder(real) is not None
                    and not self.workspace_allowed(real, client)):
                # Review 6506a3e: re-checked under the same admission lock and edit fence as pool claim/release, so a
                # job of a writer that was just fenced out can never start after the handover.
                raise JobError("workspace_not_held_by_you")
            if need_enrolled and os.path.basename(real) == repo_git.DECKPLAY_WORKSPACE:
                claim = managed_activity.current(self.dir)
                if claim and claim["kind"] == "deckplay_checkout":
                    raise JobError("deckplay_checkout_in_progress")
            if need_enrolled:
                with self._lock:
                    running = self._db.execute(
                        "select recipe from jobs where workspace=? and state='running'", (real,)
                    ).fetchall()
                    if running and (label in repo_git.MUTATIONS or any(row["recipe"] in repo_git.MUTATIONS for row in running)):
                        raise JobError("workspace_git_busy")
                    if not self._db.execute("select 1 from workspaces where path=?", (real,)).fetchone():
                        raise JobError("workspace_not_enrolled")
                self._exclusion(real, label, limits)        # both directions, still under the admission lock
                # Look at everything that exists NOW: ordinary files get sandbox access, protected names lose it and are hidden.
                # Anything the helper cannot see completely is a refusal (never a partial scan).
                done = self._ask("grant", name=os.path.basename(real))
                masked = self._safe_masked(real, [real + "/" + p for p in done["protected"]])
                if limits.get("writable"):
                    limits = dict(limits, writable=self.claimed_paths(
                        real, [os.path.relpath(p, real) for p in limits["writable"]]))       # re-checked under the lock
            masked = list(masked or [])
            base = self._measure(real, local=not need_enrolled)
            if base["free"] < self.disk_start_free or (base["itotal"] > 0 and base["ifree"] < self.inode_start * base["itotal"]):
                raise JobError("not_enough_free_disk_space_to_start_a_job")
            if getattr(self.backend, "enforces_limits", False) and not base["devices"]:
                raise JobError("storage_write_rate_limit_unavailable_for_this_disk")        # fail closed: no unbounded writer
            # A coding job's id is chosen and recorded by the owner side BEFORE it asks (so a lost reply can still be
            # settled for exactly this id); an id that exists, or was settled as never started, is refused.
            if job_id is None:
                job_id = secrets.token_hex(16)
            elif type(job_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", job_id):
                raise JobError("job_id_invalid")
            with self._lock:
                if self._db.execute("select 1 from jobs where id=?", (job_id,)).fetchone():
                    raise JobError("job_id_in_use")
                # The internal confinement qualification needs a probe and a decoy.
                # Ordinary workspace jobs retain their policy slot cap. The pair
                # is still bounded by the same physical resource ledger below.
                qualification = (not need_enrolled and label == "selftest"
                                 and client is None and run_user in self.pool)
                if len(self._live) >= self._admission_slots(qualification):
                    raise JobError("too_many_jobs_running")
                if qualification:
                    limits = dict(limits, cpu_quota=100)
                    if self._pressure_admission:
                        facts = resource_gate.snapshot()
                        reason = self._pressure_gate.check(facts, update=True)
                        if reason:
                            raise JobError(reason)
                        available = facts.get("available_bytes")
                        reserve = self._policy_value("resources.desktop_reserve_mb", 3072)
                        if type(available) is not int or type(reserve) is not int:
                            raise JobError("host_resources_unreadable")
                        if available < (reserve + limits["memory_mb"] + sum(
                                info.get("memory_mb", 0) for info in self._info.values())) * (1 << 20):
                            raise JobError("host_memory_budget_low")
                pressure_reason = None
                if need_enrolled and self._pressure_admission:
                    # Dev66: sustained host memory/I-O pressure (PSI, with hysteresis) refuses every confined job start,
                    # not only when more than two may run at once. The caller may try again later; nothing is queued.
                    facts = resource_gate.snapshot()
                    pressure_reason = self._pressure_gate.check(facts, update=True)
                    if pressure_reason and not self._resource_admission:
                        raise JobError(pressure_reason)
                if need_enrolled and self._resource_admission:
                    facts = resource_gate.snapshot()
                    reason = runner_capacity.admission(
                        facts, [info.get("memory_mb", 0) for info in self._info.values()],
                        limits["memory_mb"], slots=self._slots()) or pressure_reason
                    if reason:
                        raise JobError(reason)
                    quota = runner_capacity.cpu_quota(
                        facts, [info.get("cpu_quota", 200) for info in self._info.values()], label,
                        max_cores=self._policy_value("runner.max_job_cores", 4))
                    if quota is None:
                        raise JobError("host_cpu_busy")
                    limits = dict(limits, cpu_quota=quota)
                busy = set(self._user_of.values())
                user = run_user if run_user is not None else next((u for u in self.pool if u not in busy), None)
                if user is None or user in busy:
                    raise JobError("too_many_jobs_running")
                who = client if type(client) is str and _CLIENT_ID.fullmatch(client) else None
                options = getattr(getattr(self, "_launch", None), "args", None)
                self._db.execute("insert into jobs(id,workspace,recipe,argv,state,created,run_user,client,args) "
                                 "values(?,?,?,?,?,?,?,?,?)",
                                 (job_id, real, label, json.dumps(argv), "running", int(self.clock()), user, who,
                                  None if options is None else json.dumps(options)))
                self._user_of[job_id] = user
                self._info[job_id] = {"base": base, "masked": masked, "memory_mb": limits["memory_mb"],
                                      "cpu_quota": limits.get("cpu_quota", 200)}
                try:
                    self._reserve(job_id, limits, need_enrolled or qualification)
                except JobError:
                    self._db.execute("update jobs set state='failed', ended=? where id=?", (int(self.clock()), job_id))
                    self._user_of.pop(job_id, None)
                    self._info.pop(job_id, None)
                    raise
                try:
                    kwargs = {"masked": masked, "io_devices": base["devices"]}
                    if input_data is None:
                        proc = self.backend.start(job_id, argv, real, limits, user, **kwargs)
                    else:
                        with tempfile.TemporaryFile() as stream:
                            stream.write(input_data)
                            stream.seek(0)
                            proc = self.backend.start(job_id, argv, real, limits, user, stdin=stream, **kwargs)
                except OSError:
                    self._db.execute("update jobs set state='failed', ended=? where id=?", (int(self.clock()), job_id))
                    self._user_of.pop(job_id, None)
                    self._info.pop(job_id, None)
                    self._release(job_id)                 # nothing started: the reservation is free again
                    raise JobError("could_not_start_the_job") from None
                thread = threading.Thread(target=self._pump, args=(job_id, proc, seconds, not need_enrolled), daemon=True, name="stynpilot-job")
                self._live[job_id] = (thread, proc)
                self._pids[job_id] = proc.pid
                self._db.execute("update jobs set started=? where id=?", (int(self.clock()), job_id))
        thread.start()
        self._prune()
        return {"job_id": job_id, "argv": list(argv), "limits": limits, "run_user": user}

    # -- setup and the self-test gate ---------------------------------------------------------------------
    @property
    def _enabled_file(self):
        return self.dir / "runner-enabled.json"

    @property
    def _selftest_file(self):
        return self.dir / "runner-selftest.json"

    def enabled(self):
        return self._enabled_file.is_file()

    def setup(self):
        """YELLOW at the door, once: the locked-down run user, the fixed projects folder, and the enabled marker."""
        need = ["setfacl"] + (["systemd-run", "systemctl"] if isinstance(self.backend, SystemdBackend) else [])
        for tool in need:
            if shutil.which(tool, path=_ENV["PATH"]) is None:
                raise JobError("missing_tool_" + tool.replace("-", "_") + "_install_the_acl_or_systemd_package")
        uid, gid = self.ensure_user()
        if self.projects_dir is not None:
            created = self._ask("prepare")["created"]      # made BY the owner (so it is the owner's); refused if a link/foreign/world-writable
        _write_json(self._enabled_file, {"enabled": True, "at": int(self.clock()), "version": self.version})
        info = {"runner_user": self.run_user, "projects_folder": self.projects_dir, "enabled": True}
        if self.projects_dir is not None and created and isinstance(self.backend, SystemdBackend):
            # systemd binds the owner service's writable folder only if it exists when the service STARTS. An upgrade from an older
            # build cannot create the folder first (its worker predates this), so the owner service is restarted once, a little
            # later (never during this approval's own reply).
            code, _ = self.runcmd(["systemd-run", "--quiet", "--collect", "--on-active=20", "--unit", "stynpilot-owner-restart",
                                   "systemctl", "--user", "--machine=%s@.host" % self.owner_name, "restart", "stynpilot-owner.service"], 30)
            info["owner_service_restart_scheduled"] = code == 0
        return info

    def selftest_state(self):
        try:
            data = json.loads(self._selftest_file.read_text())
        except (OSError, ValueError):
            return {"ok": False, "ran": False}
        if type(data) is not dict:
            return {"ok": False, "ran": False}
        return data

    def require_ready(self):
        from .. import root_restore
        if root_restore.held(self.dir):
            raise JobError("root_restore_in_progress")
        if not self.enabled():
            raise JobError("runner_not_set_up")
        if self.gate:
            state = self.selftest_state()
            if state.get("ok") is not True or state.get("version") != self.version:
                raise JobError("sandbox_self_test_required")
            if len(self.pool) > 2:
                try:
                    identities = [list(self.ids(name)) for name in self.pool]
                except KeyError:
                    raise JobError("sandbox_self_test_required") from None
                if not runner_capacity.verified_pool(state, self.pool, identities):
                    raise JobError("sandbox_self_test_required")

    def capacity_status(self):
        """Aggregate machine capacity only; never reveal another client's jobs or paths."""
        with self._lock:
            memory = [info.get("memory_mb", 0) for info in self._info.values()]
            facts = resource_gate.snapshot()
            # Dev66 review: the preview applies exactly the checks a real start applies (side-effect free).
            slots = self._slots()
            reason = (runner_capacity.admission(facts, memory, 2048, slots=slots)
                      if self._resource_admission else None)
            if reason is None and len(memory) >= slots:
                reason = "too_many_jobs_running"
            if reason is None and self._pressure_admission:
                reason = self._pressure_gate.check(facts)
            return {"max_slots": slots, "provisioned_slots": self.max_running, "active_slots": len(memory),
                    "cpu_quota_percent_per_job": 200,
                    "adaptive_cpu_quota_percent_max": 400 if self._resource_admission else 200,
                    "reserved_cpu_quota_percent": sum(info.get("cpu_quota", 200) for info in self._info.values()),
                    "logical_cpus": facts.get("cpus"),
                    "available_memory_mb": (facts["available_bytes"] // (1 << 20)
                                            if "available_bytes" in facts else None),
                    "reserved_job_memory_mb": sum(memory),
                    "disk_start_free_bytes": self.disk_start_free,
                    "disk_kill_free_bytes": self.disk_kill_free,
                    "resource_admission": self._resource_admission,
                    "pressure_admission": self._pressure_admission,
                    # A blocked start is REFUSED with this reason; nothing waits or retries it automatically.
                    "blocked_start_is_refused_not_queued": True,
                    "next_standard_job_blocker": reason}

    def slots(self):
        """Dev54: the owner's live view of the running jobs: who, where, what, since when, reserved and used resources.
        No argv, output or paths beyond the workspace folder name."""
        now = int(self.clock())
        with self._lock:
            rows = self._db.execute("select id,workspace,recipe,client,started,created,run_user from jobs "
                                    "where state='running' and recipe!='selftest' order by created").fetchall()
            info = {job_id: dict(value) for job_id, value in self._info.items()}
        running = []
        for row in rows:
            job = info.get(row["id"], {})
            began = row["started"] or row["created"]
            limits = runner.RECIPES.get(row["recipe"])
            running.append({"job_id": row["id"], "client": row["client"], "path": row["workspace"],
                            "workspace": os.path.basename(row["workspace"]),
                            "recipe": row["recipe"], "started": began, "elapsed_seconds": max(0, now - began),
                            "time_limit_seconds": limits.seconds if limits is not None else None,
                            "run_user": row["run_user"], "memory_mb_reserved": job.get("memory_mb"),
                            "cpu_quota_percent": job.get("cpu_quota"), **_unit_usage(row["id"])})
        return {"running": running, "capacity": self.capacity_status(), "gate_open": self.gate_open()}

    def gate_open(self):
        try:
            self.require_ready()
            return True
        except JobError:
            return False

    def selftest(self):
        from .selftest import run_selftest
        return run_selftest(self)

    def _policy_value(self, key, fallback):
        """Dev67: one runtime-policy value (owner state dir), or the compiled fallback if policy cannot be read."""
        try:
            from .. import resource_plan, runtime_policy
            store = runtime_policy.PolicyStore(Path(self.dir) / "runtime-policy.json")
            return store.effective(key, resource_plan.facts())
        except Exception:                                   # noqa: BLE001 - never weaker than the compiled default
            return fallback

    def _slots(self):
        """Dev67: concurrent job slots = runtime policy runner.max_slots (auto from hardware, inside the owner's
        envelope), never more than the run accounts provisioned at setup (``max_running``)."""
        wanted = self._policy_value("runner.max_slots", self.max_running)
        return max(1, min(self.max_running, wanted)) if type(wanted) is int else self.max_running

    def _admission_slots(self, qualification=False):
        """Only the private, idle-runner confinement test has a two-account slot budget."""
        return min(2, self.max_running) if qualification else self._slots()

    def _pressure_thresholds(self):
        return tuple(self._policy_value(key, None) for key in (
            "pressure.memory_pause_avg10", "pressure.memory_resume_avg10",
            "pressure.io_pause_avg10", "pressure.io_resume_avg10"))

    @staticmethod
    def unit_accounting(unit, *, since):
        from .. import unit_accounting
        # Short: light jobs fall below systemd's reporting threshold and must not hold their result back long.
        return unit_accounting.read(unit, since=since, wait=0.6, interval=0.1)

    def _thermal_guard(self, job_id, stop, *, admitted=200, run=None, temperature=None, interval=5.0):
        """Dev67 live thermal throttle for ONE running job: above the pause temperature its CPU limit drops to one core
        (systemctl set-property --runtime, this unit only); at or below the resume temperature the exact recorded limit
        comes back. It only ever lowers a limit the job already had, and gives up quietly on any doubt."""
        from .. import resource_gate
        run = run or (lambda argv: subprocess.run(argv, capture_output=True, text=True, timeout=5, env=_ENV, check=False))
        temperature = temperature or resource_gate.cpu_temperature
        import math
        unit, original, invocation = "stynpilot-job-%s.service" % job_id, None, None

        def observe():
            shown = run(["systemctl", "show", "--property=CPUQuotaPerSecUSec,InvocationID", unit])
            fields = dict(line.split("=", 1) for line in (shown.stdout or "").splitlines() if "=" in line)
            found = re.fullmatch(r"([0-9]{1,4}(?:\.[0-9]{1,6})?)s", fields.get("CPUQuotaPerSecUSec", "").strip())
            ident = fields.get("InvocationID", "").strip()
            if shown.returncode or not found or not re.fullmatch(r"[0-9a-f]{32}", ident):
                return None, None
            return int(round(float(found.group(1)) * 100)), ident

        while not stop.wait(interval):
            try:
                pause = float(self._policy_value("pressure.temperature_pause_c", 90.0))
                resume = float(self._policy_value("pressure.temperature_resume_c", 80.0))
                if not 40 <= resume < pause <= 105:
                    pause, resume = 90.0, 80.0
                hot = temperature()
                if type(hot) not in (int, float) or not math.isfinite(hot) or not 0 < hot < 150:
                    continue                                  # no finite sensor evidence: change nothing
                if original is None and hot > pause:
                    # Review 6506a3e: lower only the quota this job was ADMITTED with, on this exact unit run.
                    current, ident = observe()
                    if current is None or current != admitted or current <= 100:
                        continue
                    if not run(["systemctl", "set-property", "--runtime", unit, "CPUQuota=100%"]).returncode:
                        original, invocation = admitted, ident
                elif original is not None and hot <= resume:
                    current, ident = observe()
                    if ident != invocation or current != 100:
                        original = invocation = None          # another run or someone else's change: hands off
                        continue
                    if not run(["systemctl", "set-property", "--runtime", unit, "CPUQuota=%d%%" % original]).returncode:
                        original = invocation = None
            except Exception:                                   # noqa: BLE001 - a guard never changes a job's outcome
                continue
        return original

    def _pump(self, job_id, proc, seconds, local=False):
        launched = time.time()
        folder = self.dir / "jobs" / job_id
        folder.mkdir(mode=0o700)
        out = os.open(folder / "out.log", os.O_CREAT | os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        written, truncated = 0, 0
        timed_out = threading.Event()
        timer = threading.Timer(seconds + 10, lambda: (timed_out.set(), self.backend.cancel(job_id, proc)))
        timer.start()
        disk_full = threading.Event()
        stop_watch = threading.Event()

        def watch():
            # A runaway job must not exhaust the host disk (bytes or inodes). Every measurement has a hard deadline, so a slow or
            # failing one counts as "low"; termination is bounded too. Between checks the write-rate cap (IOWriteBandwidthMax)
            # limits how far the disk can fill, and the reserve below the kill line is larger than that growth.
            info = self._info.get(job_id)
            while not stop_watch.wait(self.disk_poll):
                try:
                    low = self._low(self._measure(self._real_of(job_id), local), info["base"])
                except BaseException:                             # ANY failure (incl. a timeout of the helper's own cleanup)
                    low = True                                    # cannot tell in time -> fail closed
                if low:
                    disk_full.set()
                    try:
                        self.backend.cancel(job_id, proc)
                    except BaseException:
                        pass
                    finally:
                        _kill_group(proc)                         # the local client process always dies, whatever happened above
                    return
        threading.Thread(target=watch, daemon=True, name="stynpilot-job-disk").start()
        if isinstance(self.backend, SystemdBackend):
            admitted = (self._info.get(job_id) or {}).get("cpu_quota", 200)
            threading.Thread(target=self._thermal_guard, args=(job_id, stop_watch), kwargs={"admitted": admitted},
                             daemon=True, name="stynpilot-job-thermal").start()
        telemetry, quiesced = None, False
        if isinstance(self.backend, SystemdBackend):
            try:
                telemetry = JobTelemetry(job_id, checkpoint=lambda report: self._performance_checkpoint(job_id, report),
                                         interval=self._policy_value("telemetry.interval_seconds", 5.0))
                telemetry.start()
            except Exception:
                # Performance observations must never change a job's outcome.
                telemetry = None
        try:
            while True:
                chunk = proc.stdout.read1(8192)          # returns what is there now (live output), not after 8 KiB
                if not chunk:
                    break
                room = MAX_OUT - written
                if room > 0:
                    os.write(out, chunk[:room])
                    written += min(len(chunk), room)
                if len(chunk) > max(room, 0):
                    truncated = 1                               # keep draining so the process never blocks on a full pipe
            code = proc.wait()
            if telemetry is not None:
                telemetry.finish()
            # Do not launch repair in parallel with a possibly surviving job.
            quiesced = not isinstance(self.backend, SystemdBackend) or self.backend.stopped(job_id, proc.pid)
            if telemetry is not None:
                # Dev66: systemd's whole-lifetime totals, read only once the unit is confirmed stopped (proc.wait alone
                # is not proof). Bounded; never changes the job's outcome.
                try:
                    if quiesced:
                        accounting = self.unit_accounting("stynpilot-job-%s.service" % job_id, since=launched)
                    else:
                        accounting = {"source": "systemd_unit_resources", "complete": False,
                                      "error": "unit_not_confirmed_stopped"}
                    telemetry.attach_unit_accounting(accounting)
                except Exception:
                    pass
            if quiesced:
                self._repair(job_id, local)
        finally:
            timer.cancel()
            stop_watch.set()
            if telemetry is not None:
                telemetry.finish()
            os.close(out)
            proc.stdout.close()
        with self._lock:
            row = self._db.execute("select state from jobs where id=?", (job_id,)).fetchone()
            state = row["state"]
            if state == "running":
                state = "done" if code == 0 else ("disk_limit" if disk_full.is_set() else ("timeout" if timed_out.is_set() else "failed"))
            final_report = None
            if telemetry is not None:
                try:
                    final_report = json.dumps(telemetry.report(), allow_nan=False)
                except Exception:
                    # Preserve a prior partial checkpoint if serialization fails.
                    pass
            self._db.execute("update jobs set state=?, exit_code=?, ended=?, truncated=?, "
                             "performance_json=coalesce(?,performance_json) where id=?",
                             (state, code, int(self.clock()), truncated, final_report, job_id))
            self._live.pop(job_id, None)
            self._user_of.pop(job_id, None)
            self._info.pop(job_id, None)
        if quiesced:
            self._release(job_id)                         # only once the unit is proven stopped

    def _reserve(self, job_id, limits, need_enrolled):
        """Dev67: count a confined job in the installer's ONE cross-family ledger (runner, lab guests, ...), so
        independent admissions cannot overcommit the machine together."""
        if not (need_enrolled and self._pressure_admission):
            return
        from .. import resource_plan
        cpus = max(1, -(-int(limits.get("cpu_quota", 200)) // 100))
        try:
            resource_plan.ledger_for(Path(self.dir) / "runtime-policy.json").reserve(
                "runner", job_id, cpus=cpus, memory_mb=int(limits["memory_mb"]))
        except resource_plan.LedgerError as error:
            raise JobError(error.code) from None

    def _release(self, job_id):
        from .. import resource_plan
        resource_plan.ledger_for(Path(self.dir) / "runtime-policy.json").release("runner", job_id)

    def _repair(self, job_id, local):
        """Files the sandbox account created with mode 0600 get an ACL mask of 0, which switches the owner's access off. Only the
        account that owns them can change that, so it repairs its OWN files, inside the same sandbox (protected paths still hidden),
        with stynpilot.acl_repair: no links, nothing it does not own, no protected names, and no ACL entries other than the owner's
        and the sandbox accounts' (it starts from ``setfacl -b``), so nothing is unmasked or widened."""
        row = self._db.execute("select workspace from jobs where id=?", (job_id,)).fetchone()
        user, info = self._user_of.get(job_id), self._info.get(job_id)
        if row is None or user is None or info is None or not os.path.isabs(row["workspace"]):
            return
        code = ("import sys; sys.path.insert(0, %r); from stynpilot import acl_repair; acl_repair.main()" % LIB)
        argv = [self.python, "-I", "-c", code, json.dumps({"owner": self.owner_name, "users": list(self.pool)})]
        try:
            repair_id = secrets.token_hex(16)
            if isinstance(self.backend, SystemdBackend):
                self._db.execute("update jobs set repair_id=? where id=?", (repair_id, job_id))
            proc = self.backend.start(repair_id, argv, row["workspace"],
                                      {"seconds": 60, "memory_mb": 128, "tasks": 16, "writes": True}, user, masked=info["masked"],
                                      io_devices=info["base"]["devices"])
            proc.stdout.read()
            proc.wait()
        except (OSError, JobError, runner.RunnerError):
            pass

    def _real_of(self, job_id):
        row = self._db.execute("select workspace from jobs where id=?", (job_id,)).fetchone()
        if row is None:
            raise JobError("unknown_job")
        return row["workspace"]

    def cancel(self, job_id):
        with self._lock:
            live = self._live.get(job_id)
            if live is None:
                raise JobError("not_running")
            self._db.execute("update jobs set state='cancelled' where id=? and state='running'", (job_id,))
        self.backend.cancel(job_id, live[1])
        return {"job_id": job_id, "cancelled": True}

    def wait(self, job_id, timeout=60):
        live = self._live.get(job_id)
        if live:
            live[0].join(timeout)
        return self.status(job_id)

    def _performance_checkpoint(self, job_id, report):
        # A separate connection avoids sharing the runner's connection across
        # sampler threads. A late checkpoint cannot overwrite a terminal row.
        db = sqlite3.connect(self.dir / "jobs.sqlite3", timeout=0.1)
        try:
            with db:
                db.execute("update jobs set performance_json=? where id=? and state='running'",
                           (json.dumps(report, allow_nan=False), job_id))
        finally:
            db.close()

    def status(self, job_id):
        row = self._db.execute("select * from jobs where id=?", (job_id,)).fetchone() if _is_id(job_id) else None
        if row is None:
            raise JobError("unknown_job")
        d = dict(row)
        d["argv"] = json.loads(d["argv"])
        raw_performance = d.pop("performance_json", None)
        try:
            d["performance"] = json.loads(raw_performance) if raw_performance else None
        except (TypeError, ValueError):
            d["performance"] = None
        d["stopped"] = d["state"] != "running" and self.stopped(job_id)
        return d

    def output(self, job_id, offset=0, limit=32768):
        self.status(job_id)
        if type(offset) is not int or type(limit) is not int or offset < 0 or not 0 < limit <= 65536:
            raise JobError("bad_window")
        path = self.dir / "jobs" / job_id / "out.log"
        try:
            raw = path.read_bytes()[:MAX_OUT]
        except OSError:
            raw = b""
        clean, found = redact.redact(raw.decode("utf-8", "replace"), job_paths=True)          # the WHOLE text is cleaned before any slicing
        window = clean[offset:offset + limit]
        return {"text": window, "offset": offset, "next_offset": offset + len(window), "total": len(clean),
                "redactions": found, "note": safefs.UNTRUSTED}

    def recent(self, limit=20, workspace=None):
        limit = max(1, min(int(limit), 50))
        if workspace is None:
            rows = self._db.execute("select id,workspace,recipe,state,created,started,ended,exit_code,truncated from jobs "
                                    "where recipe!='selftest' and state!='abandoned' order by created desc limit ?", (limit,)).fetchall()
        else:
            rows = self._db.execute("select id,workspace,recipe,state,created,started,ended,exit_code,truncated from jobs "
                                    "where recipe!='selftest' and workspace=? order by created desc limit ?", (workspace, limit)).fetchall()
        return [dict(r) for r in rows]

    def coding_state(self, job_id):
        """Dev43 review: the stop state of ONE coding job (or settled id), for the owner-side coordinator, needing no
        client privilege and revealing nothing else (no workspace, argv or output)."""
        row = self._db.execute("select recipe,state from jobs where id=?", (job_id,)).fetchone() \
            if type(job_id) is str and re.fullmatch(r"[0-9a-f]{32}", job_id) else None
        if row is None or row["recipe"] not in self.EXCLUSIVE:
            raise JobError("unknown_job")
        return {"job_id": job_id, "state": row["state"], "stopped": row["state"] != "running" and self.stopped(job_id)}

    def settle(self, job_id):
        """Dev43 review: durable, restricted cancellation of ONE exact coding job id, valid after installer restarts and
        whatever happened to the client that started it (no client privilege is used or restored). If the id was
        never started it is recorded as settled ('abandoned'), so a delayed start with it can never run. Otherwise
        the job is cancelled; a job left by an earlier installer has its exact unit killed and stopped. Returns
        whether it is PROVEN stopped now; call again until it is."""
        if type(job_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", job_id):
            raise JobError("job_id_invalid")
        with self._ws_lock:
            with self._lock:
                row = self._db.execute("select recipe,state from jobs where id=?", (job_id,)).fetchone()
                if row is None:
                    self._db.execute("insert into jobs(id,workspace,recipe,argv,state,created,ended,quiesced) "
                                     "values(?,'',?,'[]','abandoned',?,?,1)",
                                     (job_id, self.EXCLUSIVE[0], int(self.clock()), int(self.clock())))
                    return {"job_id": job_id, "state": "abandoned", "stopped": True}
                if row["recipe"] not in self.EXCLUSIVE:
                    raise JobError("job_not_settleable")
                live = self._live.get(job_id)
                if live is not None:
                    self._db.execute("update jobs set state='cancelled' where id=? and state='running'", (job_id,))
            if live is not None:
                self.backend.cancel(job_id, live[1])
            elif not self.stopped(job_id):
                stop = getattr(self.backend, "stop_unit", None)
                if stop is not None:
                    stop(job_id, self._pids.get(job_id))
                if row["state"] == "running":
                    self._db.execute("update jobs set state='lost', ended=? where id=? and state='running'",
                                     (int(self.clock()), job_id))
        state = self._db.execute("select state from jobs where id=?", (job_id,)).fetchone()["state"]
        return {"job_id": job_id, "state": state, "stopped": self.stopped(job_id)}

    def reconcile(self):
        """After restart, stop both the original and any recorded repair unit."""
        lost = 0
        with self._ws_lock:
            rows = self._db.execute("select id,state,repair_id from jobs where quiesced is not 1").fetchall()
            for row in rows:
                ident = row["id"]
                with self._lock:
                    if ident in self._live:
                        continue
                if isinstance(self.backend, SystemdBackend) and not self.stopped(ident):
                    self.backend.stop_unit(ident)
                    if row["repair_id"] is not None:
                        self.backend.stop_unit(row["repair_id"])
                if row["state"] == "running":
                    self._db.execute("update jobs set state='lost', ended=? where id=?", (int(self.clock()), ident))
                    lost += 1
                self.stopped(ident)  # uncertainty retains the durable reservation
        return lost

    def _prune(self):
        # Rows not PROVEN stopped, and settled ids (tombstones), are never pruned: they carry protection.
        old = self._db.execute("select id from jobs where state!='running' and state!='abandoned' and quiesced is 1 "
                               "order by created desc limit -1 offset ?", (MAX_JOBS_KEPT,)).fetchall()
        for row in old:
            folder = self.dir / "jobs" / row["id"]
            try:
                (folder / "out.log").unlink()
                folder.rmdir()
            except OSError:
                pass
            self._db.execute("delete from jobs where id=?", (row["id"],))


def _write_json(path, data):
    tmp = Path(str(path) + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(json.dumps(data, sort_keys=True))
    os.replace(tmp, path)


def _is_id(value):
    return type(value) is str and len(value) == 32 and all(c in "0123456789abcdef" for c in value)
