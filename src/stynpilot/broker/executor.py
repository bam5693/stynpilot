"""The installer (runs as root): executes ONLY an owner-approved, unchanged, exact plan.

Install, stopping at the first failure:
1. **Same plan, right software.** Re-hash the payload (the request ID the owner decided on),
   re-validate it against the owner and device this installer was enrolled for, and take
   the software name from inside the hashed plan, checked against the catalog. The
   caller's opinion is never used.
2. **The owner approved it.** A root-issued, single-use challenge for (approve, request,
   plan) must exist, and the Auth0-signed proof must carry its nonce (see proof.py).
   Challenge and proof are consumed before anything changes: one attempt per approval.
3. **Trusted source.** No apt source may switch off signature checks, and every planned
   version must come from a signed source whose Release says Origin/Label Ubuntu.
4. **Exact transaction.** Download exactly the planned .deb files into a root-only folder,
   then simulate with ``--no-download``. apt must install exactly the planned set at the
   planned versions and remove nothing. The install itself runs ``--no-download`` from
   that folder, so the archive changing in between can't add anything.
5. **Real backup.** For every planned package that is already installed (an upgrade), its
   current .deb is saved and its settings files are copied, together with the auto/manual
   marks. Each saved file is hashed and read back. If an upgraded package's current
   version can't be saved, the install stops (fail closed).
6. **Install, then prove nothing else changed.** The full dpkg state before and after
   must differ in exactly the planned packages and versions. Otherwise it restores
   automatically and reports failure.

Rollback (separately approved, same challenge rules):
- The ledger entry must exist for this owner, device and software, not be rolled back,
  and have a verified backup. The backup files are re-hashed.
- Every affected package must still be at the version the install left. Otherwise it
  refuses ("changed_since_install").
- Simulate removing the added packages: apt must remove exactly those and nothing else.
  If something installed later depends on them, it refuses. The downgrades are simulated
  from the saved .deb files with no download and no removals.
- Then it executes, restores the settings files and marks, and verifies the final state
  against the backup.
Containers are refused until their own reviewed executor exists.
"""
from __future__ import annotations

import hashlib
import logging
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import sys
import sqlite3
import threading
import time
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import catalog, dev_lab_policy, impact, managed_activity, root_restore, statelock
from ..ledger import InstallLedger, LedgerError
from ..plan import PlanError, validate_plan
from ..requests import request_id as payload_hash
from .. import backup, release, vault
from . import apt
from .. import runner as runner_policy
from .jobs import JobError
from . import archive_jobs, automation_policy, batch, gitlab_service, lab, repository_auth, service_profiles
from .selftest import clean_diagnostics
from .passkeys import PasskeyError
from .release_authority import AuthorityError, _write_private
from .. import webauthn
from .proof import ProofDenied, decision_nonce, render_summary, repository_credential_nonce, summary_hash
from .upgrade import UpgradeRefused, Upgrader
from ..repo_git import PEER_RECIPES

PUBLISH = "deckplay_publish"
CONTAIN, UNCONTAIN = "local_ai_contain", "local_ai_contain_rollback"
APT_RECOVERY = "apt_recovery"
OWNER_STOP = "owner_stop"            # Dev62.1: the owner stops a stalled release or a release build from the phone
_CONTAIN_NAME = "stynpilot-local-ollama"
_PUBLISH_KEYS = frozenset({"client", "checkout_request", "plan", "plan_sha256", "branch", "work_commit", "work_tree",
                           "expected_remote", "anchor_ref", "destination"})
_PUBLISH_BRANCH = re.compile(r"(?:work|test)/stynpilot-[a-z0-9][a-z0-9_-]{0,47}\Z")
_OID = re.compile(r"[0-9a-f]{40}\Z")

ReleaseErrorTypes = (release.ReleaseError,)

CHALLENGE_LIFETIME = 600
BACKUP_SCOPE = "packages_and_dpkg_tracked_settings_only"
LIMITS = ("This is a bounded package rollback, not a system snapshot. It restores the packages this install "
          "added or upgraded, their dpkg-tracked settings files and their auto/manual marks. It does not restore "
          "application data, untracked files, service state, changes made by package scripts outside those files, "
          "or other packages changed while it ran.")


def _best_effort(function, *args):
    """Diagnostic journaling must never change an enforcement outcome."""
    try:
        function(*args)
    except (OSError, ValueError, managed_activity.ActivityError):
        logging.getLogger("stynpilot.installer").warning("diagnostic record not written: %s", function.__name__)


# Dev67: runtime policy calls (see runtime_policy / resource_plan). Reads and previews change nothing; apply, reset and
# rollback are GREEN only inside the owner-approved envelope (all or nothing); widening the envelope is never one of them.
POLICY_CALLS = {"policy_describe": ("client", "category"), "policy_history": ("client", "limit"),
                "policy_ledger": ("client",), "policy_inventory": ("client",),
                "policy_preview": ("client", "changes"),
                "policy_apply": ("client", "changes", "expected_version", "reason"),
                "policy_reset": ("client", "keys", "expected_version", "reason"),
                "policy_rollback": ("client", "to_version", "expected_version", "reason")}

# Review 18c5208: every local AI booking decision (startup reconciliation, admission, failure settlement) is serialized.
_LOCAL_AI_LOCK = threading.RLock()

# Dev67 workspace pool: status is a read; claim/release/checkpoint are GREEN for project members (never widen access).
POOL_CALLS = {"pool_status": ("client",), "pool_claim": ("client", "workspace_name"),
              "pool_release": ("client", "workspace_name"),
              "pool_checkpoint": ("client", "workspace_name", "head", "dirty")}


class ExecutionDenied(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Runs:
    """Root-only: issued challenges, used proofs, decisions and every run's outcome."""

    def __init__(self, path, clock=time.time):
        self.path, self.clock, self._lock = str(path), clock, threading.Lock()
        with self._tx() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS runs (
                request_id TEXT PRIMARY KEY, proof TEXT UNIQUE NOT NULL, kind TEXT NOT NULL,
                state TEXT NOT NULL, result TEXT, started REAL NOT NULL, finished REAL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS batch_steps (
                manifest TEXT NOT NULL, step INTEGER NOT NULL, batch TEXT NOT NULL, state TEXT NOT NULL,
                result TEXT, started REAL NOT NULL, finished REAL, PRIMARY KEY (manifest, step))""")
            db.execute("""CREATE TABLE IF NOT EXISTS challenges (
                challenge TEXT PRIMARY KEY, request_id TEXT NOT NULL, decision TEXT NOT NULL,
                expires REAL NOT NULL, used REAL)""")
            db.execute("CREATE TABLE IF NOT EXISTS package_reviews (challenge TEXT PRIMARY KEY, files TEXT NOT NULL)")
            automation_policy.bootstrap(db)

    @contextmanager
    def _tx(self):
        with self._lock:
            db = sqlite3.connect(self.path, isolation_level=None, timeout=10)
            db.row_factory = sqlite3.Row
            try:
                db.execute("BEGIN IMMEDIATE")
                try:
                    yield db
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
                db.execute("COMMIT")
            finally:
                db.close()

    def issue(self, request_id, decision, *, files=None):
        challenge = secrets.token_hex(32)
        with self._tx() as db:
            if db.execute("SELECT 1 FROM runs WHERE request_id=?", (request_id,)).fetchone():
                raise ExecutionDenied("already_decided_or_used")
            db.execute("INSERT INTO challenges VALUES (?,?,?,?,NULL)",
                       (challenge, request_id, decision, self.clock() + CHALLENGE_LIFETIME))
            if files is not None:
                db.execute("DELETE FROM package_reviews WHERE challenge IN (SELECT challenge FROM challenges WHERE expires<=?)",
                           (self.clock(),))
                db.execute("INSERT INTO package_reviews VALUES (?,?)", (challenge, json.dumps(files, sort_keys=True)))
        return challenge

    def package_review(self, challenge):
        with self._tx() as db:
            row = db.execute("SELECT files FROM package_reviews WHERE challenge=?", (challenge,)).fetchone()
            if row is None:
                raise ExecutionDenied("package_review_expired_reopen_request")
            return json.loads(row[0])

    def consume(self, *, challenge, request_id, decision, proof, kind, restore_payload=None, initial_result=None):
        """Atomically: the challenge is ours, fresh, unused and matches; record the run. Else refuse."""
        try:
            with self._tx() as db:
                row = db.execute("SELECT * FROM challenges WHERE challenge=?",
                                 (challenge if type(challenge) is str else "",)).fetchone()
                if row is None or row["request_id"] != request_id or row["decision"] != decision:
                    raise ExecutionDenied("challenge_unknown")
                if row["used"] is not None:
                    raise ExecutionDenied("already_used")
                if row["expires"] <= self.clock():
                    raise ExecutionDenied("challenge_expired")
                db.execute("UPDATE challenges SET used=? WHERE challenge=?", (self.clock(), challenge))
                state = "denied" if decision == "deny" else "running"
                if restore_payload is not None:
                    state = "restore_queued"
                record = restore_payload if restore_payload is not None else initial_result
                db.execute("INSERT INTO runs (request_id,proof,kind,state,started,result) VALUES (?,?,?,?,?,?)",
                           (request_id, proof, kind, state, self.clock(), json.dumps(record) if record is not None else None))
        except sqlite3.IntegrityError:
            raise ExecutionDenied("already_used") from None

    def peek(self, *, challenge, request_id, decision):
        """The same checks ``consume`` makes, without using the challenge (lets a bad passkey try again)."""
        with self._tx() as db:
            row = db.execute("SELECT * FROM challenges WHERE challenge=?", (challenge if type(challenge) is str else "",)).fetchone()
            if row is None or row["request_id"] != request_id or row["decision"] != decision:
                raise ExecutionDenied("challenge_unknown")
            if row["used"] is not None:
                raise ExecutionDenied("already_used")
            if row["expires"] <= self.clock():
                raise ExecutionDenied("challenge_expired")

    def finish(self, request_id, state, result):
        with self._tx() as db:
            db.execute("UPDATE runs SET state=?, result=?, finished=? WHERE request_id=?",
                       (state, json.dumps(result, sort_keys=True), self.clock(), request_id))

    def checkpoint_running(self, request_id, result):
        with self._tx() as db:
            updated = db.execute("UPDATE runs SET result=? WHERE request_id=? AND state='running'",
                                 (json.dumps(result, sort_keys=True), request_id))
            if updated.rowcount != 1:
                raise ExecutionDenied("package_transaction_record_missing")

    def unsettled_rotations(self):
        """Installer-side key rotations recorded as interrupted ('in_progress'), to be settled with their real outcome."""
        with self._tx() as db:
            rows = db.execute("SELECT request_id, result FROM runs WHERE state='failed' AND result LIKE '%\"rotation\": \"in_progress\"%'")
            out = []
            for row in rows:
                try:
                    result = json.loads(row["result"])
                except ValueError:
                    continue
                if result.get("action") == "rotate_key" and result.get("side") == "root" and result.get("rotation") == "in_progress":
                    out.append(row["request_id"])
            return out

    def batch_step(self, manifest, step):
        with self._tx() as db:
            row = db.execute("SELECT state, result FROM batch_steps WHERE manifest=? AND step=?", (manifest, step)).fetchone()
        return {"state": "not_started"} if row is None else {"state": row["state"],
                                                             "result": json.loads(row["result"]) if row["result"] else None}

    def batch_unfinished(self, manifest):
        """True if an earlier approval of this manifest started a step but never recorded its own result."""
        with self._tx() as db:
            for (batch,) in db.execute("SELECT DISTINCT batch FROM batch_steps WHERE manifest=?", (manifest,)):
                row = db.execute("SELECT state FROM runs WHERE request_id=?", (batch,)).fetchone()
                if row is None or row["state"] == "running":
                    return True
        return False

    def batch_step_start(self, manifest, step, batch):
        """Record that a step is about to run (so a crash leaves it 'running', i.e. outcome unknown)."""
        with self._tx() as db:
            row = db.execute("SELECT state FROM batch_steps WHERE manifest=? AND step=?", (manifest, step)).fetchone()
            if row is not None and row["state"] != "failed":       # only a PROVEN no-effect failure may run again
                raise ExecutionDenied("batch_step_not_rerunnable")
            db.execute("INSERT OR REPLACE INTO batch_steps (manifest,step,batch,state,started) VALUES (?,?,?,?,?)",
                       (manifest, step, batch, "running", self.clock()))

    def batch_step_finish(self, manifest, step, state, result):
        with self._tx() as db:
            db.execute("UPDATE batch_steps SET state=?, result=?, finished=? WHERE manifest=? AND step=?",
                       (state, json.dumps(result, sort_keys=True), self.clock(), manifest, step))

    def running_operations(self):
        with self._tx() as db:
            return db.execute("SELECT request_id, kind FROM runs WHERE state='running'").fetchall()

    def running(self):
        return [row["request_id"] for row in self.running_operations()]

    def status(self, request_id):
        with self._tx() as db:
            row = db.execute("SELECT state, result FROM runs WHERE request_id=?", (request_id,)).fetchone()
        if row is None:
            return {"state": "not_started"}
        return {"state": row["state"], "result": json.loads(row["result"]) if row["result"] else None}


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _screen_digest(target):
    import hashlib
    return hashlib.sha256(("stynpilot-screen-v1:" + target).encode()).hexdigest()


def _safe_install_digest(target):
    """The fixed meaning of the one safe-installs target (changing the meaning changes the digest)."""
    if target != "strict-snaps":
        raise service_profiles.ProfileError("safe_install_profile_invalid")
    return hashlib.sha256(b"stynpilot safe installs v1: strictly confined Snaps from the Snap Store, installed "
                          b"without --classic/--devmode").hexdigest()


def _read_plain(path, limit):
    """A regular file read without following a final symlink, size-limited (Dev46 compose pins)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise OSError("too large")
    return data



# Dev57: set while _self_grant applies a payload, so that change is not mistaken for an owner decision.
_SELF_GRANTING = threading.local()

class Executor:
    def __init__(self, *, state_dir, owner, device, verifier, run=apt.real_run, require_root=True,
                 sources_root="/etc/apt", file_root="/", owner_uid=None, release_keys=None, fetch_release=None,
                 launch_worker=None, upgrade_options=None, jobs=None, passkeys=None,
                 allow_remote_activation=False, authority=None, sleep=time.sleep, root_vault=None, lab_jobs=None):
        self.dir = Path(state_dir)
        self.vault = None                                      # the root backup vault (dev22), set by the installer at start
        if require_root and not apt.is_root():
            raise ExecutionDenied("installer_must_run_as_root")
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        info = os.lstat(self.dir)
        if self.dir.is_symlink() or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ExecutionDenied("installer_state_not_private")
        try:
            self._alive = statelock.hold_alive(self.dir)        # a restore of these records is refused while we live
        except statelock.Busy:
            raise ExecutionDenied("installer_records_are_being_restored") from None
        self.restore_available = lambda: False
        self.owner, self.device, self.verifier, self.run = owner, device, verifier, run
        self.sources_root, self.file_root = sources_root, Path(file_root)
        self.runs = Runs(self.dir / "runs.sqlite3")
        from .software_profiles import Profiles
        self.software_profiles = Profiles(self.runs)
        from .software_artifacts import Library
        self.software_artifacts = Library(self.runs, Path("/var/lib/stynpilot-software")
                                          if self.dir == Path("/var/lib/stynpilot-installer") else self.dir / "software")
        with self.runs._tx() as db:
            queued = db.execute("SELECT request_id,result FROM runs WHERE kind=? AND state='restore_queued'",
                                (root_restore.KIND,)).fetchall()
        for rid, raw in queued:
            root_restore.wake(self.dir, rid, json.loads(raw))
        self.ledger = InstallLedger(self.dir / "installs.sqlite3")
        for sub in ("snapshots", "downloads", "attention", "attention-resolved"):
            (self.dir / sub).mkdir(exist_ok=True, mode=0o700)
        self.owner_uid = owner_uid
        self.services = service_profiles.Services(self.runs, owner_uid)
        from . import system_service_profiles
        self.system_services = system_service_profiles.SystemServices(self.runs, self.dir)
        from . import scoped_grants
        from .. import desktop_session
        self.desktop = scoped_grants.GrantBook(self.runs, "desktop", action="desktop_app_profile",
                                               name="desktop-applications", target=desktop_session.APP_ID,
                                               operations=("launch", "close"))
        from .. import hardware_controls
        self.hardware = scoped_grants.GrantBook(self.runs, "hardware", action="hardware_profile",
                                                name="hardware-controls", target=hardware_controls.CONTROL,
                                                operations=("set",), max_targets=len(hardware_controls.CONTROLS))
        from .. import flatpak_apps
        self.flatpak = scoped_grants.GrantBook(self.runs, "flatpak", action="flatpak_profile", name="flatpak-apps",
                                               target=flatpak_apps.APP, operations=flatpak_apps.OPERATIONS,
                                               max_targets=24)
        from .. import adapters
        self.adapters = scoped_grants.GrantBook(self.runs, "adapter", action="adapter_profile",
                                                name="command-adapters", target=adapters.NAME, operations=("run",),
                                                max_targets=8, extra_grant_keys=("definitions",))
        # Dev46: grant books whose targets carry no file to pin (fixed digest of the target's meaning).
        from .. import containers
        self.containers = scoped_grants.GrantBook(self.runs, "container", action="container_profile",
                                                  name="container-projects", target=containers.TARGET,
                                                  operations=containers.OPERATIONS, max_targets=8)
        from .. import vms
        self.vms = scoped_grants.GrantBook(self.runs, "vm", action="vm_profile", name="virtual-machines",
                                           target=vms.DOMAIN, operations=vms.OPERATIONS)
        from .. import wake_on_lan
        from . import fan_control
        self.wol = scoped_grants.GrantBook(self.runs, "wol", action="wol_profile", name="wake-on-lan",
                                           target=wake_on_lan.TARGET, operations=wake_on_lan.OPERATIONS)
        self.fans = scoped_grants.GrantBook(self.runs, "fan", action="fan_profile", name="fan-control",
                                            target=fan_control.CHANNEL, operations=("set",), max_targets=16)
        from .. import toolchains
        self.toolchains = scoped_grants.GrantBook(self.runs, "toolchain", action="toolchain_profile",
                                                  name="dependency-projects", target=toolchains.TARGET,
                                                  operations=("fetch",), max_targets=16)
        self.screen = scoped_grants.GrantBook(self.runs, "screen", action="screen_profile", name="screen-control",
                                              target=re.compile(r"(?:view|input)\Z"), operations=("session",),
                                              max_targets=2)
        # Dev46 M15: the owner's one-time "safe installs" permission (only strictly confined Snaps qualify).
        self.safe_installs = scoped_grants.GrantBook(self.runs, "safe_install", action="safe_install_profile",
                                                     name="safe-installs", target=re.compile(r"strict-snaps\Z"),
                                                     operations=("install",), max_targets=1)
        self._fixed_books = {"flatpak_profile": (self.flatpak, flatpak_apps.digest), "vm_profile": (self.vms, vms.digest),
                             "safe_install_profile": (self.safe_installs, _safe_install_digest),
                             "screen_profile": (self.screen, _screen_digest),
                             "toolchain_profile": (self.toolchains, toolchains.digest),
                             "wol_profile": (self.wol, wake_on_lan.digest), "fan_profile": (self.fans, fan_control.digest),
                             "container_profile": (self.containers, self._container_digest)}
        self.npm_plans = None                      # Dev43 dependency plans (created on first use)
        self.inference_settlement_fence = None
        self.upgrader = Upgrader(self, keys=release_keys, fetch=fetch_release, launch=launch_worker,
                                 options=upgrade_options)
        self.jobs = jobs
        if os.geteuid() == 0 and getattr(self, "owner_uid", None) is not None:
            # Review 18c5208: before the shared ledger admits anything after a restart, a surviving local AI service
            # is found and booked (whatever its approval or pause state), or admission stays closed.
            from .. import resource_plan
            resource_plan.ledger_for(self.dir / "runtime-policy.json").set_probe(self._reconcile_local_ai)
        from . import private_floor
        self._install_private_floor = private_floor.install
        self._private_floor_ready = private_floor.ready
        # Activating a passkey through the owner-side service is OFF unless explicitly allowed: by default the owner confirms a new
        # passkey at the computer's console (passkey_console.py), which does not depend on that service.
        self.allow_remote_activation = allow_remote_activation
        self.passkeys = passkeys                  # PasskeyStore or None (passkeys not configured)
        self.authority = authority                # release_authority.Authority or None (release publishing not configured)
        self.lab = lab_jobs
        self.repositories = None
        self.archive_jobs = None
        self._sleep = sleep
        self._builds = {}
        self._build_lock = threading.Lock()
        if jobs is not None:
            jobs.reconcile()
        # A run still marked "running" means the installer died mid-change. We can't know what state
        # the machine is in, so record that durably and refuse new installs until the owner looks.
        # An UPGRADE run is different: its worker runs on its own and outlives this installer's restart, so it is
        # settled from its job folder (or left running while its worker is alive), never blamed on this restart.
        for rid, kind in self.runs.running_operations():
            if kind == APT_RECOVERY:
                self._reconcile_apt_recovery(rid)
                continue
            if self.upgrader.is_job(rid):
                self._settle(rid)
                continue
            if self._release_pending(rid):
                continue                      # a spent release approval waiting to be resumed: not damage, never "attention"
            if root_vault is not None and self._recover_root_rotation(root_vault, rid, kind):
                continue
            rollback_id = (self.runs.status(rid).get("result") or {}).get("rollback_id")
            if not os.path.lexists(self.dir / "attention" / ("%s.json" % rid)):
                self._attention(rid, rollback_id, "interrupted_by_restart_or_crash", None)
            self.runs.finish(rid, "needs_owner_intervention", {"ok": False, "stopped": "interrupted_by_restart_or_crash",
                                                               "needs_owner_intervention": True,
                                                               **({"rollback_id": rollback_id} if rollback_id else {})})

        if root_vault is not None:
            self.attach_vault(root_vault)

    def _recover_root_rotation(self, root_vault, rid, kind):
        """Classify the spent approval before generic crash recovery and before starting the scheduler."""
        operation, _, mode = kind.rpartition(".")
        if operation != "backup.rotate_key.root" or mode not in vault.ROTATION_MODES or root_vault.side != "root":
            return False
        result = {"action": "rotate_key", "side": "root", "mode": mode}
        try:
            journal = root_vault._journal()
            if journal is None:
                if root_vault.rotation_outcome(rid) != "completed":
                    return False       # includes death before journal creation: never start again from approval alone
                self.runs.finish(rid, "done", dict(result, ok=True, rotation="completed", finished_later=True))
                return True
            if journal["request_id"] != rid or journal["mode"] != mode or journal["state"] == "awaiting_authorization":
                return False
            progress = root_vault.rotation_progress()
        except (vault.VaultError, OSError, ValueError, TypeError):
            return False
        self.runs.finish(rid, "failed", dict(result, ok=False, rotation="in_progress", progress=progress,
                                             stopped="interrupted_by_restart_or_crash"))
        return True

    def status(self, request_id):
        """What the installer's own durable record says about this request (reconciliation source)."""
        record = self.runs.status(request_id)
        if record["state"] == "restore_queued":
            return {"state": "running", "result": {"pending": True, "action": "restore_root", "side": "root"}}
        if record["state"] == "running" and self.upgrader.is_job(request_id):
            self._settle(request_id)
            record = self.runs.status(request_id)
        tx = self._tx_load(request_id) if re.fullmatch(r"[0-9a-f]{64}", request_id or "") else None
        if tx:
            record = dict(record, release={"state": tx["state"], "approval_spent": tx["state"] != "authorized",
                                           "resumable": self._tx_resumable(tx) and record["state"] == "running"})
        return record

    def _settle_upgrades(self):
        for rid in self.runs.running():
            if self.upgrader.is_job(rid):
                self._settle(rid)

    def needs_attention(self):
        """Durable records of runs that may have left the machine changed. New installs are refused while any exist.
        A record about a failed UPGRADE is first re-checked against the real machine (at most every 30 s): if the
        failure is provably over, it is moved (never deleted) to ``attention-resolved`` with the proof attached."""
        self._resolve_stale_attention()
        return sorted(p.name for p in (self.dir / "attention").glob("*.json"))

    RESOLVE_EVERY = 30

    @staticmethod
    def _log(line):
        """One audit line to the installer's journal (visible through the read-only logs tool). Names and counts only."""
        try:
            print("stynpilot-installer: " + line, file=sys.stderr, flush=True)
        except OSError:
            pass

    def _resolve_stale_attention(self):
        if not any((self.dir / "attention").glob("*.json")):
            return
        now = time.monotonic()
        if now - getattr(self, "_resolve_at", -1e9) < self.RESOLVE_EVERY:
            return
        self._resolve_at = now
        for path in sorted((self.dir / "attention").glob("*.json")):
            try:
                record = json.loads(path.read_text())
                rid = record["request_id"]
                if path.is_symlink() or path.name != "%s.json" % rid or not self.upgrader.is_job(rid):
                    continue
                if record.get("reason") not in self.upgrader.RESOLVABLE:
                    continue
                ok, checks = self.upgrader.verify_recovered(rid)
                if not ok:
                    self._log("attention_kept request=%s failed_checks=%s" % (
                        rid[:12], ",".join(sorted(k for k, v in checks.items() if v is not True)) or "none"))
                    continue
                record["resolution"] = {"resolved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                        "by": "installer_verification", "checks": checks,
                                        "installed_version": self.upgrader.installed_version()}
                target = self.dir / "attention-resolved" / path.name
                fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
                try:
                    os.write(fd, json.dumps(record, sort_keys=True).encode())
                    os.fsync(fd)
                finally:
                    os.close(fd)
                path.unlink()                    # only after the audit copy is safely on disk
                self._log("attention_released request=%s reason=%s installed=%s checks=%s" % (
                    rid[:12], record.get("reason"), record["resolution"]["installed_version"], ",".join(sorted(checks))))
            except (OSError, ValueError, KeyError, TypeError, UpgradeRefused):
                continue                         # anything unclear: the record stays and the owner is still asked

    def _attention(self, rid, rollback_id, reason, detail):
        record = {"request_id": rid, "rollback_id": rollback_id, "reason": reason, "detail": detail,
                  "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "what_to_do": "Owner: check the package state before any further install; clear this record "
                                "only after checking."}
        path = self.dir / "attention" / ("%s.json" % rid)
        fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, json.dumps(record, sort_keys=True).encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    # -- decisions ----------------------------------------------------------------------------
    def challenge_pair(self, payload, *, cancelled=None):
        """Issue two distinct decision nonces from one exact root-inspected install plan."""
        if type(payload) is not dict or payload.get("kind", "install") != "install":
            raise ExecutionDenied("invalid_request")
        review = {}
        approve = self.challenge(payload, "approve", _pair_review=review, _preview_cancelled=cancelled)
        deny = self.challenge(payload, "deny", _pair_review=review, _preview_cancelled=cancelled)
        if cancelled is not None and cancelled():
            raise ExecutionDenied("install_preview_cancelled")
        return {"approve": approve, "deny": deny}

    def challenge(self, payload, decision, *, _pair_review=None, _preview_cancelled=None):
        """Start the owner's decision: a root challenge plus the root-rendered summary to show."""
        if decision not in ("approve", "deny"):
            raise ExecutionDenied("invalid_decision")
        if _preview_cancelled is not None and _preview_cancelled():
            raise ExecutionDenied("install_preview_cancelled")
        self._check_payload(payload)
        rid, _ = payload_hash(payload)
        if payload.get("kind") == "upgrade":
            try:
                summary = self.upgrader.summary(payload)
            except UpgradeRefused as refused:
                raise ExecutionDenied(refused.code) from None
            challenge = self.runs.issue(rid, decision)
            return {"request_id": rid, "decision": decision, "challenge": challenge,
                    "nonce": decision_nonce(decision, rid, rid, challenge),
                    "summary": summary, "summary_sha256": summary_hash(summary), "expires_in": CHALLENGE_LIFETIME}
        summary = render_summary(payload)
        files = None
        native_packages = []
        elevated = False
        if payload.get("kind") == "runner" and payload.get("action") == batch.ACTION:
            manifest = batch.manifest_digest(payload["operations"])
            finished = [str(i + 1) for i in range(len(payload["operations"]))
                        if self.runs.batch_step(manifest, i)["state"] == "done"]
            if finished:   # a resume: say plainly what already happened and what this approval still does
                remaining = len(payload["operations"]) - len(finished)
                summary = summary + ["Resuming: step(s) %s already finished and will NOT run again; this approval runs "
                                     "the remaining %d step(s)." % (", ".join(finished), remaining)]
            if batch.installs(payload["operations"]):
                files = {}
                for index, step in enumerate(payload["operations"]):
                    if self.runs.batch_step(manifest, index)["state"] == "done":
                        continue
                    single = batch.step_payload(step, payload["expires_at"])
                    notes, protected, hashes, reviewed_hooks = self.package_impact(single)
                    if protected and not reviewed_hooks:
                        raise ExecutionDenied("batch_step_requires_native_owner_review")
                    files[str(index)] = {"hashes": hashes, "elevated": bool(reviewed_hooks),
                                         "apt_policy": apt.policy_fingerprint(self.run)}
                    summary += ["Step %d. %s" % (index + 1, line) for line in notes]
        if payload.get("kind") not in ("runner", "passkey", "release", "backup", "rollback"):
            try:
                policy = apt.policy_fingerprint(self.run)
                if _pair_review is not None and _pair_review:
                    if _pair_review["rid"] != rid or _pair_review["policy"] != policy:
                        raise ExecutionDenied("apt_policy_changed_since_review")
                    found, protected, hashes, reviewed_hooks = _pair_review["impact"]
                else:
                    if _preview_cancelled is None:
                        found, protected, hashes, reviewed_hooks = self.package_impact(payload)
                    else:
                        found, protected, hashes, reviewed_hooks = self.package_impact(payload, cancelled=_preview_cancelled)
                    if apt.policy_fingerprint(self.run) != policy:
                        raise ExecutionDenied("apt_policy_changed_since_review")
                    if _pair_review is not None:
                        _pair_review.update(rid=rid, policy=policy, impact=(found, protected, hashes, reviewed_hooks))
            except ExecutionDenied:
                raise
            except Exception:
                raise ExecutionDenied("package_contents_unreadable") from None
            summary += (["What these packages would install (checked by StyNpilot before you decide):"]
                        + (["  - " + n for n in found] if found else ["  - no background services or privileged programs found."]))
            elevated = bool(reviewed_hooks)
            files = {"hashes": hashes, "elevated": elevated, "apt_policy": policy}
            if elevated:
                kinds = ["package-manager hooks that can run as root in later APT transactions"
                         if " APT hook " in " %s " % hook[2] else "the reviewed polkit rule listed above"
                         for hook in reviewed_hooks]
                summary += ["Approve this signed Ubuntu transaction with an enrolled passkey.",
                            "It registers %s." % " and ".join(sorted(set(kinds))),
                            "A rollback can remove a newly installed hook and its package. Effects from hooks and "
                            "package scripts may require separate recovery."]
            if protected and not elevated:
                if catalog.is_generic(payload["software"]):
                    native_packages = payload["steps"][0]["requested"]
                else:
                    native_packages = list(catalog.entry(payload["software"])["packages"])
                summary = [line for line in summary if not line.startswith("Backup limits:")]
                summary += ["Use the computer's native package manager as its owner to review and install this package set.",
                            "Requested packages are %s. Confirm their current sources and changes in the package manager."
                            % ", ".join(native_packages),
                            "Review any optional recommendations the native package manager adds to the transaction.",
                            "Root package scripts and host configuration changes can have effects beyond package removal. "
                            "Recovery may require a verified system backup."]
            summary += ["%s %s ships %s. %s" % (name, version, path, impact.affected_component(path))
                        for name, version, path in protected[:24]]
            if len(protected) > 24:
                summary.append("%d more protected files were found." % (len(protected) - 24))
        if _preview_cancelled is not None and _preview_cancelled():
            raise ExecutionDenied("install_preview_cancelled")
        challenge = self.runs.issue(rid, decision, files=files if decision == "approve" else None)
        return {"request_id": rid, "decision": decision, "challenge": challenge,
                "nonce": decision_nonce(decision, rid, rid, challenge), "summary": summary,
                "owner_action_required": bool(native_packages), "native_packages": native_packages, "elevated": elevated,
                "summary_sha256": summary_hash(summary), "expires_in": CHALLENGE_LIFETIME}

    def _check_payload(self, payload):
        if type(payload) is not dict:
            raise ExecutionDenied("plan_invalid_or_expired")
        if payload.get("kind") == "passkey":                  # pure bookkeeping: must keep working (revocation!) in any state
            return self._check_passkey_payload(payload)
        if payload.get("kind") == "runner" and payload.get("action") == "software_profile":
            return self._check_software_profile(payload)
        if payload.get("kind") == "runner" and payload.get("action") == service_profiles.ACTION:
            return self._check_service_profile(payload)
        if payload.get("kind") == "runner" and payload.get("action") == "system_service_profile":
            return self._check_system_service_profile(payload)
        if payload.get("kind") == "runner" and payload.get("action") == "desktop_app_profile":
            return self._check_desktop_profile(payload)
        if payload.get("kind") == "runner" and payload.get("action") == "hardware_profile":
            return self._check_hardware_profile(payload)
        if payload.get("kind") == "runner" and payload.get("action") in self._fixed_books:
            return self._check_fixed_book(payload)
        if payload.get("kind") == "runner" and payload.get("action") == "adapter_profile":
            return self._check_adapter_profile(payload)
        if payload.get("kind") == "runner" and payload.get("action") == APT_RECOVERY:
            return self._check_apt_recovery(payload)
        if payload.get("kind") == "runner" and payload.get("action") == automation_policy.ACTION:
            return self._check_automation_pause(payload)
        self._settle_upgrades()
        if any(self.upgrader.is_job(r) for r in self.runs.running()):
            raise ExecutionDenied("an_upgrade_is_still_running")
        if payload.get("kind") == "upgrade":
            return self._check_upgrade_payload(payload)
        if payload.get("kind") == "release":
            return self._check_release_payload(payload)
        if payload.get("kind") == "runner":
            return self._check_runner_payload(payload)
        if payload.get("kind") == "backup":
            return self._check_backup_payload(payload)
        if payload.get("kind") == "rollback":
            return self._check_rollback_payload(payload)
        return self._check_install_payload(payload)

    def _prove(self, rid, proof_token, challenge, decision, *, credential_sha256=None):
        """Check the owner's proof (Auth0 token or passkey assertion) for exactly this decision; uses nothing up.
        Returns (fingerprint, passkey-or-None). The ONLY place an owner proof is accepted."""
        if type(challenge) is not str or len(challenge) != 64:
            raise ExecutionDenied("challenge_unknown")
        try:
            nonce = decision_nonce(decision, rid, rid, challenge)
            if credential_sha256 is not None:
                nonce = repository_credential_nonce(nonce, credential_sha256)
                if type(proof_token) is not str or not proof_token.startswith("{"):
                    raise ExecutionDenied("repository_credential_requires_passkey")
            if type(proof_token) is str and proof_token.startswith("{"):
                return self._verify_passkey(proof_token, nonce, rid, decision)
            return self.verifier.verify(proof_token, owner=self.owner, expected_nonce=nonce), None
        except ProofDenied as denied:
            raise ExecutionDenied(denied.code) from None

    def _used_passkey(self, passkey, rid, decision):
        """Record the accepted proof (signature counter + audit chain) BEFORE the challenge is used up. If it cannot be
        recorded the approval is refused (fail closed): counter enforcement and the audit trail never silently lapse."""
        if passkey is not None:
            try:
                self.passkeys.record_use(passkey[0]["credential_id"], passkey[1], request_id=rid, decision=decision)
            except Exception:
                raise ExecutionDenied("passkey_record_failed_nothing_was_approved") from None

    def _decide(self, payload, proof_token, challenge, decision, kind, *, credential_sha256=None, package_review=False,
                initial_result=None):
        rid, _ = payload_hash(payload)
        if (payload.get("action") in gitlab_service.SECRET_ACTIONS and decision == "approve") != (credential_sha256 is not None):
            raise ExecutionDenied("repository_credential_invalid")
        if credential_sha256 is not None and (type(proof_token) is not str or not proof_token.startswith("{")):
            raise ExecutionDenied("repository_credential_requires_passkey")
        if credential_sha256 is None:
            fingerprint, passkey = self._prove(rid, proof_token, challenge, decision)
        else:
            self.runs.peek(challenge=challenge, request_id=rid, decision=decision)
            fingerprint, passkey = self._prove(rid, proof_token, challenge, decision,
                                              credential_sha256=credential_sha256)
        if decision == "approve" and package_review:
            self.runs.peek(challenge=challenge, request_id=rid, decision=decision)
            review = self.runs.package_review(challenge)
            if set(review) != {"hashes", "elevated", "apt_policy"}:
                raise ExecutionDenied("package_review_expired_reopen_request")
            if review["elevated"] and passkey is None:
                raise ExecutionDenied("elevated_install_requires_passkey")
        if decision == "approve" and payload.get("kind") == "runner" and passkey is None:
            if payload.get("action") == "software_profile":
                raise ExecutionDenied("software_profile_requires_passkey")
            if payload.get("action") == service_profiles.ACTION:
                raise ExecutionDenied("service_profile_requires_passkey")
            if payload.get("action") == "system_service_profile":
                raise ExecutionDenied("system_service_profile_requires_passkey")
            if payload.get("action") == "desktop_app_profile":
                raise ExecutionDenied("desktop_app_profile_requires_passkey")
            if payload.get("action") == "hardware_profile":
                raise ExecutionDenied("hardware_profile_requires_passkey")
            if payload.get("action") in self._fixed_books or payload.get("action") == "adapter_profile":
                raise ExecutionDenied(payload["action"] + "_requires_passkey")
            if payload.get("action") == APT_RECOVERY:
                raise ExecutionDenied("apt_recovery_requires_passkey")
            if payload.get("action") == automation_policy.ACTION:
                raise ExecutionDenied("automation_pause_requires_passkey")
            if payload.get("action") == "software_publisher":
                raise ExecutionDenied("software_publisher_requires_passkey")
            if payload.get("action") == "settle_inference":
                raise ExecutionDenied("inference_settlement_requires_passkey")
            if payload.get("action") == "lab_enroll":
                raise ExecutionDenied("lab_enrollment_requires_passkey")
            if payload.get("action") == "policy_envelope":
                raise ExecutionDenied("policy_envelope_requires_passkey")
            if payload.get("action") == "repo_push":
                raise ExecutionDenied("git_push_requires_passkey")
            if payload.get("action") in ("project_publish", "publish_destination_remove"):
                raise ExecutionDenied("project_publish_requires_passkey")
            if payload.get("action") == "deckplay_checkout":
                raise ExecutionDenied("deckplay_checkout_requires_passkey")
            if payload.get("action") in ("workspace_access", "project_access"):
                raise ExecutionDenied("workspace_access_requires_passkey")
            if payload.get("action") in repository_auth.ACTIONS | gitlab_service.ACTIONS | {repository_auth.SHARE}:
                raise ExecutionDenied("repository_access_requires_passkey")
            if payload.get("action") == batch.ACTION:
                raise ExecutionDenied("batch_requires_passkey")
            if payload.get("action") == PUBLISH:
                raise ExecutionDenied("deckplay_publication_requires_passkey")
            if payload.get("action") in (CONTAIN, UNCONTAIN):
                raise ExecutionDenied("local_ai_containment_requires_passkey")
            if payload.get("action") == "local_ai_runtime":
                raise ExecutionDenied("local_ai_runtime_requires_passkey")
            if payload.get("action") == "power_change":
                raise ExecutionDenied("power_change_requires_passkey")
            if payload.get("action") == "power_button":
                raise ExecutionDenied("power_button_requires_passkey")
            if payload.get("action") == "repository_mirror_sync":
                raise ExecutionDenied("mirror_requires_passkey")
            if payload.get("action") == "board_enroll":
                raise ExecutionDenied("board_enrollment_requires_passkey")
            if payload.get("action") == "tool_install":
                raise ExecutionDenied("tool_install_requires_passkey")
            if payload.get("action") in ("foreign_install", "foreign_recovery"):
                raise ExecutionDenied(payload["action"] + "_requires_passkey")
        self._used_passkey(passkey, rid, decision)
        self.runs.consume(challenge=challenge, request_id=rid, decision=decision, proof=fingerprint, kind=kind,
                          initial_result=initial_result)
        return rid

    # -- passkey proofs --------------------------------------------------------------------------------------------
    _PASSKEY_PROOF_KEYS = {"credential_id", "client_data_json", "authenticator_data", "signature"}

    def _verify_passkey(self, token, nonce, rid, decision):
        """A WebAuthn assertion whose challenge IS the decision nonce (request, exact plan, decision, root challenge).
        Needs an enrolled, un-revoked passkey, the exact origin, user verification, and a valid signature."""
        if self.passkeys is None:
            raise ExecutionDenied("passkeys_not_configured")
        try:
            data = json.loads(token) if len(token) <= 8192 else None
        except ValueError:
            data = None
        if type(data) is not dict or set(data) != self._PASSKEY_PROOF_KEYS or any(type(v) is not str for v in data.values()):
            raise ExecutionDenied("proof_invalid")
        try:
            row = self.passkeys.lookup(data["credential_id"])
            if row is None:
                raise ExecutionDenied("passkey_unknown_or_revoked")
            try:
                auth = webauthn.verify_assertion(data, rp_id=self.passkeys.rp_id, origin=self.passkeys.origin,
                                                 challenge=bytes.fromhex(nonce), public_key_xy=bytes.fromhex(row["public_key"]))
            except webauthn.WebAuthnError as error:
                raise ExecutionDenied("passkey_" + error.code) from None
            try:
                self.passkeys.check_counter(row, auth)
            except PasskeyError as error:
                raise ExecutionDenied(error.code) from None
        except ExecutionDenied as refused:
            try:
                self.passkeys.audit("refused", {"request_id": rid, "decision": decision, "code": refused.code})
            except Exception:
                pass
            raise
        fingerprint = hashlib.sha256(("passkey|%s|%s" % (row["credential_id"], data["signature"])).encode()).hexdigest()
        return fingerprint, (row, auth)

    def passkey_precheck(self, payload, proof_token, challenge, decision, *, credential_sha256=None):
        """Would this passkey proof be accepted right now? Changes nothing and uses nothing up, so a wrong fingerprint or a
        cancelled prompt leaves the request exactly as it was and the owner can simply try again."""
        if decision not in ("approve", "deny"):
            raise ExecutionDenied("invalid_decision")
        self._check_payload(payload)
        self._auth0_only(payload)
        rid, _ = payload_hash(payload)
        if type(challenge) is not str or len(challenge) != 64:
            raise ExecutionDenied("challenge_unknown")
        self.runs.peek(challenge=challenge, request_id=rid, decision=decision)
        try:
            nonce = decision_nonce(decision, rid, rid, challenge)
            if payload.get("action") in gitlab_service.SECRET_ACTIONS and decision == "approve":
                nonce = repository_credential_nonce(nonce, credential_sha256)
            elif credential_sha256 is not None:
                raise ExecutionDenied("repository_credential_not_expected")
        except ProofDenied as denied:
            raise ExecutionDenied(denied.code) from None
        if type(proof_token) is not str or not proof_token.startswith("{"):
            raise ExecutionDenied("proof_invalid")
        self._verify_passkey(proof_token, nonce, rid, decision)
        return {"ok": True}

    # -- passkey administration (YELLOW): enroll one, revoke one ---------------------------------------------------------
    _PASSKEY_KEYS = {"kind", "action", "label", "kid", "pub", "owner", "device", "expires_at"}

    @staticmethod
    def _auth0_only(payload):
        """Adding a passkey is never approved by a passkey: a stolen phone must not be able to add its own successors."""
        if payload.get("kind") == "passkey" and payload.get("action") in ("enroll", "activate"):
            raise ExecutionDenied("adding_a_passkey_needs_the_auth0_sign_in")

    def _check_passkey_payload(self, payload):
        if self.passkeys is None:
            raise ExecutionDenied("passkeys_not_configured")
        action = payload.get("action")
        if (set(payload) != self._PASSKEY_KEYS or payload.get("kind") != "passkey" or action not in ("enroll", "activate", "revoke")
                or payload.get("owner") != self.owner or payload.get("device") != self.device):
            raise ExecutionDenied("passkey_request_invalid")
        from .passkeys import KID, LABEL, PUBHASH
        label, kid, pub = payload.get("label"), payload.get("kid"), payload.get("pub")
        labeled = type(label) is str and bool(LABEL.fullmatch(label))
        named = type(kid) is str and bool(KID.fullmatch(kid))
        hashed = type(pub) is str and bool(PUBHASH.fullmatch(pub))
        if action == "activate" and not self.allow_remote_activation:
            raise ExecutionDenied("activation_needs_the_console")
        shape = {"enroll": labeled and kid == "" and pub == "", "activate": labeled and named and hashed,
                 "revoke": label == "" and named and pub == ""}[action]
        if not shape:
            raise ExecutionDenied("passkey_request_invalid")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (KeyError, TypeError, ValueError):
            raise ExecutionDenied("passkey_request_invalid") from None
        if expires <= datetime.now(timezone.utc):
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        return payload

    def passkey_admin(self, payload, proof_token, challenge):
        """Execute an owner-approved passkey change. Enrolling only OPENS a short window; the phone creates the key inside it
        (pending, powerless); a separate Auth0-approved ACTIVATE that commits to the exact key's hash makes it live."""
        self._check_payload(payload)
        self._auth0_only(payload) if (type(proof_token) is str and proof_token.startswith("{")) else None
        rid = self._decide(payload, proof_token, challenge, "approve", "passkey")
        by = "passkey" if type(proof_token) is str and proof_token.startswith("{") else "auth0"
        try:
            if payload["action"] == "enroll":
                self.passkeys.open_window(rid, payload["label"], by)
                result = {"ok": True, "action": "enroll", "enrollment_open": True, "label": payload["label"]}
            elif payload["action"] == "activate":
                left = self.passkeys.activate(payload["kid"], payload["label"], payload["pub"], rid, by)
                result = {"ok": True, "action": "activate", "kid": payload["kid"], "label": payload["label"], "passkeys_active": left}
            else:
                left = self.passkeys.revoke(payload["kid"], rid)
                result = {"ok": True, "action": "revoke", "kid": payload["kid"], "passkeys_active": left}
        except PasskeyError as stopped:
            result = {"ok": False, "stopped": stopped.code, "changed_anything": False, "action": payload["action"]}
        except Exception as error:
            result = {"ok": False, "stopped": "unexpected_%s" % type(error).__name__, "changed_anything": None,
                      "action": payload["action"]}
        self._record_result(rid, "done" if result.get("ok") else "failed", result)
        return result

    def passkey_list(self):
        if self.passkeys is None:
            return {"configured": False, "passkeys": [], "retirement_ready": False}
        active = self.passkeys.active()
        return {"configured": True, "rp_id": self.passkeys.rp_id, "origin": self.passkeys.origin, "passkeys": active,
                "pending": [{"kid": k["kid"], "label": k["label"]} for k in self.passkeys.pending()],
                "retirement_ready": len(active) >= 2, "audit_chain_ok": self.passkeys.audit_ok(),
                "remote_activation": bool(self.allow_remote_activation),
                "quarantined": [{"kid": k["kid"], "label": k["label"]} for k in self.passkeys.quarantined()]}

    def passkey_begin(self, request_id):
        if self.passkeys is None:
            raise ExecutionDenied("passkeys_not_configured")
        try:
            return self.passkeys.begin(request_id)
        except PasskeyError as refused:
            raise ExecutionDenied(refused.code) from None

    def passkey_complete(self, request_id, response):
        if self.passkeys is None:
            raise ExecutionDenied("passkeys_not_configured")
        try:
            return self.passkeys.complete(request_id, response)
        except PasskeyError as refused:
            raise ExecutionDenied(refused.code) from None

    def deny(self, payload, proof_token, challenge):
        """The owner said no. Recorded; this request can never be approved afterwards."""
        self._check_payload(payload)
        rid = self._decide(payload, proof_token, challenge, "deny", payload.get("kind", "install"))
        self.runs.finish(rid, "denied", {"ok": True, "denied_by_owner": True})
        return {"ok": True, "denied_by_owner": True}

    # -- backup settings (dev23 stage 1): YELLOW, owner-approved ---------------------------------------
    _BACKUP_KEYS = {"kind", "action", "daily", "weekly", "owner", "device", "expires_at"}
    _ROTATE_KEYS = {"kind", "action", "side", "mode", "owner", "device", "expires_at"}

    def _check_backup_payload(self, payload):
        from .. import vault as _vault
        if getattr(self, "vault", None) is None:
            raise ExecutionDenied("backups_not_available")
        action = payload.get("action")
        if action == "retention":
            ok = set(payload) == self._BACKUP_KEYS and _vault.valid_retention(payload.get("daily"), payload.get("weekly"))
        elif action == "restore_root":
            details = self.vault._run("restore_preview", args={"archive": payload.get("archive")})
            ok = root_restore.matches(payload, details)
        elif action == "rotate_key":
            ok = (set(payload) == self._ROTATE_KEYS and payload.get("side") in ("root", "owner")
                  and payload.get("mode") in _vault.ROTATION_MODES)
        else:
            ok = False
        if (not ok or payload.get("kind") != "backup" or payload.get("owner") != self.owner
                or payload.get("device") != self.device):
            raise ExecutionDenied("backup_request_invalid")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (KeyError, TypeError, ValueError):
            raise ExecutionDenied("backup_request_invalid") from None
        if expires <= datetime.now(timezone.utc):
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        return payload

    def backup_admin(self, payload, proof_token, challenge):
        """Execute an owner-approved backup change (YELLOW). Retention: nothing is deleted at this moment. Key rotation, root side:
        runs here, resumable; owner side: the approval is verified and spent here, the owner's service then rotates its own vault."""
        self._check_payload(payload)
        self._no_other_change()
        action = payload["action"]
        if action == "restore_root":
            def authorize():
                if not self.restore_available():
                    raise ExecutionDenied("independent_restore_worker_unavailable")
                if (root_restore.held(self.dir) or self.vault._rotation_active()
                        or any(t.is_alive() for t in self._builds.values())
                        or self.jobs is None or not self.jobs.enabled() or self.jobs._live):
                    raise ExecutionDenied("restore_requires_idle_installer_and_runner")
                try:
                    managed_activity.require_idle(self.dir)
                except managed_activity.ActivityError as error:
                    raise ExecutionDenied(error.code) from None
                if not root_restore.still_current(self.vault, payload):
                    raise ExecutionDenied("approved_restore_changed")
                rid, _ = payload_hash(payload)
                fingerprint, key = self._prove(rid, proof_token, challenge, "approve")
                if key is None:
                    raise ExecutionDenied("root_restore_requires_passkey")
                if payload["expires_at"] <= datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"):
                    raise ExecutionDenied("plan_invalid_or_expired")
                self._used_passkey(key, rid, "approve")
                root_restore.wake(self.dir, rid, payload)
                self.runs.consume(challenge=challenge, request_id=rid, decision="approve", proof=fingerprint,
                                  kind=root_restore.KIND, restore_payload=payload)
                return {"pending": True, "action": action, "side": "root"}
            with statelock.operation(self.dir):
                return self.vault._locked(authorize)
        kind = "backup"
        if action == "rotate_key" and payload["side"] == "root":
            # Stored in the same transaction as the consumed proof, before any vault side effect.
            kind = "backup.rotate_key.root." + payload["mode"]
        rid = self._decide(payload, proof_token, challenge, "approve", kind)
        try:
            if action == "retention":
                result = dict(self.vault.set_retention(payload["daily"], payload["weekly"], rid), action=action)
            elif payload["side"] == "root":
                outcome = self.vault.rotate_key(payload["mode"], rid)
                result = dict(outcome, action=action, side="root")
                if not outcome.get("ok"):
                    result["stopped"] = outcome.get("error", "key_rotation_failed")    # 'rotation' + 'progress' say what is durable
            else:
                # The owner's own vault is not the installer's to touch: this records the owner's verified, spent approval as an
                # AUTHORIZATION for exactly this request. The owner side reports completion separately, from its own vault.
                result = {"ok": True, "action": action, "side": "owner", "mode": payload["mode"], "owner_side_authorized": rid,
                          "rotation": "authorized_owner_side_runs_it"}
        except Exception as error:
            result = {"ok": False, "stopped": getattr(error, "code", "unexpected_%s" % type(error).__name__), "action": action}
        self._record_result(rid, "done" if result.get("ok") else "failed", result)
        return result

    # -- sandboxed command runner ------------------------------------------------------------------
    _NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}\Z")
    _RUNNER_KEYS = {"kind", "action", "name", "owner", "device", "expires_at"}
    power_button_folder = None           # Dev61: tests point this elsewhere; None = /etc/systemd/logind.conf.d

    def _git_credential_ready(self, client, repository):
        if self.jobs is None or self.lab is None or self.passkeys is None:
            raise ExecutionDenied("git_push_unavailable")
        if not self.lab.enrollment(client, repository)["enrolled"]:
            raise ExecutionDenied("lab_enrollment_required")
        if not any(row["path"] == self._workspace_path("stynpilot") for row in self.jobs.workspaces()):
            raise ExecutionDenied("workspace_not_enrolled")
        from .repo_push import Transport
        return {"ready": True, "configured": Transport(self.dir).ready()}

    def _git_push_ready(self, client, repository, branch, commit, expected):
        from .. import repo_git
        try:
            repo_git.validate_push(branch, commit, expected)
        except repo_git.WorkspaceError as error:
            raise ExecutionDenied(error.code) from None
        if not self._git_credential_ready(client, repository)["configured"]:
            raise ExecutionDenied("git_push_credential_unavailable")
        return {"ready": True}

    POLICY_ENVELOPE_KEYS = frozenset({"kind", "action", "name", "owner", "device", "client", "envelopes",
                                      "expected_version", "reason", "expires_at"})

    def _check_policy_envelope(self, payload):
        """Dev67 YELLOW: an owner-approved change to the runtime-policy envelope. Exact shape, this owner and device,
        unexpired, not yet run, the policy version it was decided against, and bounds inside the hard invariants."""
        from .. import resource_plan, runtime_policy          # noqa: F401 - importing registers the tunables
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (KeyError, TypeError, ValueError):
            raise ExecutionDenied("policy_envelope_invalid") from None
        envelopes = payload.get("envelopes")
        if (set(payload) != self.POLICY_ENVELOPE_KEYS or payload.get("kind") != "runner" or payload.get("name") != ""
                or payload.get("owner") != self.owner or payload.get("device") != self.device
                or type(payload.get("client")) is not str or type(payload.get("expected_version")) is not int
                or type(payload.get("reason")) is not str or len(payload["reason"]) > 300
                or not isinstance(envelopes, dict) or not 1 <= len(envelopes) <= runtime_policy.MAX_CHANGES):
            raise ExecutionDenied("policy_envelope_invalid")
        for key, bounds in envelopes.items():
            tunable = runtime_policy.REGISTRY.get(key)
            if (tunable is None or tunable.kind not in ("int", "float") or not isinstance(bounds, list)
                    or len(bounds) != 2 or any(type(v) not in (int, float) for v in bounds)
                    or not tunable.hard[0] <= bounds[0] <= bounds[1] <= tunable.hard[1]):
                raise ExecutionDenied("policy_envelope_invalid")
        if (not 0 < expires.timestamp() - self.runs.clock() <= 3600
                or self.runs.status(payload_hash(payload)[0])["state"] != "not_started"):
            raise ExecutionDenied("policy_envelope_decision_unavailable")
        if self.policy_store().describe()["version"] != payload["expected_version"]:
            raise ExecutionDenied("policy_changed_since_request")
        return payload

    def _check_runner_payload(self, payload):
        action = payload.get("action")
        if action == "policy_envelope":
            return self._check_policy_envelope(payload)
        if action == "software_publisher":
            from .software_artifacts import check_publisher
            from .software_profiles import ProfileError
            try:
                check_publisher(payload, self.owner, self.device)
                expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            except (ProfileError, TypeError, ValueError):
                raise ExecutionDenied("software_publisher_invalid") from None
            if (self.passkeys is None or not 0 < expires.timestamp() - self.runs.clock() <= 3600
                    or self.runs.status(payload_hash(payload)[0])["state"] != "not_started"):
                raise ExecutionDenied("software_publisher_decision_unavailable")
            if self.software_artifacts.revision(payload["name"]) != payload["revision"]:
                raise ExecutionDenied("software_publisher_changed")
            return payload
        if action in gitlab_service.ACTIONS:
            return self._check_service_payload(payload)
        if action in repository_auth.ACTIONS:
            return self._check_repository_payload(payload)
        if action == repository_auth.SHARE:
            return self._check_share_payload(payload)
        if action == batch.ACTION:
            return self._check_batch_payload(payload)
        if action == PUBLISH:
            return self._check_publish_payload(payload)
        if action in (CONTAIN, UNCONTAIN):
            return self._check_contain_payload(payload)
        if action == "local_ai_runtime":
            return self._check_runtime_payload(payload)
        if action == "power_change":
            return self._check_power_payload(payload)
        if action == "power_button":
            return self._check_power_button_payload(payload)
        if action in ("publish_destination", "publish_destination_remove", "project_publish"):
            return self._check_publishing_payload(payload)
        if action in ("forgejo_mirror_add", "forgejo_mirror_remove"):
            return self._check_forgejo_mirror_payload(payload)
        if action == "forgejo_merge":
            return self._check_forgejo_merge_payload(payload)
        if action == OWNER_STOP:
            return self._check_owner_stop(payload)
        if action in ("repository_mirror_sync", "mirror_destination"):
            return self._check_mirror_payload(payload)
        if action == "board_enroll":
            return self._check_board_payload(payload)
        if action == "foreign_install":
            return self._check_foreign_payload(payload)
        if action == "foreign_recovery":
            return self._check_foreign_recovery(payload)
        if action == "tool_install":
            if (set(payload) != self._RUNNER_KEYS | {"client"} or payload["name"] not in ("opencode", "browser")
                    or payload["owner"] != self.owner or payload["device"] != self.device
                    or type(payload["client"]) is not str or not lab.CLIENT.fullmatch(payload["client"])):
                raise ExecutionDenied("tool_install_invalid")
            if self.passkeys is None:
                raise ExecutionDenied("tool_install_unavailable")
            try:
                expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                raise ExecutionDenied("tool_install_invalid") from None
            if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
                raise ExecutionDenied("plan_invalid_or_expired")
            if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
                raise ExecutionDenied("tool_install_decision_unavailable")
            return payload
        lab_request = action == "lab_enroll"
        if self.jobs is None and not lab_request:
            raise ExecutionDenied("runner_not_available")
        fields = set(self._RUNNER_KEYS)
        if lab_request:
            fields |= {"client", "repository", "profile"}
        if action == "repo_push":
            fields |= {"client", "repository", "branch", "commit", "expected_remote"}
        if action == "repo_credential":
            fields |= {"client", "repository"}
        if action == "deckplay_checkout":
            fields |= {"client", "plan", "plan_sha256", "workspace_clients", "workspace_revision"}
        if action in ("workspace_access", "project_access"):
            fields |= {"client", "workspace_clients", "workspace_revision"}
        if (set(payload) != fields or payload.get("kind") != "runner"
                or action not in ("setup", "enroll", "unenroll", "settle_inference", "lab_enroll", "repo_push", "repo_credential", "deckplay_checkout", "workspace_access", "project_access")
                or payload.get("owner") != self.owner or payload.get("device") != self.device):
            raise ExecutionDenied("runner_request_invalid")
        name = payload.get("name")
        if type(name) is not str or (name != "" if action in ("setup", "lab_enroll") else not self._NAME.fullmatch(name)):
            raise ExecutionDenied("runner_request_invalid")
        if lab_request:
            if self.lab is None or self.passkeys is None:
                raise ExecutionDenied("lab_unavailable")
            if payload["profile"] != lab.POLICY:
                raise ExecutionDenied("lab_profile_invalid")
            try:
                state = self.lab.enrollment(payload["client"], payload["repository"])
            except lab.LabError as error:
                raise ExecutionDenied(error.code) from None
            if not state["ready"]:
                raise ExecutionDenied("lab_executor_unavailable")
            if state["enrolled"]:
                raise ExecutionDenied("lab_already_enrolled")
        if action in ("deckplay_checkout", "workspace_access"):
            try:
                authority = self.jobs.workspace_authority()
            except JobError as error:
                raise ExecutionDenied(error.code) from None
            if payload["workspace_revision"] != authority["revision"]:
                raise ExecutionDenied("workspace_access_changed")
        if action == "deckplay_checkout":
            from .. import deckplay_snapshot, repo_archive
            from .. import project_workspaces as pw
            client = payload["client"]
            if self.passkeys is None or type(client) is not str or not lab.CLIENT.fullmatch(client):
                raise ExecutionDenied("deckplay_checkout_not_available")
            private = name != "deckplay-hq"
            if private and (name != pw.private_name(pw.DECKPLAY, client)
                            or client not in (authority["clients"] or [])):
                raise ExecutionDenied("workspace_not_authorized")
            try:
                deckplay_snapshot.validate_plan(payload["plan"], payload["plan_sha256"])
            except repo_archive.ArchiveError as error:
                raise ExecutionDenied(error.code) from None
            if not private and not any(row["path"] == self._workspace_path(name) for row in self.jobs.workspaces()):
                raise ExecutionDenied("workspace_not_enrolled")
            expected_clients = [client] if private else self._checkout_clients(client, authority)
            if payload["workspace_clients"] != expected_clients:
                raise ExecutionDenied("workspace_access_changed")
        if action == "project_access":
            from .project_grants import GrantError, validate
            if self.passkeys is None or type(payload["client"]) is not str or not lab.CLIENT.fullmatch(payload["client"]):
                raise ExecutionDenied("workspace_access_invalid")
            try:
                validate(name, payload["workspace_clients"])
                if self.jobs.project_grants().read(name)["revision"] != payload["workspace_revision"]:
                    raise GrantError("project_grant_changed")
            except GrantError as error:
                raise ExecutionDenied(error.code) from None
        if action == "workspace_access":
            allowed = payload["workspace_clients"]
            if (name != "deckplay-hq" or self.passkeys is None or not isinstance(payload["client"], str)
                    or not lab.CLIENT.fullmatch(payload["client"]) or type(allowed) is not list or len(allowed) > 8
                    or any(type(c) is not str or not lab.CLIENT.fullmatch(c) for c in allowed)
                    or sorted(set(allowed)) != allowed):
                raise ExecutionDenied("workspace_access_invalid")
        if action == "repo_credential":
            if name == "deckplay-hq":
                # The canonical DeckPlay GitHub repository: a client allowed in the reviewed DeckPlay workspace.
                if (payload["repository"] != "bam5693/Deckplay-hq" or self.passkeys is None
                        or type(payload["client"]) is not str or not lab.CLIENT.fullmatch(payload["client"])):
                    raise ExecutionDenied("git_workspace_not_bound")
                try:
                    self._checkout_clients(payload["client"], self.jobs.workspace_authority())
                except JobError as error:
                    raise ExecutionDenied(error.code) from None
                if not any(row["path"] == self._workspace_path(name) for row in self.jobs.workspaces()):
                    raise ExecutionDenied("workspace_not_enrolled")
            elif name != "stynpilot":
                raise ExecutionDenied("git_workspace_not_bound")
            else:
                self._git_credential_ready(payload["client"], payload["repository"])
        if action == "repo_push":
            if name != "stynpilot":
                raise ExecutionDenied("git_workspace_not_bound")
            self._git_push_ready(payload["client"], payload["repository"], payload["branch"],
                                 payload["commit"], payload["expected_remote"])
        if action == "settle_inference":
            if not managed_activity.ID.fullmatch(name):
                raise ExecutionDenied("activity_claim_invalid")
            try:
                if managed_activity.current(self.dir) != {"kind": "inference", "job_id": name}:
                    raise ExecutionDenied("activity_claim_changed")
            except managed_activity.ActivityError as error:
                raise ExecutionDenied(error.code) from None
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (KeyError, TypeError, ValueError):
            raise ExecutionDenied("runner_request_invalid") from None
        if expires <= datetime.now(timezone.utc):
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.needs_attention():
            raise ExecutionDenied("owner_intervention_required")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        if action not in ("setup", "lab_enroll") and not self.jobs.enabled():
            raise ExecutionDenied("runner_not_set_up")
        return payload

    def _check_service_payload(self, payload):
        if self.repositories is None or self.passkeys is None:
            raise ExecutionDenied("repository_authorization_unavailable")
        if (set(payload) != self._RUNNER_KEYS | {"client", "purpose", "generation"}
                or payload["owner"] != self.owner or payload["device"] != self.device
                or payload["name"] != gitlab_service.REPOSITORY
                or type(payload["client"]) is not str or not lab.CLIENT.fullmatch(payload["client"])):
            raise ExecutionDenied("repository_grant_invalid")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            status = self.repositories.service_status(payload["purpose"])
        except repository_auth.AuthorizationError as error:
            raise ExecutionDenied(error.code) from None
        except (ValueError, TypeError):
            raise ExecutionDenied("repository_grant_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if status["generation"] != payload["generation"]:
            raise ExecutionDenied("repository_service_credential_changed")
        if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("repository_grant_decision_unavailable")
        return payload

    def _check_repository_payload(self, payload):
        action, repository = payload["action"], payload.get("repository")
        if self.repositories is None or self.passkeys is None:
            raise ExecutionDenied("repository_authorization_unavailable")
        fields = self._RUNNER_KEYS | {"client", "repository", "operations", "days", "origin", "authorization_profile"}
        if (set(payload) != fields or payload["owner"] != self.owner or payload["device"] != self.device
                or payload["name"] != "repository-access"):
            raise ExecutionDenied("repository_grant_invalid")
        try:
            self.repositories.validate(action, payload["client"], repository, payload["operations"], payload["days"])
            expected = self.repositories.describe(repository) if repository else {"origin": "", "authorization_profile": ""}
        except repository_auth.AuthorizationError as error:
            raise ExecutionDenied(error.code) from None
        if any(payload[key] != value for key, value in expected.items()):
            raise ExecutionDenied("repository_authorization_profile_changed")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("repository_grant_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("repository_grant_decision_unavailable")
        return payload

    def _check_batch_payload(self, payload):
        """Every pending step must pass its own single-request validation now; finished steps are skipped."""
        try:
            steps = batch.check_shape(payload, self.owner, self.device)
        except batch.BatchError as error:
            raise ExecutionDenied(error.code) from None
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("batch_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("batch_decision_unavailable")      # one approval decides one batch request, once
        manifest = batch.manifest_digest(steps)
        if self.runs.batch_unfinished(manifest):
            raise ExecutionDenied("batch_step_outcome_unverified")      # incomplete evidence: never guess
        pending = 0
        for index, step in enumerate(steps):
            state = self.runs.batch_step(manifest, index)["state"]
            if state == "done":
                continue
            if state in ("running", "unverified"):
                raise ExecutionDenied("batch_step_outcome_unverified")
            self._check_payload(batch.step_payload(step, payload["expires_at"]))
            pending += 1
        if pending == 0:
            raise ExecutionDenied("batch_already_complete")
        return payload

    def _check_publish_payload(self, payload):
        """One exact reviewed DeckPlay workspace commit -> one new/fast-forwarded work/ or test/ branch on the canonical
        GitHub repository. (GitLab and the Pi only ever receive DeckPlay as mirrors of GitHub, never a second history.)"""
        from .. import deckplay_snapshot, repo_archive
        from .repo_push import Transport
        if self.passkeys is None or self.jobs is None:
            raise ExecutionDenied("deckplay_publication_unavailable")
        if (set(payload) != self._RUNNER_KEYS | _PUBLISH_KEYS or payload["owner"] != self.owner
                or payload["device"] != self.device or payload["name"] != "deckplay-hq"):
            raise ExecutionDenied("deckplay_publication_invalid")
        branch, anchor = payload["branch"], payload["anchor_ref"]
        if (type(branch) is not str or not _PUBLISH_BRANCH.fullmatch(branch)
                or any(type(payload[k]) is not str or not _OID.fullmatch(payload[k])
                       for k in ("work_commit", "work_tree", "expected_remote"))
                or payload["work_commit"] == payload["expected_remote"]
                or type(anchor) is not str or not anchor.startswith("refs/heads/") or not repo_archive._ref_name(anchor)
                or anchor == "refs/heads/" + branch
                or type(payload["checkout_request"]) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", payload["checkout_request"])
                or type(payload["client"]) is not str or not lab.CLIENT.fullmatch(payload["client"])):
            raise ExecutionDenied("deckplay_publication_invalid")
        if payload["destination"] != "github":
            raise ExecutionDenied("deckplay_canonical_repository_is_github")
        try:
            deckplay_snapshot.validate_plan(payload["plan"], payload["plan_sha256"])
        except repo_archive.ArchiveError as error:
            raise ExecutionDenied(error.code) from None
        # Provenance from the installer's OWN record of the approved checkout, never from the workspace's .git.
        checkout = self.runs.status(payload["checkout_request"])
        recorded = checkout.get("result") or {}
        if (checkout["state"] != "done" or recorded.get("action") != "deckplay_checkout"
                or recorded.get("workspace", "deckplay-hq") != "deckplay-hq"
                or recorded.get("plan_sha256") != payload["plan_sha256"]
                or recorded.get("source_commit") != payload["plan"]["source_commit"]
                or recorded.get("source_tree") != payload["plan"]["source_tree"]
                or type(recorded.get("snapshot_commit")) is not str or not _OID.fullmatch(recorded["snapshot_commit"])):
            raise ExecutionDenied("deckplay_publication_provenance_unavailable")
        try:
            authority = self.jobs.workspace_authority()
        except JobError as error:
            raise ExecutionDenied(error.code) from None
        self._checkout_clients(payload["client"], authority)          # the client must be allowed in this workspace
        if not any(row["path"] == self._workspace_path("deckplay-hq") for row in self.jobs.workspaces()):
            raise ExecutionDenied("workspace_not_enrolled")
        if not Transport(self.dir).ready("deckplay-hq"):
            raise ExecutionDenied("deckplay_github_credential_required")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("deckplay_publication_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("deckplay_publication_decision_unavailable")
        if not self.jobs.enabled():
            raise ExecutionDenied("runner_not_set_up")
        return payload

    def _check_contain_payload(self, payload):
        """The one fixed Ollama containment change (or putting back exactly what it replaced)."""
        rollback = payload["action"] == UNCONTAIN
        keys = self._RUNNER_KEYS | {"client"} | ({"contain_request"} if rollback else set())
        if (set(payload) != keys or payload["owner"] != self.owner or payload["device"] != self.device
                or payload["name"] != _CONTAIN_NAME or type(payload["client"]) is not str
                or not lab.CLIENT.fullmatch(payload["client"])):
            raise ExecutionDenied("local_ai_containment_invalid")
        if self.passkeys is None or type(self.owner_uid) is not int or self.owner_uid <= 0:
            raise ExecutionDenied("local_ai_containment_unavailable")
        if rollback:
            rid = payload["contain_request"]
            if type(rid) is not str or not re.fullmatch(r"[0-9a-f]{64}", rid):
                raise ExecutionDenied("local_ai_containment_invalid")
            if self._containment_before(rid) is None:
                raise ExecutionDenied("local_ai_containment_rollback_unavailable")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("local_ai_containment_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        try:
            claim = managed_activity.current(self.dir)
        except managed_activity.ActivityError as error:
            raise ExecutionDenied(error.code) from None
        if claim:
            raise ExecutionDenied("local_ai_or_lab_activity_running")      # never change limits under a live job
        if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("local_ai_containment_decision_unavailable")
        return payload

    def _runtime_forbidden(self):
        """AI-writable trees an Ollama release folder may never be copied from."""
        trees = []
        projects = getattr(self.jobs, "projects_dir", None) if self.jobs is not None else None
        if type(projects) is str and projects:
            trees += [projects, os.path.join(os.path.dirname(projects), ".local/state/stynpilot")]
        return trees

    @property
    def _runtime_root(self):
        from . import ollama_runtime
        return getattr(self, "runtime_root", None) or ollama_runtime.RUNTIME_ROOT

    def _check_runtime_payload(self, payload):
        """Dev45: grant (exact root-held runtime tree and executable digests) or revoke the managed Ollama policy."""
        from . import ollama_runtime
        keys = self._RUNNER_KEYS | {"client", "mode", "tree_sha256", "executable_sha256", "files", "bytes"}
        if (set(payload) != keys or payload["owner"] != self.owner or payload["device"] != self.device
                or payload["name"] != ollama_runtime.NAME or type(payload["client"]) is not str
                or not lab.CLIENT.fullmatch(payload["client"]) or payload["mode"] not in ("grant", "revoke")):
            raise ExecutionDenied("local_ai_runtime_invalid")
        if self.passkeys is None or type(self.owner_uid) is not int or self.owner_uid <= 0:
            raise ExecutionDenied("local_ai_runtime_unavailable")
        try:
            if payload["mode"] == "grant":
                ollama_runtime.verify_tree(payload["tree_sha256"], root=self._runtime_root,
                                           executable=payload["executable_sha256"])
                described = ollama_runtime.describe(payload["tree_sha256"], root=self._runtime_root)
                if (payload["files"], payload["bytes"]) != (described["files"], described["bytes"]):
                    raise ExecutionDenied("local_ai_runtime_invalid")
            elif (payload["tree_sha256"], payload["executable_sha256"], payload["files"], payload["bytes"]) != ("", "", 0, 0):
                raise ExecutionDenied("local_ai_runtime_invalid")
        except managed_activity.ActivityError as error:
            raise ExecutionDenied(error.code) from None
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("local_ai_runtime_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("local_ai_runtime_decision_unavailable")
        return payload

    def _power_quiet(self, own):
        """A planned restart never interrupts managed work or a change in progress."""
        try:
            if managed_activity.held(self.dir):
                raise ExecutionDenied("managed_activity_busy")
        except managed_activity.ActivityError as error:
            raise ExecutionDenied(error.code) from None
        if root_restore.held(self.dir):
            raise ExecutionDenied("root_restore_in_progress")
        if self.needs_attention():
            raise ExecutionDenied("owner_intervention_required")
        if [r for r in self.runs.running() if r != own]:
            raise ExecutionDenied("another_change_is_still_running")
        if self.jobs is not None and any(row["state"] == "running" for row in self.jobs.recent(50, None)):
            raise ExecutionDenied("runner_jobs_still_running")
        if self.npm_plans is not None and self.npm_plans.busy():
            raise ExecutionDenied("dependency_fetch_still_running")

    def _check_power_payload(self, payload):
        from . import power
        keys = self._RUNNER_KEYS | {"client", "mode", "delay_minutes"}
        if (set(payload) != keys or payload["owner"] != self.owner or payload["device"] != self.device
                or payload["name"] != "this-computer" or type(payload["client"]) is not str
                or not lab.CLIENT.fullmatch(payload["client"])):
            raise ExecutionDenied("power_change_invalid")
        try:
            power.check(payload)
        except power.PowerError as error:
            raise ExecutionDenied(error.code) from None
        if self.passkeys is None:
            raise ExecutionDenied("power_change_unavailable")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("power_change_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("power_change_decision_unavailable")
        return payload

    def _check_publishing_payload(self, payload):
        """Dev62: register/remove a publishing destination, or one exact publication of another project."""
        from . import publishing
        if (payload.get("owner") != self.owner or payload.get("device") != self.device
                or not {"kind", "action", "name", "owner", "device", "expires_at"} <= set(payload)
                or type(payload.get("client")) is not str or not lab.CLIENT.fullmatch(payload["client"])):
            raise ExecutionDenied("publish_request_invalid")
        try:
            if payload["action"] == publishing.PUBLISH:
                if payload["name"] != "%s.%s" % (payload.get("project"), payload.get("destination")):
                    raise publishing.PublishRefused("project_publish_invalid")
                publishing.check_publish(payload, self.dir)
                self._publish_source_allowed(payload)
            else:
                publishing.check_destination(payload)
        except publishing.PublishRefused as error:
            raise ExecutionDenied(error.code) from None
        if self.passkeys is None:
            raise ExecutionDenied("project_publish_unavailable")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("publish_request_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("publish_decision_unavailable")
        return payload

    def _check_forgejo_mirror_payload(self, payload):
        """Dev64-D: a private GitHub/GitLab copy made by this computer's Forgejo (add: token typed on the phone)."""
        from . import forgejo_mirrors
        if (payload.get("owner") != self.owner or payload.get("device") != self.device
                or not {"kind", "action", "name", "owner", "device", "expires_at"} <= set(payload)
                or type(payload.get("client")) is not str or not lab.CLIENT.fullmatch(payload["client"])):
            raise ExecutionDenied("forgejo_mirror_request_invalid")
        try:
            forgejo_mirrors.check(payload)
        except forgejo_mirrors.MirrorError as error:
            raise ExecutionDenied(error.code) from None
        if self.passkeys is None:
            raise ExecutionDenied("forgejo_mirror_unavailable")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("forgejo_mirror_request_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("forgejo_mirror_decision_unavailable")
        return payload

    def _check_forgejo_merge_payload(self, payload):
        """Dev64-B: merge one pull request on this computer's Forgejo (owner passkey; bound number, head and base)."""
        from . import forgejo_manage
        if (payload.get("owner") != self.owner or payload.get("device") != self.device
                or not {"kind", "action", "name", "owner", "device", "expires_at"} <= set(payload)
                or type(payload.get("client")) is not str or not lab.CLIENT.fullmatch(payload["client"])):
            raise ExecutionDenied("merge_request_invalid")
        try:
            body = forgejo_manage.check_merge(payload)
            forgejo_manage.require_binding(self.dir, body)
        except forgejo_manage.ManageError as error:
            raise ExecutionDenied(error.code) from None
        if self.passkeys is None:
            raise ExecutionDenied("forgejo_merge_unavailable")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("merge_request_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("forgejo_merge_decision_unavailable")
        return payload

    def _forgejo_member(self, project, client):
        """Dev64-B: the assistant may work on this project (its own private copy, or the built-in shared checkout)."""
        from .. import project_workspaces as pw
        from . import publishing
        if self.jobs is None or not publishing.valid_project(project):
            raise ExecutionDenied("not_a_member_of_this_project")
        try:
            names = [pw.private_name(project, client)]
        except ValueError:
            raise ExecutionDenied("not_a_member_of_this_project") from None
        if project in publishing.BUILT_IN:
            names.append(project)
        for name in names:
            try:
                path = self._workspace_path(name)
            except ExecutionDenied:
                continue
            if self.jobs.workspace_allowed(path, client):
                return
        raise ExecutionDenied("not_a_member_of_this_project")

    def _publish_source_allowed(self, payload):
        """The workspace must belong to the project AND be one the asking assistant may write (its own private copy,
        or a project folder the owner granted it)."""
        from . import publishing
        if self.jobs is None:
            raise publishing.PublishRefused("runner_not_available")
        try:
            path = self._workspace_path(payload["workspace"])
        except ExecutionDenied:
            raise publishing.PublishRefused("project_publish_workspace_not_in_project") from None
        if not self.jobs.workspace_allowed(path, payload["client"]):
            raise publishing.PublishRefused("workspace_not_authorized")
        return path

    def _project_publish(self, payload, data):
        from .. import repo_git
        from .repo_push import Transport
        if managed_activity.held(self.dir):
            return {"ok": False, "action": "project_publish", "stopped": "managed_activity_busy"}
        try:
            bundle = self.jobs.export_push(self._workspace_path(payload["workspace"]), payload["branch"],
                                           payload["commit"])
            Transport(self.dir).publish_project(bundle, data, payload["branch"], payload["commit"],
                                                payload["expected"])
        except (JobError, repo_git.WorkspaceError) as error:
            return {"ok": False, "action": "project_publish", "stopped": getattr(error, "code", "git_push_failed"),
                    "hint": "If the branch moved on the remote, ask again with its current commit as expected."}
        if payload["expected"] == "0" * 40:
            from . import publishing
            try:                                               # the creator of a new work/test branch owns it
                publishing.claim_branch(self.dir, payload["project"], payload["destination"], payload["branch"],
                                        payload["client"])
            except (OSError, vault.VaultError):
                pass                                           # unrecorded: later routine pushes simply ask the owner
        return {"ok": True, "action": "project_publish", "project": payload["project"],
                "destination": payload["destination"], "url": data["url"], "branch": payload["branch"],
                "commit": payload["commit"]}

    def _check_power_button_payload(self, payload):
        from . import power_button
        keys = self._RUNNER_KEYS | {"client", "mode"}
        if (set(payload) != keys or payload["owner"] != self.owner or payload["device"] != self.device
                or payload["name"] != "power-button" or type(payload["client"]) is not str
                or not lab.CLIENT.fullmatch(payload["client"])):
            raise ExecutionDenied("power_button_invalid")
        try:
            power_button.check(payload)
        except power_button.PowerButtonError as error:
            raise ExecutionDenied(error.code) from None
        if self.passkeys is None:
            raise ExecutionDenied("power_button_unavailable")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("power_button_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("power_button_decision_unavailable")
        return payload

    def _runtime_identity(self):
        from . import ollama_runtime
        from .. import local_ai_containment
        return ollama_runtime.running_executable(local_ai_containment.owner_systemctl(
            self.owner_uid, ["show", "--no-pager", "--property=MainPID", ollama_runtime.UNIT]))

    def _runtime_start(self):
        from . import ollama_runtime
        from .. import local_ai_containment
        from .. import resource_plan
        with self.runs._tx() as db:
            paused = automation_policy.current(db)["paused"]
        # Dev67: sized from runtime policy + the measured machine (no fixed 7G/9G/400%), and booked in the ONE
        # reservation ledger shared with runner jobs and lab guests. A long-running service keeps its booking until
        # the next start re-books it, so a stale booking can only refuse more work, never overcommit the machine.
        facts = (getattr(self, "resource_facts", None) or resource_plan.facts)()
        limits = resource_plan.local_ai_limits(self.policy_store(), facts)
        book = resource_plan.ledger_for(self.dir / "runtime-policy.json")
        approved = ollama_runtime.read_policy(self.dir)
        systemctl = lambda argv: local_ai_containment.owner_systemctl(self.owner_uid, argv)  # noqa: E731
        # Review 52b7225 (lock order): the ledger's startup probe takes Ledger._probe_lock and then _LOCAL_AI_LOCK, so it
        # must have run BEFORE this method takes _LOCAL_AI_LOCK; reserve() below then never waits for the probe lock.
        try:
            book._reconciled()
        except resource_plan.LedgerError as error:
            raise managed_activity.ActivityError("local_ai_" + error.code if not error.code.startswith("local_ai_")
                                                 else error.code) from None
        with _LOCAL_AI_LOCK:                                 # one booking decision at a time (review 18c5208)
            booked = False
            if approved is not None and not paused:        # unapproved or paused: start() refuses with its own reason
                # A running service keeps the booking it was admitted with (a smaller policy never shrinks what a live
                # process may use); one found running unbooked is adopted with its MEASURED limits, or as the whole
                # machine when they are unknown or unbounded. Only a PROVEN-stopped service (inactive AND no main
                # process) has its old booking released and a NEW launch admitted, all or nothing.
                stopped = self._local_ai_stopped(systemctl)
                if stopped is None:
                    raise managed_activity.ActivityError("local_ai_state_unverified")
                if not stopped:
                    if not book.holds("local_ai", "ollama"):
                        measured = self._local_ai_measured(systemctl, facts)
                        if measured is None:
                            raise managed_activity.ActivityError("local_ai_state_unverified")
                        book.adopt("local_ai", "ollama", cpus=measured["cpu_cores"],
                                   memory_mb=measured["memory_max_mb"])
                else:
                    book.release("local_ai", "ollama")
                    try:
                        book.reserve("local_ai", "ollama", cpus=limits["cpu_cores"],
                                     memory_mb=limits["memory_max_mb"], f=facts)
                    except resource_plan.LedgerError as error:
                        raise managed_activity.ActivityError("local_ai_" + error.code) from None
                    booked = True
            try:
                return ollama_runtime.start(
                    approved, systemctl=systemctl,
                    launch=lambda argv: local_ai_containment.owner_systemctl(self.owner_uid, argv, launch=True),
                    identity=self._runtime_identity, claim_held=managed_activity.held(self.dir), paused=paused,
                    root=self._runtime_root, limits=limits)
            except Exception:
                if booked and self._local_ai_stopped(systemctl) is True:
                    book.release("local_ai", "ollama")       # proven stopped; otherwise keep it (conservative)
                raise

    def _reconcile_local_ai(self):
        """Startup probe of the shared ledger: book a surviving local AI service before any admission, whether or not
        it is approved, paused or was started by an earlier installer run. True when settled, False when unknown."""
        from .. import local_ai_containment, resource_plan
        with _LOCAL_AI_LOCK:
            book = resource_plan.ledger_for(self.dir / "runtime-policy.json")
            if book.holds("local_ai", "ollama"):
                return True
            systemctl = lambda argv: local_ai_containment.owner_systemctl(self.owner_uid, argv)  # noqa: E731
            stopped = self._local_ai_stopped(systemctl)
            if stopped is None:
                return False
            if stopped:
                return True
            facts = (getattr(self, "resource_facts", None) or resource_plan.facts)()
            measured = self._local_ai_measured(systemctl, facts)
            if measured is None:
                return False
            book.adopt("local_ai", "ollama", cpus=measured["cpu_cores"], memory_mb=measured["memory_max_mb"])
            return True

    @staticmethod
    def _local_ai_stopped(systemctl):
        """True only when the fixed unit is proven stopped (inactive/failed/not loaded AND no main process), False when it
        runs or is changing state, None when that cannot be established."""
        from . import ollama_runtime
        try:
            state = ollama_runtime.unit_state(systemctl(ollama_runtime.SHOW))
            fields = dict(line.split("=", 1) for line in systemctl(
                ["show", "--no-pager", "--property=MainPID", ollama_runtime.UNIT]).splitlines() if "=" in line)
        except Exception:                                   # noqa: BLE001 - unknown is not proof
            return None
        pid = fields.get("MainPID", "").strip()
        if not re.fullmatch(r"[0-9]{1,10}", pid):
            return None
        if state["active"] in ("inactive", "failed"):
            return True if pid == "0" else None
        return False

    @staticmethod
    def _local_ai_measured(systemctl, facts):
        """The running unit's real MemoryMax and CPU quota. Review 18c5208: unknown or unbounded limits count as the WHOLE
        machine (a survivor may be uncontained), and None when even the machine size is unknown (admission stays shut)."""
        total, cpus = facts.get("memory_total_mb"), facts.get("cpus")
        if type(total) is not int or type(cpus) is not int or total < 1 or cpus < 1:
            fallback = None
        else:
            fallback = {"memory_max_mb": total, "cpu_cores": cpus}
        try:
            fields = dict(line.split("=", 1) for line in systemctl(
                ["show", "--no-pager", "--property=MemoryMax,CPUQuotaPerSecUSec", "stynpilot-local-ollama.service"]
            ).splitlines() if "=" in line)
            memory = fields.get("MemoryMax", "")
            quota = re.fullmatch(r"([0-9]{1,4}(?:\.[0-9]{1,6})?)s", fields.get("CPUQuotaPerSecUSec", ""))
            if not re.fullmatch(r"[0-9]{1,20}", memory) or quota is None:
                return fallback
            return {"memory_max_mb": max(1, -(-int(memory) // (1 << 20))),
                    "cpu_cores": max(1, -(-int(float(quota.group(1)) * 100) // 100))}
        except Exception:                                   # noqa: BLE001 - unreadable => conservative ceilings
            return fallback

    def _local_ai_runtime(self, payload):
        from . import ollama_runtime
        rid = payload_hash(payload)[0]
        if payload["mode"] == "revoke":
            return {"ok": True, "action": payload["action"], "mode": "revoke",
                    "removed": ollama_runtime.remove_policy(self.dir),
                    "note": "Future starts are refused; a running service keeps running until it is stopped."}
        ollama_runtime.verify_tree(payload["tree_sha256"], root=self._runtime_root,
                                   executable=payload["executable_sha256"])
        try:
            ollama_runtime.write_policy(self.dir, rid, payload["tree_sha256"], payload["executable_sha256"])
        except (OSError, vault.VaultError):
            raise managed_activity.ActivityError("local_ai_runtime_policy_write_failed") from None
        try:
            started = self._runtime_start()
        except managed_activity.ActivityError as error:
            started = {"started": False, "stopped": error.code}
        return {"ok": True, "action": payload["action"], "mode": "grant", "policy": "approved",
                "tree_sha256": payload["tree_sha256"], "start": started}

    _CONTAINMENT_RECORD = "local-ai-containment.json"

    def _containment_before(self, rid):
        """The values a containment run recorded BEFORE changing anything: from its finished run, or (after a crash or
        an unproven put-back) from the root-private record it wrote first. None if neither exists for ``rid``."""
        done = self.runs.status(rid)
        result = done.get("result") or {}
        if done["state"] == "done" and result.get("action") == CONTAIN and type(result.get("before")) is dict:
            return result["before"]
        try:
            record = json.loads(vault._read_private(self.dir / self._CONTAINMENT_RECORD, 4096))
        except (OSError, vault.VaultError, ValueError):
            return None
        if type(record) is dict and record.get("request_id") == rid and type(record.get("before")) is dict:
            return record["before"]
        return None

    def _local_ai_contain(self, payload):
        from .. import local_ai_containment as containment
        rid = payload_hash(payload)[0]

        def persist(before):
            try:
                vault._write_atomic(self.dir, self._CONTAINMENT_RECORD,
                                    json.dumps({"request_id": rid, "before": before}, sort_keys=True).encode(), mode=0o600)
            except (OSError, vault.VaultError):
                raise managed_activity.ActivityError("local_ai_containment_record_failed") from None
        try:
            if payload["action"] == UNCONTAIN:
                before = self._containment_before(payload["contain_request"])
                return {"ok": True, "action": UNCONTAIN, **containment.roll_back(self.owner_uid, before)}
            from .. import resource_plan
            done = containment.apply(self.owner_uid, persist=persist,
                                     limits=resource_plan.local_ai_limits(self.policy_store()))
        except managed_activity.ActivityError as error:
            if error.code in ("local_ai_containment_not_applied_restored", "local_ai_service_not_running",
                              "local_ai_containment_rollback_invalid", "local_ai_containment_record_failed",
                              "local_ai_containment_unverified_before_change") and payload["action"] == CONTAIN:
                return {"ok": False, "action": CONTAIN, "stopped": error.code, "changed_anything": False}
            raise
        return {"ok": True, "action": CONTAIN, "state": "contained", "limits": done["limits"], "before": done["before"]}

    _SHARE_KEYS = frozenset({"client", "recipient", "repository", "archive_id", "manifest_sha256", "days", "origin",
                             "authorization_profile"})

    def _check_share_payload(self, payload):
        if self.repositories is None or self.passkeys is None:
            raise ExecutionDenied("repository_authorization_unavailable")
        if (set(payload) != self._RUNNER_KEYS | self._SHARE_KEYS or payload["owner"] != self.owner
                or payload["device"] != self.device or payload["name"] != "archive-share"
                or type(payload["archive_id"]) is not str or type(payload["manifest_sha256"]) is not str
                or payload["archive_id"] != payload["manifest_sha256"][:32]):
            raise ExecutionDenied("repository_grant_invalid")
        try:
            self.repositories.validate_share(payload["client"], payload["recipient"], payload["repository"],
                                             payload["manifest_sha256"], payload["days"])
            expected = self.repositories.describe(payload["repository"])
        except repository_auth.AuthorizationError as error:
            raise ExecutionDenied(error.code) from None
        if any(payload[key] != value for key, value in expected.items()):
            raise ExecutionDenied("repository_authorization_profile_changed")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("repository_grant_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("repository_grant_decision_unavailable")
        return payload

    def _check_owner_stop(self, payload):
        """Dev62.1: the owner stops a stalled release or a running release build from the phone (one tap)."""
        keys = self._RUNNER_KEYS | {"client", "target_kind", "target"}
        if (set(payload) != keys or payload["owner"] != self.owner or payload["device"] != self.device
                or type(payload["client"]) is not str or not lab.CLIENT.fullmatch(payload["client"])
                or payload["target_kind"] not in ("release", "build") or type(payload["target"]) is not str
                or not re.fullmatch(r"[0-9a-f]{64}" if payload["target_kind"] == "release" else r"[0-9a-f]{40}",
                                    payload["target"])
                or payload["name"] != "%s-%s" % (payload["target_kind"], payload["target"][:12])):
            raise ExecutionDenied("owner_stop_invalid")

    def _owner_stop(self, payload):
        """Stopping never makes a change happen, and refuses whatever it cannot do safely (a release that may already be
        public, a build whose state is uncertain); the result says exactly what happened."""
        try:
            if payload["target_kind"] == "release":
                return dict(self.release_abandon(payload["target"], by="owner"), action=OWNER_STOP)
            return dict(self.release_build_cancel(payload["target"], by_owner=True), ok=True, action=OWNER_STOP)
        except ExecutionDenied as refused:
            return {"ok": False, "action": OWNER_STOP, "stopped": refused.code, "changed_anything": False}

    def runner_admin(self, payload, proof_token, challenge):
        """Execute owner-approved runner changes through the single proof gate."""
        if type(payload) is dict and payload.get("action") == OWNER_STOP:
            self._check_owner_stop(payload)
            rid = self._decide(payload, proof_token, challenge, "approve", "runner")
            result = self._owner_stop(payload)
            self._record_result(rid, "done" if result["ok"] else "failed", result)
            return result
        if type(payload) is dict and payload.get("action") == "software_profile":
            return self._software_profile_admin(payload, proof_token, challenge)
        if type(payload) is dict and payload.get("action") == service_profiles.ACTION:
            self._check_service_profile(payload)
            rid = self._decide(payload, proof_token, challenge, "approve", "runner")
            try:
                result = self.services.apply(payload, rid)
            except service_profiles.ProfileError as denied:
                result = {"ok": False, "stopped": denied.code, "changed_anything": False}
            self._record_result(rid, "done" if result["ok"] else "failed", result)
            return result
        if type(payload) is dict and payload.get("action") in ("desktop_app_profile", "hardware_profile",
                                                                "adapter_profile", *self._fixed_books):
            book = self._grant_book_for(payload["action"])
            {"desktop_app_profile": self._check_desktop_profile, "hardware_profile": self._check_hardware_profile,
             "adapter_profile": self._check_adapter_profile}.get(payload["action"], self._check_fixed_book)(payload)
            rid = self._decide(payload, proof_token, challenge, "approve", "runner")
            try:
                result = book.apply(payload, rid)
            except service_profiles.ProfileError as denied:
                result = {"ok": False, "stopped": denied.code, "changed_anything": False}
            self._note_owner_grant(payload, result)
            self._record_result(rid, "done" if result["ok"] else "failed", result)
            return result
        if type(payload) is dict and payload.get("action") == "system_service_profile":
            self._check_system_service_profile(payload)
            rid = self._decide(payload, proof_token, challenge, "approve", "runner")
            try:
                result = self.system_services.apply(payload, rid)
            except service_profiles.ProfileError as denied:
                result = {"ok": False, "stopped": denied.code, "changed_anything": False}
            self._record_result(rid, "done" if result["ok"] else "failed", result)
            return result
        if type(payload) is dict and payload.get("action") == APT_RECOVERY:
            return self._recover_apt_request(payload, proof_token, challenge)
        if type(payload) is dict and payload.get("action") == "foreign_recovery":
            return self._recover_foreign_request(payload, proof_token, challenge)
        if type(payload) is dict and payload.get("action") == automation_policy.ACTION:
            self._check_automation_pause(payload)
            rid = self._decide(payload, proof_token, challenge, "approve", "runner")
            try:
                result = automation_policy.apply(self.runs, payload, rid)
                if result["paused"] and self.npm_plans is not None:
                    result["npm_cancel_requested"] = self.npm_plans.cancel_active()
            except service_profiles.ProfileError as denied:
                result = {"ok": False, "stopped": denied.code, "changed_anything": False}
            self._record_result(rid, "done" if result["ok"] else "failed", result)
            return result
        if type(payload) is dict and payload.get("action") == "software_publisher" and payload.get("mode") == "revoke":
            from .software_profiles import ProfileError
            self._check_payload(payload)
            rid = self._decide(payload, proof_token, challenge, "approve", "runner")
            try:
                result = self._runner_do(payload)
            except ProfileError as denied:
                result = {"ok": False, "stopped": denied.code, "changed_anything": False}
            self._record_result(rid, "done" if result["ok"] else "failed", result)
            return result
        if type(payload) is dict and payload.get("action") in gitlab_service.SECRET_ACTIONS:
            raise ExecutionDenied("repository_credential_requires_phone")
        fence = nullcontext()
        if type(payload) is dict and payload.get("action") == "settle_inference":
            if self.inference_settlement_fence is None:
                raise ExecutionDenied("inference_fence_unavailable")
            fence = self.inference_settlement_fence()
        if type(payload) is dict and payload.get("action") == batch.ACTION:
            return self._batch_admin(payload, proof_token, challenge)
        try:
            with fence:
                self._check_payload(payload)
                self._no_other_change(repository_action=payload["action"] in
                                      repository_auth.ACTIONS | gitlab_service.ACTIONS | {repository_auth.SHARE})
                rid = self._decide(payload, proof_token, challenge, "approve", "runner")
                try:
                    result = self._runner_do(payload)
                except (JobError, runner_policy.RunnerError, managed_activity.ActivityError, lab.LabError,
                        repository_auth.AuthorizationError) as stopped:
                    result = {"ok": False, "stopped": stopped.code, "changed_anything": None, "action": payload["action"]}
                    if payload["action"] == "deckplay_checkout" and stopped.code in (
                            "checkout_outcome_unverified", "projects_helper_timed_out", "deckplay_checkout_quiescence_unverified"):
                        self._attention(rid, None, stopped.code, "Check the DeckPlay workspace and receipt before retrying.")
                        result["needs_owner_intervention"] = True
                    if payload["action"] in (CONTAIN, UNCONTAIN) and stopped.code in (
                            "local_ai_containment_rollback_unverified", "local_ai_containment_unverified"):
                        self._attention(rid, None, stopped.code,
                                        "Check the Ollama service limits (systemctl --user show stynpilot-local-ollama).")
                        result["needs_owner_intervention"] = True
                except Exception as error:
                    result = {"ok": False, "stopped": "unexpected_%s" % type(error).__name__, "changed_anything": None,
                              "action": payload["action"]}
                state = "needs_owner_intervention" if result.get("needs_owner_intervention") else "done" if result.get("ok") else "failed"
                self._record_result(rid, state, result)
                return result
        except managed_activity.ActivityError as error:
            raise ExecutionDenied(error.code) from None

    def _deckplay_publish(self, payload):
        from .. import repo_git
        from .repo_push import Transport
        if managed_activity.held(self.dir):
            raise JobError("managed_activity_busy")
        path = self._workspace_path("deckplay-hq")
        recorded = self.runs.status(payload["checkout_request"])["result"]
        branch, expected = payload["branch"], payload["expected_remote"]
        try:
            work = self.jobs.export_push(path, branch, payload["work_commit"])
        except repo_git.WorkspaceError as error:
            raise JobError(error.code) from None
        staged = self.jobs.deckplay_publication(path, payload["client"], payload["plan"], payload["plan_sha256"],
                                                recorded["snapshot_commit"], branch, payload["work_commit"],
                                                payload["work_tree"], expected, work)
        if staged["tree"] != payload["work_tree"] or staged["parent"] != payload["plan"]["source_commit"]:
            raise JobError("deckplay_publication_provenance_changed")       # before anything leaves the computer
        try:
            Transport(self.dir).publish_deckplay(staged["bundle"], branch, staged["commit"], expected, staged["tree"],
                                                 staged["parent"], payload["anchor_ref"], destination="github")
        except repo_git.WorkspaceError as error:
            raise JobError(error.code) from None
        return {"ok": True, "action": PUBLISH, "repository": "deckplay-github", "branch": branch,
                "commit": staged["commit"], "state": "published"}

    _STEP_FAILURES = (JobError, runner_policy.RunnerError, managed_activity.ActivityError, lab.LabError,
                      repository_auth.AuthorizationError)

    def _batch_admin(self, payload, proof_token, challenge):
        """One passkey approval, then each step in order: re-validated, recorded, run, recorded. Stops at the first
        failure; a re-approval of the same manifest resumes after the last finished step."""
        steps = payload.get("operations") if type(payload) is dict else None
        if type(steps) is list and batch.installs(steps):
            # A batch of catalog installs holds the operation lock for the whole batch, exactly as one install does.
            try:
                with statelock.operation(self.dir):
                    return self._batch_locked(payload, proof_token, challenge)
            except statelock.Busy:
                raise ExecutionDenied("a_backup_or_restore_is_running_try_again") from None
        return self._batch_locked(payload, proof_token, challenge)

    def _install_step(self, single, review, batch_id):
        """One catalog install inside an approved batch: the single-install checks and change, under that step's own
        request ID (its download folder and rollback ledger entry). ``_install_apt`` raises only before the machine
        can change; every failure after that point is returned by ``_recover`` with its proven state."""
        content = self._check_install_payload(single)
        rid = payload_hash(single)[0]
        try:
            result = self._install_apt(rid, content, reviewed_hashes=review["hashes"],
                                       elevated=review["elevated"], apt_policy=review["apt_policy"], approval_run=batch_id)
        except ExecutionDenied as stopped:
            return {"ok": False, "stopped": stopped.code, "changed_anything": False, "software": content["software"]}
        finally:
            shutil.rmtree(self.dir / "downloads" / rid, ignore_errors=True)
        return {**result, "software": content["software"]}

    def _batch_locked(self, payload, proof_token, challenge):
        try:
            self._check_payload(payload)
            steps = payload["operations"]
            self._no_other_change(repository_action=batch.touches_repositories(steps))
            files = self.runs.package_review(challenge) if batch.installs(steps) else {}
            rid = self._decide(payload, proof_token, challenge, "approve", "runner")
            manifest, results, stopped, unverified = batch.manifest_digest(steps), [], None, False
            for index, step in enumerate(steps):
                single = batch.step_payload(step, payload["expires_at"])
                if stopped is not None:
                    results.append({"step": index + 1, "action": batch.step_action(step), "state": "not_run"})
                    continue
                if self.runs.batch_step(manifest, index)["state"] == "done":
                    results.append({"step": index + 1, "action": batch.step_action(step), "state": "already_done"})
                    continue
                try:
                    self._check_payload(single)              # the state may have changed since the owner approved
                except ExecutionDenied as refused:
                    stopped = refused.code
                    results.append({"step": index + 1, "action": batch.step_action(step), "state": "refused", "stopped": refused.code})
                    continue
                if batch.step_action(step) == "repo_push" and managed_activity.held(self.dir):
                    # known before anything is sent: stop without marking the step started (safe to resume)
                    stopped = "managed_activity_busy"
                    results.append({"step": index + 1, "action": batch.step_action(step), "state": "refused", "stopped": stopped})
                    continue
                self.runs.batch_step_start(manifest, index, rid)
                try:
                    result = self._install_step(single, files[str(index)], rid) if batch.is_install(step) else self._runner_do(single)
                except Exception as error:      # after dispatch: never assumed harmless (e.g. a push whose reply was lost)
                    code = getattr(error, "code", None)
                    result = {"ok": False, "changed_anything": None, "action": batch.step_action(step),
                              "stopped": code if isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,80}", code)
                              else "unexpected_%s" % type(error).__name__}
                public = batch.public_result(result)
                state = batch.classify(result)
                self.runs.batch_step_finish(manifest, index, state, public)
                results.append({"step": index + 1, "action": batch.step_action(step), "state": state, "result": public})
                if state != "done":
                    stopped = public.get("stopped") or "batch_step_outcome_unverified"
                    unverified = unverified or state == "unverified"
            done = sum(1 for row in results if row["state"] in ("done", "already_done"))
            outcome = {"ok": stopped is None, "action": batch.ACTION, "steps": results, "completed": done,
                       "total": len(steps), "manifest_sha256": manifest}
            if stopped is not None:
                outcome.update(stopped=stopped, changed_anything=done > 0 or None, resumable=not unverified)
                if unverified:
                    # Its effect is unknown: this manifest will not run that step again. The owner (or an assistant,
                    # read-only) checks what happened; remaining work is filed as a new, different request.
                    outcome["needs_owner_intervention"] = True
            self._record_result(rid, "done" if stopped is None else "failed", outcome)
            return outcome
        except managed_activity.ActivityError as error:
            raise ExecutionDenied(error.code) from None

    def repository_credential_install(self, payload, proof_token, challenge, credential):
        from ..repo_git import WorkspaceError
        from .repo_push import Transport, credential_digest
        if type(payload) is not dict or payload.get("kind") != "runner" or payload.get("action") not in gitlab_service.SECRET_ACTIONS:
            raise ExecutionDenied("repository_credential_not_expected")
        self._check_payload(payload)
        service = payload["action"] == gitlab_service.INSTALL
        self._no_other_change(repository_action=service)
        try:
            from . import mirror
            digest = mirror.credential_validator(payload["action"])(credential)
        except WorkspaceError as error:
            raise ExecutionDenied(error.code) from None
        rid = self._decide(payload, proof_token, challenge, "approve", "runner", credential_sha256=digest)
        if service:
            from .private_floor import FloorError
            try:
                self._install_private_floor()
                details = self.repositories.change_service(payload["purpose"], payload["generation"], token=credential)
                result = {"ok": True, "action": gitlab_service.INSTALL, **details}
            except (FloorError, repository_auth.AuthorizationError, OSError, vault.VaultError) as error:
                result = {"ok": False, "stopped": getattr(error, "code", "repository_credential_write_unverified")}
            self._record_result(rid, "done" if result["ok"] else "failed", result)
            return result
        if payload["action"] == "publish_destination":
            from . import publishing
            try:
                generation = publishing.save(self.dir, publishing.check_destination(payload), credential)
                result = {"ok": True, "action": "publish_destination", "project": payload["project"],
                          "destination": payload["destination"], "generation": generation, "configured": True}
            except publishing.PublishRefused as error:
                result = {"ok": False, "stopped": error.code}
            except (OSError, vault.VaultError, ValueError):
                result = {"ok": False, "stopped": "repository_credential_write_unverified"}
            self._record_result(rid, "done" if result["ok"] else "failed", result)
            return result
        if payload["action"] == "forgejo_mirror_add":
            from . import forgejo_mirrors
            try:
                result = {"ok": True, "action": payload["action"],
                          **forgejo_mirrors.add(self.dir, forgejo_mirrors.check(payload), credential)}
            except forgejo_mirrors.MirrorError as error:
                result = {"ok": False, "action": payload["action"], "stopped": error.code}
            except (OSError, vault.VaultError, ValueError):
                result = {"ok": False, "action": payload["action"], "stopped": "forgejo_mirror_record_unverified"}
            self._record_result(rid, "done" if result["ok"] else "failed", result)
            return result
        if payload["action"] == "mirror_destination":
            from . import mirror
            try:
                mirror.save_pi(self.dir, payload["url"], credential)
                result = {"ok": True, "action": "mirror_destination", "destination": "pi", "configured": True}
            except (mirror.MirrorRefused, OSError, vault.VaultError, ValueError):
                result = {"ok": False, "stopped": "repository_credential_write_unverified"}
            self._record_result(rid, "done" if result["ok"] else "failed", result)
            return result
        target = Transport(self.dir).credential_for(payload["name"])
        try:
            vault._write_atomic(target.parent, target.name, credential.encode("ascii"), mode=0o600)
        except (OSError, vault.VaultError):
            result = {"ok": False, "stopped": "repository_credential_write_unverified"}
        else:
            result = {"ok": True, "action": "repo_credential", "repository": payload["repository"], "configured": True}
        self._record_result(rid, "done" if result["ok"] else "failed", result)
        return result

    def _workspace_path(self, name):
        if type(name) is not str or not self._NAME.fullmatch(name) or self.jobs.projects_dir is None:
            raise ExecutionDenied("workspace_name_invalid")
        return os.path.join(self.jobs.projects_dir, name)

    def _grant_book_for(self, action):
        """Dev46: the book that applies a scoped grant (also used for grants inside a batch)."""
        books = {"service_profile": self.services, "system_service_profile": self.system_services,
                 "desktop_app_profile": self.desktop, "hardware_profile": self.hardware}
        books.update({name: entry[0] for name, entry in self._fixed_books.items()})
        books["adapter_profile"] = self.adapters
        return books.get(action)

    def _runner_do(self, payload):
        action = payload["action"]
        if action == "policy_envelope":
            from .. import runtime_policy
            try:
                result = self.policy_store().set_envelope(payload["envelopes"], approval=payload_hash(payload)[0],
                                                          expected_version=payload["expected_version"],
                                                          reason=payload["reason"])
            except runtime_policy.PolicyError as error:
                return {"ok": False, "stopped": error.code, "changed_anything": False, "action": action}
            return {"ok": True, "action": action, "changed_anything": bool(result["changed"]),
                    "version": result["version"], "changed": result["changed"]}
        if action in batch.GRANT_ACTIONS:
            book = self._grant_book_for(action)
            if book is None:
                return {"ok": False, "stopped": action + "_unavailable", "changed_anything": False}
            try:
                applied = {**book.apply(payload, payload_hash(payload)[0]), "action": action}
                self._note_owner_grant(payload, applied)          # batch steps; self-grants are skipped inside
                return applied
            except service_profiles.ProfileError as denied:
                return {"ok": False, "stopped": denied.code, "changed_anything": False, "action": action}
        if action == "software_publisher":
            return self.software_artifacts.grant(payload, payload_hash(payload)[0])
        if action == "software_profile":
            from .software_profiles import ProfileError
            try:
                return {**self.software_profiles.apply(payload, payload_hash(payload)[0]), "action": action,
                        "client": payload["client"]}
            except ProfileError as denied:
                return {"ok": False, "stopped": denied.code, "changed_anything": False, "action": action}
        if action == gitlab_service.REVOKE:
            return {"ok": True, "action": action,
                    **self.repositories.change_service(payload["purpose"], payload["generation"])}
        if action in ("repository_authorize", "deckplay_checkout", PUBLISH, repository_auth.SHARE) or (
                action == "workspace_access" and payload["workspace_clients"]):
            from .private_floor import FloorError
            try:
                self._install_private_floor()
            except FloorError as error:
                raise JobError(error.code) from None
        if action in repository_auth.ACTIONS:
            return self.repositories.apply(action, payload["client"], payload["repository"], payload["operations"],
                                           payload["days"], payload_hash(payload)[0])
        if action == repository_auth.SHARE:
            return self.repositories.share(payload["client"], payload["recipient"], payload["repository"],
                                           payload["manifest_sha256"], payload["days"], payload_hash(payload)[0])
        if action == "lab_enroll":
            return self.lab.enroll(payload["client"])
        if action == "project_access":
            from .private_floor import FloorError
            if payload["workspace_clients"]:
                try:
                    self._install_private_floor(project=True)
                except FloorError as error:
                    raise JobError(error.code) from None
            result = self.jobs.set_project_grant(payload["name"], payload["workspace_clients"], payload["workspace_revision"])
            return {"ok": True, "action": action, **result}
        if action == "workspace_access":
            self.jobs.set_workspace_clients(self._workspace_path("deckplay-hq"), payload["workspace_clients"],
                                            payload["workspace_revision"])
            return {"ok": True, "action": action, "workspace": "deckplay-hq"}
        if action == "deckplay_checkout":
            if managed_activity.held(self.dir):
                raise JobError("managed_activity_busy")
            plan = payload["plan"]
            name, client = payload["name"], payload["client"]
            path = self._workspace_path(name)
            private = name != "deckplay-hq"
            if private:
                # Persist the downgrade barrier BEFORE enrolling or copying any private data.
                try:
                    self._install_private_floor(project=True)
                except FloorError as error:
                    raise JobError(error.code) from None
                if not any(row["path"] == path for row in self.jobs.workspaces()):
                    self.jobs.enroll(path)
            result = self.jobs.deckplay_snapshot(path, client,
                                                 plan["archive_id"], plan["ref"], plan["source_commit"], payload["plan_sha256"])
            if private:
                self.jobs.record_deckplay_private(path, client, result["receipt"]["snapshot_commit"])
            else:
                self.jobs.set_workspace_clients(path, payload["workspace_clients"], payload["workspace_revision"])
            receipt = result["receipt"]
            return {"ok": True, "action": action, "workspace": name,
                    "source_commit": plan["source_commit"], "source_tree": plan["source_tree"],
                    "plan_sha256": payload["plan_sha256"], "snapshot_commit": receipt["snapshot_commit"]}
        if action == PUBLISH:
            return self._deckplay_publish(payload)
        if action in (CONTAIN, UNCONTAIN):
            return self._local_ai_contain(payload)
        if action == "local_ai_runtime":
            return self._local_ai_runtime(payload)
        if action in ("project_publish", "publish_destination_remove"):
            from . import publishing
            try:
                if action == "project_publish":
                    return self._project_publish(payload, publishing.check_publish(payload, self.dir))
                removed = publishing.remove(self.dir, publishing.check_destination(payload))
                return {"ok": True, "action": action, "removed": removed}
            except publishing.PublishRefused as error:
                return {"ok": False, "action": action, "stopped": error.code, "changed_anything": False}
        if action == "power_button":
            from . import power_button
            try:
                return power_button.apply(payload["mode"], folder=self.power_button_folder)
            except (power_button.PowerButtonError, OSError) as error:
                return {"ok": False, "action": action, "stopped": getattr(error, "code", "power_button_write_failed"),
                        "changed_anything": False}
        if action == "power_change":
            # Dev46: quiet check and fence write in the same exclusive approving admission (review R2).
            from . import power
            from .. import inference_settlement
            request_id = payload_hash(payload)[0]
            self._power_quiet(request_id)
            try:
                return {"ok": True, "action": action,
                        **power.arm(self.dir, request_id, payload, inference_settlement.boot_id())}
            except power.PowerError as error:
                raise managed_activity.ActivityError(error.code) from None
        if action == "board_enroll":
            return {"ok": True, "action": action, "client": payload["client"], "state": "approved"}
        if action == "foreign_install":
            return self._foreign_install(payload)
        if action == "tool_install":
            from . import tools
            try:
                done = (tools.install_opencode if payload["name"] == "opencode" else tools.install_browser)()
            except (tools.ToolError, OSError) as error:
                # Publication is one rename at the very end; any failure before it leaves the previous state.
                return {"ok": False, "action": action, "stopped": getattr(error, "code", "tool_install_failed"),
                        "changed_anything": False}
            return {"ok": True, "action": action, "tool": payload["name"], **done}
        if action == "forgejo_merge":
            from . import forgejo_manage
            try:
                return {"ok": True, "action": action, **forgejo_manage.merge(self.dir, forgejo_manage.check_merge(payload))}
            except forgejo_manage.ManageError as error:
                return {"ok": False, "action": action, "stopped": error.code, "changed_anything": False}
        if action == "forgejo_mirror_remove":
            from . import forgejo_mirrors
            try:
                return {"ok": True, "action": action, **forgejo_mirrors.remove(self.dir, payload["project"],
                                                                              payload["target"])}
            except forgejo_mirrors.MirrorError as error:
                return {"ok": False, "action": action, "stopped": error.code}
        if action == "repository_mirror_sync":
            from . import mirror
            from .repo_push import Transport
            if managed_activity.held(self.dir):
                raise JobError("managed_activity_busy")
            try:
                result = mirror.run(payload, self.dir, self.repositories, Transport(self.dir))
            except mirror.MirrorRefused as error:      # raised only before the sandbox started: nothing was pushed
                return {"ok": False, "action": action, "stopped": error.code, "changed_anything": False}
            if not result["ok"] and result["changed_anything"] is None:
                self._attention(payload_hash(payload)[0], None, result["stopped"],
                                "A mirror may have been updated. Compare the GitLab/Pi branches with GitHub before retrying.")
                result["needs_owner_intervention"] = True
            return result
        if action == "repo_push":
            from .. import repo_git
            from .repo_push import Transport
            if managed_activity.held(self.dir):
                raise JobError("managed_activity_busy")
            commit, branch = payload["commit"], payload["branch"]
            try:
                bundle = self.jobs.export_push(self._workspace_path(repo_git.WORKSPACE), branch, commit)
                Transport(self.dir).publish(bundle, branch, commit, payload["expected_remote"])
            except repo_git.WorkspaceError as error:
                raise JobError(error.code) from None
            return {"ok": True, "action": action, "repository": payload["repository"], "branch": branch, "commit": commit}
        if action == "setup":
            info = self.jobs.setup()
            test = self.jobs.selftest()
            return {"ok": True, "action": "setup", "runner_user": info["runner_user"], "enabled": True,
                    "selftest": self._safe_selftest(test)}
        if action == "settle_inference":
            from ..inference_settlement import stop_and_verify
            # The exact claim and passkey were checked under exclusive admission.
            if managed_activity.current(self.dir) != {"kind": "inference", "job_id": payload["name"]}:
                raise managed_activity.ActivityError("activity_claim_changed")
            stop_and_verify(self.owner_uid)
            managed_activity.finish(self.dir, "inference", payload["name"])
            from ..inference_settlement import unbind
            _best_effort(unbind, self.dir)
            return {"ok": True, "action": action, "service_stopped": True}
        path = self._workspace_path(payload["name"])
        if action == "enroll":
            from .. import project_workspaces as pw
            if pw.reserved(payload["name"]) and pw.project_for(payload["name"]) != pw.STYNPILOT:
                raise JobError("private_project_checkout_approval_required")
            done = self.jobs.enroll(path)           # the owner-side helper creates the folder if needed; root never touches the home
            return {"ok": True, "action": "enroll", "workspace": payload["name"], "entries": done["entries"],
                    "skipped": done["skipped"]}
        self.jobs.unenroll(path)
        return {"ok": True, "action": "unenroll", "workspace": payload["name"]}

    @staticmethod
    def _safe_selftest(state):
        return {"ok": state.get("ok") is True, "ran": bool(state.get("ran")), "passed": list(state.get("passed", [])),
                "failed": list(state.get("failed", [])), "unverified": list(state.get("unverified", [])),
                "diagnostics": clean_diagnostics(state.get("diagnostics")),
                "version": str(state.get("version", ""))[:40], "at": state.get("at")}

    def _settlement_evidence(self, job_id, *, deadline, finishing):
        """Dev45 review B1: positive evidence that EVERYTHING the exact claim covers is quiet.

        Text claim: the model server is idle (or the claim is from a previous boot). Coding claim: additionally the bound
        coding job is natively proven stopped; an id that never started is durably recorded as settled (only when
        finishing, under exclusive admission) so a delayed start can never run. Never cancels a live job. A claim with
        no valid binding (older builds) is refused here; the owner passkey settlement remains for it.
        """
        from ..inference_settlement import binding, previous_boot, verify_idle, record_evidence, IdleUnverified
        record = binding(self.dir, job_id)
        if record is None:
            raise ExecutionDenied("inference_claim_unbound_needs_owner_settlement")
        outcome = None
        if record["coding_job_id"] is not None:
            coding = record["coding_job_id"]
            if self.jobs is None:
                raise ExecutionDenied("runner_not_available")
            try:
                state = self.jobs.coding_state(coding)
            except JobError as error:
                if error.code != "unknown_job":
                    raise ExecutionDenied(error.code) from None
                state = None
            if state is not None and state.get("stopped") is not True:
                _best_effort(record_evidence, self.dir, job_id, {"reason": "coding_job_active", "samples": 0})
                raise ExecutionDenied("coding_job_not_proven_stopped")
            if finishing and (state is None or state["state"] == "running"):
                # Never started: record it settled. Running but proven stopped: record the loss. Not a force-stop.
                if self.jobs.settle(coding).get("stopped") is not True:
                    raise ExecutionDenied("coding_job_not_proven_stopped")
            outcome = "coding_job_stopped"
        if previous_boot(record):
            return {"reason": None, "outcome": "previous_boot", "samples": 0}
        try:
            evidence = verify_idle(self.owner_uid) if deadline is None else verify_idle(self.owner_uid, deadline=deadline)
        except IdleUnverified as unverified:
            _best_effort(record_evidence, self.dir, job_id, unverified.evidence)
            raise
        return evidence if outcome is None else dict(evidence, coding=outcome)

    def runner_call(self, call, args, *, confirm=None):
        """GREEN runner operations (owner-only socket, no approval): refused while an upgrade runs."""
        if type(call) is not str or type(args) is not dict:
            raise ExecutionDenied("runner_call_invalid")
        if call == "network_policy_snapshot":
            if args:
                raise ExecutionDenied("runner_call_invalid")
            store = getattr(self, "policy_store", None)
            if not callable(store):
                raise ExecutionDenied("network_policy_unavailable")
            return store().describe(category="network")
        if call == "automation_status":
            if args:
                raise ExecutionDenied("automation_pause_invalid")
            return automation_policy.status(self.runs)
        if call == "automation_pause_now":
            # Dev64-F (owner decision 2026-12-03): pausing is a safety action, GREEN for any enrolled assistant. Only
            # PAUSE: resuming stays the owner's passkey (automation.request-pause mode resume). Recorded by who asked.
            client = args.get("client") if type(args) is dict else None
            if set(args) != {"client"} or type(client) is not str or not lab.CLIENT.fullmatch(client):
                raise ExecutionDenied("automation_pause_invalid")
            with self.runs._tx() as db:
                state = automation_policy.current(db)
            if state["paused"]:
                return {"ok": True, "paused": True, "revision": state["revision"], "already_paused": True}
            payload = {"mode": "pause", "revision": state["revision"]}
            try:
                result = automation_policy.apply(self.runs, payload, "green-pause:" + client)
            except service_profiles.ProfileError as error:
                raise ExecutionDenied(error.code) from None
            if self.npm_plans is not None:
                result["npm_cancel_requested"] = self.npm_plans.cancel_active()
            return result
        if call == "inference_fence_identity":
            if args or self.inference_settlement_fence is None:
                raise ExecutionDenied("inference_fence_unavailable")
            from .. import inference_fence
            try:
                return inference_fence.attest(self.owner_uid)
            except (OSError, KeyError, managed_activity.ActivityError) as error:
                raise ExecutionDenied(getattr(error, "code", "inference_fence_unavailable")) from None
        if call == "workspace_fence_identity":
            # Dev51: the owner service cannot see root ownership through its user namespace (workspace_fence.owner).
            if args or self.jobs is None:
                raise ExecutionDenied("workspace_edit_fence_unavailable")
            from .. import workspace_fence
            try:
                return workspace_fence.attest(self.owner_uid)
            except (OSError, KeyError, managed_activity.ActivityError) as error:
                raise ExecutionDenied(getattr(error, "code", "workspace_edit_fence_unavailable")) from None
        if call in {"user_service_change", "software_install_routine", "software_artifact_change",
                    "deps_fetch_npm", "lab_fetch", "lab_start", "run", "coding_run", "inference_claim",
                    "local_ai_runtime_start"}:
            with self.runs._tx() as db:
                if automation_policy.current(db)["paused"]:
                    raise ExecutionDenied("delegated_automation_paused")
        if call == "apt_recovery_status":
            if set(args) != {"failed_request"}:
                raise ExecutionDenied("apt_recovery_invalid")
            return self._apt_recovery_context(args["failed_request"])[2]
        if call in ("user_service_list", "user_service_status", "user_service_profile", "user_service_targets",
                    "user_service_change"):
            return self._user_services(call, args, confirm)
        if call in ("system_service_profile", "system_service_targets", "system_service_change"):
            return self._system_services(call, args, confirm)
        if call in ("desktop_app_profile", "desktop_app_targets", "desktop_app_admit", "desktop_app_record"):
            return self._desktop_apps(call, args, confirm)
        if call in ("hardware_profile", "hardware_admit", "hardware_record", "hardware_root_set"):
            return self._hardware(call, args, confirm)
        if call == "container_digest":
            if type(args) is not dict or set(args) != {"target"}:
                raise ExecutionDenied("container_request_invalid")
            try:
                return {"sha256": self._container_digest(args["target"])}
            except service_profiles.ProfileError as error:
                raise ExecutionDenied(error.code) from None
        if call in ("adapter_profile", "adapter_admit", "adapter_record", "adapter_root_run"):
            return self._adapter_call(call, args, confirm)
        if call == "screen_input":
            return self._screen_input(args, confirm)
        if call in ("wol_root", "fan_set", "fan_status", "fan_restore"):
            return self._root_device_call(call, args, confirm)
        if call in ("foreign_list", "foreign_uninstall", "foreign_recovery_status", "safe_install_root", "safe_install_profile"):
            return self._foreign_call(call, args, confirm)
        if re.fullmatch(r"(flatpak|container|vm|wol|toolchain|fan|screen)_(profile|admit|record)", str(call)):
            action = call.split("_", 1)[0] + "_profile"
            return self._fixed_book_call(action, call.split("_", 1)[1], args, confirm)
        if call in ("software_artifact_change", "software_artifact_status", "software_publisher_revision"):
            from .software_profiles import CLIENT, ProfileError
            client = args.get("client")
            keys = {"client", "publisher"} if call == "software_publisher_revision" else {"client", "publisher", "name"}
            if call == "software_artifact_change":
                keys |= {"mode", "manifest", "signature"}
            if set(args) != keys or type(client) is not str or not CLIENT.fullmatch(client):
                raise ExecutionDenied("software_artifact_request_invalid")
            try:
                if call == "software_publisher_revision":
                    return {"revision": self.software_artifacts.revision(args["publisher"])}
                if call == "software_artifact_status":
                    return self.software_artifacts.status(args["publisher"], args["name"])
                if confirm is None:
                    raise ExecutionDenied("software_dispatch_confirmation_required")
                self._no_other_change()
                fields = {key: args[key] for key in ("manifest", "signature")}
                return self.software_artifacts.change(args["mode"], client, args["publisher"], args["name"], confirm, **fields)
            except (ProfileError, OSError) as error:
                raise ExecutionDenied(getattr(error, "code", "software_artifact_unavailable")) from None
        if call in ("software_install_routine", "software_profile_status", "software_profile_history"):
            from .software_profiles import CLIENT
            client = args.get("client")
            keys = {"client", "packages"} if call == "software_install_routine" else {"client"}
            if set(args) != keys or type(client) is not str or not CLIENT.fullmatch(client):
                raise ExecutionDenied("software_profile_invalid")
            if call == "software_install_routine":
                try:
                    return self.install_routine(client, args["packages"], confirm=confirm)
                except statelock.Busy as error:
                    raise ExecutionDenied(error.code) from None
            if call == "software_profile_history":
                return self.software_profiles.history(client)
            return {**self.software_profiles.status(client), "apt_policy": apt.policy_fingerprint(self.run)}
        if call in POLICY_CALLS:
            return self._policy_call(call, args)
        if call in POOL_CALLS:
            return self._pool_call(call, args)
        if call in lab.CALLS:
            return self._lab_call(call, args)
        if call in archive_jobs.CALLS:
            return self._archive_call(call, args)
        if call == "mirror_plan":
            return self._mirror_plan(args)
        if call in ("power_status", "power_cancel"):
            # Dev46: GREEN. Reading or cancelling StyNpilot's own planned change only ever keeps the computer on;
            # systemd's schedule (possibly set by the owner elsewhere) is read, never changed.
            from . import power
            if call == "power_status":
                if args:
                    raise ExecutionDenied("runner_call_invalid")
                return power.status(self.dir)
            if set(args) - {"request_id"} or ("request_id" in args and (type(args["request_id"]) is not str
                                                                        or not power._ID.fullmatch(args["request_id"]))):
                raise ExecutionDenied("runner_call_invalid")
            try:
                return power.cancel(self.dir, args.get("request_id"))
            except power.PowerError as error:
                raise ExecutionDenied(error.code) from None
        if call == "worker_tools_status":
            # Dev45: GREEN, read-only. Re-verifies the root-held pinned tools; booleans and fixed codes only.
            if args:
                raise ExecutionDenied("runner_call_invalid")
            from . import tools as worker_tools
            report = {}
            for name, check in (("opencode", worker_tools.verified_opencode), ("browser", worker_tools.verified_browser)):
                try:
                    check()
                    report[name] = {"installed": True, "verified": True}
                except worker_tools.ToolError as error:
                    report[name] = {"installed": not error.code.endswith("_not_installed"), "verified": False,
                                    "error": error.code}
                except OSError:
                    report[name] = {"installed": None, "verified": False, "error": "tool_state_unreadable"}
            try:
                report["guest_confinement_proven"] = bool(self.lab is not None and self.lab.guest_confinement_passed())
            except Exception:                              # noqa: BLE001 - unknown is not proven
                report["guest_confinement_proven"] = False
            return report
        if call in ("local_ai_runtime_capture", "local_ai_runtime_status", "local_ai_runtime_start"):
            # Dev45: GREEN. capture copies an owner release folder into the root-held store (launches nothing);
            # start runs only the owner-approved root-held runtime and proves the running executable.
            from . import ollama_runtime
            from .. import local_ai_containment
            if type(self.owner_uid) is not int or self.owner_uid <= 0:
                raise ExecutionDenied("local_ai_runtime_unavailable")
            try:
                if call == "local_ai_runtime_capture":
                    if set(args) != {"source"}:
                        raise ExecutionDenied("local_ai_runtime_invalid")
                    policy = ollama_runtime.read_policy(self.dir)
                    return ollama_runtime.capture(
                        self.owner_uid, pwd.getpwuid(self.owner_uid).pw_gid, args["source"], root=self._runtime_root,
                        forbidden=self._runtime_forbidden(), keep={policy["tree_sha256"]} if policy else ())
                if args:
                    raise ExecutionDenied("local_ai_runtime_invalid")
                if call == "local_ai_runtime_start":
                    return self._runtime_start()
                policy = ollama_runtime.read_policy(self.dir)
                unit = ollama_runtime.unit_state(local_ai_containment.owner_systemctl(
                    self.owner_uid, ollama_runtime.SHOW))
                intact = managed = None
                if policy is not None:
                    try:
                        exe = ollama_runtime.verify_tree(policy["tree_sha256"], root=self._runtime_root,
                                                         executable=policy["executable_sha256"])
                        intact = True
                        if unit["active"] == "active":
                            managed = self._runtime_identity() == exe
                    except managed_activity.ActivityError:
                        intact = False
                return {"approved": policy is not None, "runtime_intact": intact, "unit": unit,
                        "running_is_approved_runtime": managed,
                        "tree_sha256": policy and policy["tree_sha256"],
                        "approval_request": policy and policy["request_id"]}
            except managed_activity.ActivityError as error:
                raise ExecutionDenied(error.code) from None
        if call == "local_ai_process_evidence":
            # GREEN, read-only, booleans only (Dev42): the owner service names the PID it identified; root checks it is
            # the owner's Ollama in that unit's cgroup before reading its environment and socket table.
            from . import ollama_evidence
            if set(args) != {"pid"} or type(self.owner_uid) is not int:
                raise ExecutionDenied("local_ai_evidence_invalid")
            try:
                from .. import local_ai_containment
                shown = dict(line.split("=", 1) for line in local_ai_containment.owner_systemctl(
                    self.owner_uid, ["show", "--no-pager", "--property=MainPID,ExecStart",
                                     local_ai_containment.UNIT]).splitlines() if "=" in line)
                found = re.search(r"\bpath=(/[^ ;]+) ;", shown.get("ExecStart", ""))
                return ollama_evidence.evidence(self.owner_uid, args["pid"], main_pid=int(shown.get("MainPID", "0")),
                                                executable=found.group(1) if found else "")
            except (OSError, ValueError, UnicodeError, managed_activity.ActivityError):
                raise ExecutionDenied("local_ai_evidence_unavailable") from None
        if call in {"repository_target", "repository_grants", "repository_connect", "repository_probe",
                    "repository_archive_read", "gitlab_service_status", "repository_archive_shares",
                    "repository_archive_unshare", "repository_archive_end_client_shares"}:
            return self._repository_call(call, args)
        if call == "self_grant":
            try:
                return self._self_grant(args)
            except (JobError, runner_policy.RunnerError) as stopped:
                raise ExecutionDenied(stopped.code) from None
        if self.jobs is None:
            raise ExecutionDenied("runner_not_available")
        self._settle_upgrades()
        if any(self.upgrader.is_job(r) for r in self.runs.running()):
            raise ExecutionDenied("an_upgrade_is_still_running")
        try:
            return self._runner_green(call, args)
        except (JobError, runner_policy.RunnerError) as stopped:
            raise ExecutionDenied(stopped.code) from None

    def _mirror_client(self, client):
        if self.passkeys is None or self.jobs is None or type(client) is not str or not lab.CLIENT.fullmatch(client):
            raise ExecutionDenied("mirror_unavailable")
        try:
            self._checkout_clients(client, self.jobs.workspace_authority())   # allowed in the reviewed DeckPlay workspace
        except JobError as error:
            raise ExecutionDenied(error.code) from None

    def _mirror_plan(self, args):
        from . import mirror
        from .repo_push import Transport
        if set(args) != {"client"}:
            raise ExecutionDenied("mirror_request_invalid")
        self._mirror_client(args["client"])
        if managed_activity.held(self.dir):
            raise ExecutionDenied("managed_activity_busy")
        try:
            return mirror.plan(self.dir, self.repositories, Transport(self.dir))
        except mirror.MirrorRefused as error:
            raise ExecutionDenied(error.code) from None

    def _check_mirror_payload(self, payload):
        from . import mirror
        if payload["owner"] != self.owner or payload["device"] != self.device:
            raise ExecutionDenied("mirror_request_invalid")
        try:
            (mirror.check_sync if payload["action"] == mirror.SYNC else mirror.check_destination)(
                *((payload, self.dir, self.repositories) if payload["action"] == mirror.SYNC else (payload,)))
        except mirror.MirrorRefused as error:
            raise ExecutionDenied(error.code) from None
        self._mirror_client(payload["client"])
        if not mirror.expires_ok(payload):
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("mirror_decision_unavailable")
        return payload

    _BOARD_KEYS = frozenset({"client", "client_kind", "client_name", "projects", "can_assign"})

    def _require_guest_confinement(self):
        if self.lab is None or not self.lab.guest_confinement_passed():
            raise ExecutionDenied("local_coding_requires_guest_confinement")

    def _check_board_payload(self, payload):
        """Owner-approved task-board identity (Dev40 #6). The installer only proves the owner's passkey decision for
        exactly this identity and project list; the owner service applies it to its own board after approval."""
        from ..server.clients import KINDS
        from ..board import NAME as board_names
        projects = payload.get("projects")
        # Dev43 #5: or the LOCAL coding worker's identity, requested by an enrolled client (``client``), never able
        # to assign work. Its name and kind are fixed.
        worker = "worker" in payload
        if worker and (payload["worker"] != "stynpilot-local-coder" or payload.get("client_kind") != "local"
                       or payload.get("client_name") != "local-coder" or payload.get("can_assign") is not False):
            raise ExecutionDenied("board_enrollment_invalid")
        if (set(payload) != self._RUNNER_KEYS | self._BOARD_KEYS | ({"worker"} if worker else set())
                or payload["owner"] != self.owner
                or payload["device"] != self.device or payload["name"] != "task-board"
                or type(payload["client"]) is not str or not lab.CLIENT.fullmatch(payload["client"])
                or payload["client_kind"] not in KINDS
                or type(payload["client_name"]) is not str or not board_names.fullmatch(payload["client_name"])
                or type(projects) is not list or not 1 <= len(projects) <= 16 or sorted(set(projects)) != projects
                or any(type(p) is not str or not board_names.fullmatch(p) for p in projects)
                or type(payload["can_assign"]) is not bool):
            raise ExecutionDenied("board_enrollment_invalid")
        if self.passkeys is None:
            raise ExecutionDenied("board_enrollment_unavailable")
        if worker:
            self._require_guest_confinement()
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("board_enrollment_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("board_enrollment_decision_unavailable")
        return payload

    def _archive_call(self, call, args):
        from ..repo_archive import ArchiveError
        if self.archive_jobs is None or self.passkeys is None:
            raise ExecutionDenied("private_archive_intake_unavailable")
        methods = {
            "archive_capture_start": (self.archive_jobs.start, ("client", "repository", "refs", "head")),
            "archive_capture_status": (self.archive_jobs.status, ("client", "job")),
            "archive_capture_cancel": (self.archive_jobs.cancel, ("client", "job")),
        }
        method, keys = methods[call]
        if set(args) != set(keys):
            raise ExecutionDenied("archive_intake_request_invalid")
        try:
            if call == "archive_capture_start":
                if not self._private_floor_ready():
                    raise ExecutionDenied("private_access_version_floor_unverified")
                self._no_other_change()
                if any(thread.is_alive() for thread in self._builds.values()):
                    raise ExecutionDenied("another_build_is_running")
            return method(*(args[key] for key in keys))
        except (ArchiveError, repository_auth.AuthorizationError, managed_activity.ActivityError, OSError, vault.VaultError) as error:
            raise ExecutionDenied(getattr(error, "code", "archive_intake_unavailable")) from None

    def _repository_call(self, call, args):
        if self.repositories is None or self.passkeys is None:
            raise ExecutionDenied("repository_authorization_unavailable")
        methods = {"repository_target": (self.repositories.describe, ("repository",)),
                   "gitlab_service_status": (self.repositories.service_status, ("purpose",)),
                   "repository_grants": (self.repositories.status, ("client",)),
                   "repository_probe": (self.repositories.probe, ("client", "repository")),
                   "repository_archive_read": (self.repositories.archive_read, ("client", "repository", "profile", "source")),
                   "repository_archive_shares": (self.repositories.shares_of, ("client",)),
                   "repository_archive_unshare": (self.repositories.unshare, ("client", "archive", "recipient")),
                   "repository_archive_end_client_shares": (self.repositories.end_client_shares, ("client",)),
                   "repository_connect": (self.repositories.connect, ("request_id", "poll"))}
        method, keys = methods[call]
        if call == "repository_archive_read" and set(args) == set(keys) | {"archive", "owner"}:
            keys = keys + ("archive", "owner")       # another client's archive: the share decides, read-only
        if set(args) != set(keys):
            raise ExecutionDenied("repository_grant_invalid")
        if call == "repository_connect" and not self._private_floor_ready():
            raise ExecutionDenied("private_access_version_floor_unverified")
        if call == "repository_archive_read" and not self._private_floor_ready():
            return {"allowed": False}
        try:
            return method(*(args[key] for key in keys))
        except (OSError, repository_auth.AuthorizationError, vault.VaultError) as error:
            raise ExecutionDenied(getattr(error, "code", "repository_state_untrusted")) from None

    def policy_store(self):
        from .. import resource_plan, runtime_policy           # noqa: F401 - importing registers the tunables
        return runtime_policy.PolicyStore(self.dir / "runtime-policy.json")

    def _pool_call(self, call, args):
        if self.jobs is None or type(args) is not dict or set(args) != set(POOL_CALLS[call]):
            raise ExecutionDenied("workspace_pool_request_invalid")
        from .jobs import JobError
        client = args["client"]
        if type(client) is not str or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", client):
            raise ExecutionDenied("workspace_pool_request_invalid")
        try:
            if call == "pool_status":
                return self.jobs.pool_status(client)
            if call == "pool_claim":
                return self.jobs.pool_claim(client, args["workspace_name"])
            if call == "pool_release":
                return self.jobs.pool_release(client, args["workspace_name"])
            return self.jobs.pool_checkpoint(client, args["workspace_name"], args["head"], args["dirty"])
        except JobError as error:
            raise ExecutionDenied(error.args[0]) from None

    def _policy_call(self, call, args):
        from .. import resource_plan, runtime_policy
        keys = POLICY_CALLS[call]
        client = args.get("client")
        if set(args) != set(keys) or type(client) is not str or not runtime_policy.ACTOR.fullmatch(client):
            raise ExecutionDenied("policy_request_invalid")
        if call == "policy_ledger":
            # Dev67: the one reservation book shared by the runner and the lab in this process (read only).
            return resource_plan.ledger_for(self.dir / "runtime-policy.json").view()
        if call == "policy_inventory":
            # Dev67 shared capability registry: hardware (CPU/RAM/GPUs/VRAM/drives), installed tools, the shared
            # budget and what the local AI would be given now. Read only; identical for every assistant.
            try:
                limits = resource_plan.local_ai_limits(self.policy_store())
            except Exception:                               # noqa: BLE001 - a damaged policy never hides the rest
                limits = None
            return {"hardware": resource_plan.inventory(),
                    "budget": resource_plan.ledger_for(self.dir / "runtime-policy.json").view(),
                    "local_ai_limits": limits}
        store, facts = self.policy_store(), resource_plan.facts()
        try:
            if call == "policy_describe":
                category = args["category"]
                if type(category) is not str or len(category) > 32:
                    raise ExecutionDenied("policy_request_invalid")
                return {**store.describe(facts, category=category or None),
                        "facts": {k: v for k, v in facts.items() if k != "load1"}}
            if call == "policy_history":
                return store.history(args["limit"] if type(args["limit"]) is int else 50)
            if call == "policy_preview":
                return store.preview(args["changes"], facts)
            if call == "policy_apply":
                return store.apply(args["changes"], actor=client, expected_version=args["expected_version"],
                                   reason=args["reason"], facts=facts)
            if call == "policy_reset":
                return store.reset(args["keys"], actor=client, expected_version=args["expected_version"],
                                   reason=args["reason"], facts=facts)
            return store.rollback(args["to_version"], actor=client, expected_version=args["expected_version"],
                                  reason=args["reason"], facts=facts)
        except runtime_policy.PolicyError as error:
            # Refusals carry their reasons (which keys need the owner, which break an invariant); nothing changed.
            return {"ok": False, "error": error.code, "detail": error.detail, "changed_nothing": True}
        except (OSError, ValueError, TypeError):
            raise ExecutionDenied("policy_unavailable") from None

    def _lab_call(self, call, args):
        if self.lab is None or self.passkeys is None:
            raise ExecutionDenied("lab_unavailable")
        methods = {
            "lab_guest_status": (self.lab.guest_status, ("client",)),
            "lab_guest_prepare": (self.lab.guest_prepare, ("client",)),
            "lab_enrollment": (self.lab.enrollment, ("client", "repository")),
            "lab_prepare": (self._lab_prepare, ("client", "repository", "commit", "version")),
            "lab_checkout": (self._lab_checkout, ("client", "repository", "commit", "bundle_sha256")),
            "lab_checkout_self": (self._lab_checkout_self, ("client", "repository", "commit", "bundle_sha256")),
            "lab_fetch": (self._lab_fetch, ("client", "repository", "commit", "bundle_sha256")),
            "lab_promote": (self._lab_promote, ("client", "repository", "source_branch", "commit", "basis", "branch",
                                                "expected")),
            "lab_push_ready": (self._git_push_ready, ("client", "repository", "branch", "commit", "expected")),
            "lab_credential_ready": (self._git_credential_ready, ("client", "repository")),
            "lab_start": (self.lab.start, ("client", "repository", "commit", "artifact_sha256", "scenario")),
            "lab_jobs": (self.lab.jobs, ("client",)),
            "lab_job_status": (self.lab.status, ("client", "job")),
            "lab_job_output": (self.lab.output, ("client", "job", "offset", "limit")),
            "lab_cancel": (self.lab.cancel, ("client", "job")),
        }
        method, keys = methods[call]
        if set(args) != set(keys):
            raise ExecutionDenied("lab_request_invalid")
        try:
            if call == "lab_start":
                self._no_other_change()
                if any(thread.is_alive() for thread in self._builds.values()):
                    raise ExecutionDenied("another_build_is_running")
            return method(*(args[key] for key in keys))
        except (JobError, lab.LabError, dev_lab_policy.LabError, AuthorityError, managed_activity.ActivityError, vault.VaultError) as error:
            raise ExecutionDenied(error.code) from None

    def _workspace_git_bundle(self, client, repository, commit, bundle_sha256):
        if not self.lab.enrollment(client, repository)["enrolled"]:
            raise ExecutionDenied("lab_enrollment_required")
        if self.jobs is None:
            raise ExecutionDenied("runner_not_available")
        self._no_other_change()
        if managed_activity.held(self.dir):
            raise ExecutionDenied("managed_activity_busy")
        return self.authority.checkout_bundle(commit, bundle_sha256)

    def _lab_checkout(self, client, repository, commit, bundle_sha256):
        bundle = self._workspace_git_bundle(client, repository, commit, bundle_sha256)
        return self.jobs.import_checkout(self._workspace_path("stynpilot"), commit, bundle_sha256, bundle)

    def _lab_checkout_self(self, client, repository, commit, bundle_sha256):
        from .. import repo_git
        target = self._workspace_path(repo_git.checkout_name(client))
        if not self.jobs.workspace_allowed(target, client):
            raise ExecutionDenied("workspace_not_authorized")
        bundle = self._workspace_git_bundle(client, repository, commit, bundle_sha256)
        return self.jobs.import_checkout(target, commit, bundle_sha256, bundle, client=client)

    def _lab_promote(self, client, repository, source_branch, commit, basis, branch, expected):
        """Dev55: the enrolled assistant copies one exact commit from ITS OWN private checkout into the shared
        checkout's branch (create or fast-forward only; HEAD and files untouched). The owner service checks the
        independent review receipt before asking; this call re-checks enrollment and ownership."""
        from .. import repo_git
        if not self.lab.enrollment(client, repository)["enrolled"]:
            raise ExecutionDenied("lab_enrollment_required")
        if self.jobs is None:
            raise ExecutionDenied("runner_not_available")
        source = self._workspace_path(repo_git.checkout_name(client))
        target = self._workspace_path(repo_git.WORKSPACE)
        if not self.jobs.workspace_allowed(source, client):
            raise ExecutionDenied("workspace_not_authorized")
        self._no_other_change()
        if managed_activity.held(self.dir):
            raise ExecutionDenied("managed_activity_busy")
        return self.jobs.promote(source, target, source_branch, commit, basis, branch, expected)

    def _lab_fetch(self, client, repository, commit, bundle_sha256):
        bundle = self._workspace_git_bundle(client, repository, commit, bundle_sha256)
        return self.jobs.fetch_checkout(self._workspace_path("stynpilot"), commit, bundle_sha256, bundle)

    def _lab_prepare(self, client, repository, commit, version):
        if not self.lab.enrollment(client, repository)["enrolled"]:
            raise ExecutionDenied("lab_enrollment_required")
        return self._prepare_verification(commit, version, allow_current=True)

    def _self_grant(self, args):
        client = args.get("client")
        # Dev57 (owner direction 2026-12-02): routine, low-risk, reversible permissions are GREEN. The SAME payload
        # a YELLOW request would carry is checked by the SAME per-action validation and applied by the SAME code;
        # only the phone approval is skipped, and only for:
        #   - revoking the caller's OWN scoped grant, which only reduces what it may do;
        #   - granting the caller's OWN bounded hardware controls (volume, Bluetooth, RGB, backlight), unless the
        #     owner paused delegated automation, suspended that book, or revoked this assistant's grant;
        #   - giving up the caller's OWN membership of an owner-granted project (its files stay).
        # Desktop app lists, adding assistants to projects, screen view/keyboard/mouse, services, containers, VMs,
        # repositories, suspend/resume and anything else still need the owner's passkey: an assistant can never
        # widen its own or another's access, nor undo an owner decision.
        # Each grant stays bound to its book revision, so a payload applies at most once.
        payload = args.get("payload")
        if set(args) != {"client", "payload"} or type(client) is not str or not lab.CLIENT.fullmatch(client) \
                or type(payload) is not dict or payload.get("kind") != "runner":
            raise ExecutionDenied("self_grant_invalid")
        action, mode = payload.get("action"), payload.get("mode")
        own = payload.get("client") == client
        # Suspend/resume pause a whole book for EVERY assistant, so they stay with the owner; revoking one's own
        # grant only reduces what the caller may do.
        reducing = action in batch.GRANT_ACTIONS and mode == "revoke" and own
        # The owner's word stands (review 2026-12-02): no GREEN grant while delegated automation is paused, while
        # the book is suspended, or after the owner revoked this assistant's grant (until the owner grants again).
        own_routine = (action in batch.SELF_GRANT_ACTIONS and mode == "grant" and own
                       and not self._owner_veto(action, client))
        project = False
        if action == "project_access" and own and self.jobs is not None and type(payload.get("name")) is str:
            # Only giving up one's OWN access is GREEN; adding anyone (or removing someone else) stays YELLOW.
            try:
                current = self.jobs.project_grants().read(payload["name"])["clients"]
            except JobError:
                current = None
            wanted = payload.get("workspace_clients")
            project = (type(current) is list and type(wanted) is list and set(wanted) <= set(current)
                       and set(current) - set(wanted) <= {client})
        if not (reducing or own_routine or project):
            raise ExecutionDenied("self_grant_needs_owner_approval")
        if payload.get("owner") != self.owner or payload.get("device") != self.device:
            raise ExecutionDenied("self_grant_invalid")
        self._check_payload(payload)
        self._no_other_change()
        _SELF_GRANTING.active = True
        try:
            return {**self._runner_do(payload), "approved_by": "self_grant_green"}
        finally:
            _SELF_GRANTING.active = False

    def _veto_table(self, db):
        db.execute("CREATE TABLE IF NOT EXISTS self_grant_veto (action TEXT NOT NULL, client TEXT NOT NULL, "
                   "decided REAL NOT NULL, PRIMARY KEY (action, client))")

    def _owner_veto(self, action, client):
        """True when the owner's own decision blocks a GREEN self-grant of ``action`` for ``client``."""
        with self.runs._tx() as db:
            self._veto_table(db)
            if automation_policy.current(db)["paused"]:
                return True
            if db.execute("SELECT 1 FROM self_grant_veto WHERE action=? AND client IN (?, '*')",
                          (action, client)).fetchone():
                return True
        book = self._grant_book_for(action)
        return book is None or book.status(client)["suspended"]

    def _note_owner_grant(self, payload, result):
        """Owner-approved scoped-grant changes set or clear the veto that self-grants must respect."""
        if _SELF_GRANTING.__dict__.get("active") or payload.get("action") not in batch.GRANT_ACTIONS \
                or not isinstance(result, dict) or not result.get("ok"):
            return
        action, mode, client = payload["action"], payload.get("mode"), payload.get("client")
        who = "*" if mode in ("suspend", "resume") else client
        if type(who) is not str:
            return
        with self.runs._tx() as db:
            self._veto_table(db)
            if mode in ("revoke", "suspend"):
                db.execute("INSERT OR REPLACE INTO self_grant_veto VALUES (?,?,?)", (action, who, self.runs.clock()))
            elif mode in ("grant", "resume"):
                db.execute("DELETE FROM self_grant_veto WHERE action=? AND client=?", (action, who))

    def _runner_green(self, call, args):
        jobs, base = self.jobs, self.jobs.projects_dir
        name_of = lambda path: os.path.basename(path)
        client = args.get("client")
        def visible(path):
            from .. import repo_git
            name = name_of(path)
            if repo_git.reserved_checkout(name):
                project = repo_git.project_workspaces.project_for(name)
                if project == repo_git.DECKPLAY_WORKSPACE:
                    return (self._private_floor_ready() and self._private_floor_ready(project=True)
                            and jobs.workspace_allowed(path, client))
                if project is not None and project not in repo_git.project_workspaces.PROJECTS:
                    return self._private_floor_ready(project=True) and jobs.workspace_allowed(path, client)
                return jobs.workspace_allowed(path, client)
            if getattr(jobs, "pool_holder", lambda _path: None)(path) is not None:
                return jobs.workspace_allowed(path, client)  # Dev67: an imported shared checkout has one holder
            return (name != "deckplay-hq"
                    or (jobs.workspace_allowed(path, client) and self._private_floor_ready()))
        def peer_visible(path):
            """Dev55 read-all: another enrolled StyNpilot developer may READ a private checkout (files through the
            owner service, read-only Git recipes, job status and output). Writes stay with the owning client."""
            from .. import repo_git
            project = repo_git.project_workspaces.project_for(name_of(path))
            if project is None and getattr(jobs, "pool_review_project", lambda _path: None)(path):
                # Dev68: the POOLED shared checkout (vacant or held by someone else) is readable by an enrolled
                # StyNpilot developer for review; writes and jobs stay with its holder.
                project = repo_git.WORKSPACE
            if project is None or jobs.workspace_allowed(path, client):
                return False
            if project == repo_git.DECKPLAY_WORKSPACE:
                return (client in (jobs.workspace_authority()["clients"] or [])
                        and self._private_floor_ready() and self._private_floor_ready(project=True)
                        and jobs.deckplay_private_ready(path))
            if project not in repo_git.project_workspaces.PROJECTS:
                return (self._private_floor_ready(project=True) and jobs.project_grants().permits(project, client)
                        and jobs.generic_private_owner(path) is not None)
            if project != repo_git.WORKSPACE:
                return False
            if self.lab is None or type(client) is not str or not lab.CLIENT.fullmatch(client):
                return False
            try:
                return self.lab.enrollment(client, lab.REPOSITORY)["enrolled"] is True
            except Exception:                                   # noqa: BLE001 - unknown enrollment never grants reads
                return False
        def peer_job_visible(path):
            # Job reads require the owner service's current board-project grant as well as installer lab enrollment.
            # Missing or malformed grants never expand visibility. The service binds and rechecks these names.
            peers = args.get("peer_reads", [])
            return type(peers) is list and name_of(path) in peers and peer_visible(path)
        if call in ("deps_fetch_npm", "deps_fetch_status", "deps_fetch_cancel"):
            from . import npm_plans
            if self.npm_plans is None:
                self.npm_plans = npm_plans.Plans()
            try:
                if call == "deps_fetch_npm":
                    if set(args) != {"workspace", "client"}:
                        raise ExecutionDenied("npm_fetch_invalid")
                    path = self._workspace_path(args["workspace"])
                    if not any(row["path"] == path for row in jobs.workspaces()) or not visible(path):
                        raise ExecutionDenied("workspace_not_authorized")
                    files, npmrc = jobs.dependency_files(path)
                    with self.runs._tx() as db:
                        if automation_policy.current(db)["paused"]:
                            raise ExecutionDenied("delegated_automation_paused")
                        return self.npm_plans.start(os.path.basename(path), client, files, npmrc)
                if set(args) != {"job_id", "client"} or type(args["job_id"]) is not str:
                    raise ExecutionDenied("npm_fetch_invalid")
                return (self.npm_plans.status if call == "deps_fetch_status" else self.npm_plans.cancel)(
                    args["job_id"], client)
            except npm_plans.PlanRefused as error:
                raise ExecutionDenied(error.code) from None
        if call == "project_access_revision":
            from .project_grants import GrantError
            if set(args) != {"project"} or self.passkeys is None:
                raise ExecutionDenied("workspace_access_invalid")
            try:
                return {"workspace_revision": jobs.project_grants().read(args["project"])["revision"]}
            except GrantError as error:
                raise ExecutionDenied(error.code) from None
        if call == "workspace_access_revision":
            if set(args) != {"workspace"} or args["workspace"] != "deckplay-hq" or self.passkeys is None:
                raise ExecutionDenied("workspace_access_invalid")
            if not any(row["path"] == self._workspace_path("deckplay-hq") for row in jobs.workspaces()):
                raise ExecutionDenied("workspace_not_enrolled")
            return {"workspace_revision": jobs.workspace_authority()["revision"]}
        if call == "deckplay_snapshot_preview":
            required = {"client", "archive_id", "ref", "commit"}
            if (set(args) - {"independent"} != required or self.passkeys is None
                    or type(args.get("independent", False)) is not bool):
                raise ExecutionDenied("deckplay_checkout_not_available")
            authority = jobs.workspace_authority()
            audience = self._checkout_clients(client, authority)
            if args.get("independent"):
                if client not in (authority["clients"] or []):
                    raise ExecutionDenied("workspace_not_authorized")
                return {**jobs.deckplay_private_preview(client, args["archive_id"], args["ref"], args["commit"]),
                        "workspace_clients": [client], "workspace_revision": authority["revision"]}
            return {**jobs.deckplay_snapshot(self._workspace_path("deckplay-hq"), client, args["archive_id"],
                                             args["ref"], args["commit"]), "workspace_clients": audience,
                    "workspace_revision": authority["revision"]}
        if call == "deckplay_promote":
            from .. import repo_git
            required = {"client", "source_branch", "commit", "basis", "branch", "expected"}
            if set(args) != required or type(client) is not str or not lab.CLIENT.fullmatch(client):
                raise ExecutionDenied("git_promote_workspace_invalid")
            name = repo_git.project_workspaces.private_name(repo_git.DECKPLAY_WORKSPACE, client)
            source, target = self._workspace_path(name), self._workspace_path(repo_git.DECKPLAY_WORKSPACE)
            if not visible(source) or not visible(target):
                raise ExecutionDenied("workspace_not_authorized")
            if not jobs.deckplay_private_basis(source, client, args["basis"]):
                raise ExecutionDenied("git_promote_snapshot_root_required")
            if not any(row["path"] == target for row in jobs.workspaces()):
                raise ExecutionDenied("workspace_not_enrolled")
            self._no_other_change()
            if managed_activity.held(self.dir):
                raise ExecutionDenied("managed_activity_busy")
            return jobs.promote(source, target, args["source_branch"], args["commit"], args["basis"],
                                args["branch"], args["expected"])
        if call == "project_pull":
            # Dev56: copy one exact commit from a TEAMMATE's private folder of an owner-granted generic project into
            # the caller's OWN private folder of that project, as a work/ or test/ branch (create or fast-forward
            # only). Reading a teammate's folder is already allowed; this only lands it in the reader's own space.
            # The teammate's folder is never written, and the caller's HEAD, index and files are never touched.
            from .. import repo_git
            required = {"client", "source", "source_branch", "commit", "basis", "branch", "expected"}
            if set(args) != required or type(client) is not str or not lab.CLIENT.fullmatch(client):
                raise ExecutionDenied("git_promote_workspace_invalid")
            project = repo_git.generic_project(args["source"]) if type(args["source"]) is str else None
            if project is None:
                raise ExecutionDenied("git_promote_workspace_invalid")
            own = repo_git.project_workspaces.private_name(project, client)
            if args["source"] == own:
                raise ExecutionDenied("git_promote_workspace_invalid")
            source, target = self._workspace_path(args["source"]), self._workspace_path(own)
            if not visible(target) or not peer_visible(source):
                raise ExecutionDenied("workspace_not_authorized")
            self._no_other_change()
            if managed_activity.held(self.dir):
                raise ExecutionDenied("managed_activity_busy")
            return jobs.promote(source, target, args["source_branch"], args["commit"], args["basis"],
                                args["branch"], args["expected"])
        if call == "runner_slots":
            # Dev54: every running job (any client), for the owner's live view. Names only: no argv, output or paths.
            from .jobs import JobRunner
            if set(args) - {"client"} or not isinstance(jobs, JobRunner):
                raise ExecutionDenied("runner_call_invalid")
            view = jobs.slots()
            # Only jobs in workspaces this client may see are described; the rest are counted (capacity only).
            shown, others = [], []
            for job in view["running"]:
                (shown if visible(job.pop("path")) else others).append(job)
            other = {"jobs": len(others),
                     "memory_mb_reserved": sum(job.get("memory_mb_reserved") or 0 for job in others),
                     "cpu_quota_percent": sum(job.get("cpu_quota_percent") or 0 for job in others)}
            return dict(view, running=shown, other_running=other,
                        gate_open=view["gate_open"] and not root_restore.held(self.dir))
        if call == "status":
            enabled = jobs.enabled()
            test = jobs.selftest_state()
            result = {"enabled": enabled, "selftest": self._safe_selftest(test) if test.get("ran") else {"ran": False, "ok": False},
                      "gate_open": not root_restore.held(self.dir) and enabled and test.get("ok") is True and test.get("version") == jobs.version,
                      "workspaces": [name_of(w["path"]) for w in jobs.workspaces() if visible(w["path"])],
                      "recipes": {rid: r.title for rid, r in sorted(runner_policy.RECIPES.items())}}
            from .jobs import JobRunner
            if isinstance(jobs, JobRunner):
                result["gate_open"] = jobs.gate_open()
                result["capacity"] = jobs.capacity_status()
            return result
        if call == "inference_claim_status":
            if args:
                raise ExecutionDenied("activity_claim_invalid")
            try:
                claim = managed_activity.current(self.dir)
            except managed_activity.ActivityError as error:
                raise ExecutionDenied(error.code) from None
            from ..inference_settlement import last_evidence
            claim = claim if claim and claim["kind"] == "inference" else None
            evidence = last_evidence(self.dir)
            if claim is not None and evidence is not None and not evidence.get("damaged") \
                    and evidence["job_id"] != claim["job_id"]:
                evidence = None                      # an older job's record says nothing about this claim
            return {"claim": claim, "settlement_evidence": evidence}
        if call == "inference_idle_probe":
            # Dev45: read-only, bounded wait for the exact retained claim's service to become idle. Runs under SHARED
            # admission so status reads keep working; it never stops a service or clears a claim. The exclusive
            # inference_finish re-checks the same evidence before clearing.
            if set(args) != {"job_id"} or type(args["job_id"]) is not str or not managed_activity.ID.fullmatch(args["job_id"]):
                raise ExecutionDenied("activity_claim_invalid")
            from ..inference_settlement import PROBE_DEADLINE
            try:
                if managed_activity.current(self.dir) != {"kind": "inference", "job_id": args["job_id"]}:
                    raise ExecutionDenied("activity_claim_changed")
                evidence = self._settlement_evidence(args["job_id"], deadline=PROBE_DEADLINE, finishing=False)
            except managed_activity.ActivityError as error:
                raise ExecutionDenied(error.code) from None
            return {"ok": True, "evidence": evidence}
        if call in ("inference_claim", "inference_validate") and self.inference_settlement_fence is None:
            raise ExecutionDenied("inference_fence_unavailable")
        if call == "inference_validate":
            if set(args) != {"job_id"} or type(args["job_id"]) is not str or not managed_activity.ID.fullmatch(args["job_id"]):
                raise ExecutionDenied("activity_claim_invalid")
            from ..local_ai import require_workspace, LocalAIError
            try:
                require_workspace(self._runner_green("status", {}))
                if managed_activity.current(self.dir) != {"kind": "inference", "job_id": args["job_id"]}:
                    raise ExecutionDenied("activity_claim_changed")
            except (LocalAIError, managed_activity.ActivityError) as error:
                raise ExecutionDenied(error.code) from None
            return {"ok": True}
        if call in ("inference_claim", "inference_finish"):
            coding_job = args.get("coding_job_id") if call == "inference_claim" else None
            if set(args) - {"coding_job_id"} != {"job_id"} or (call == "inference_finish" and len(args) != 1) or (
                    "coding_job_id" in args and (type(coding_job) is not str or not managed_activity.ID.fullmatch(coding_job))):
                raise ExecutionDenied("activity_claim_invalid")
            try:
                if call == "inference_claim":
                    from ..local_ai import require_workspace, LocalAIError
                    try:
                        require_workspace(self._runner_green("status", {}))
                    except LocalAIError as error:
                        raise ExecutionDenied(error.code) from None
                    managed_activity.claim(self.dir, "inference", args["job_id"])
                    from ..inference_settlement import bind
                    try:
                        # Same exclusive admission, before anything can start under the claim (review B1).
                        bind(self.dir, args["job_id"], coding_job)
                    except (OSError, ValueError, vault.VaultError, managed_activity.ActivityError):
                        managed_activity.finish(self.dir, "inference", args["job_id"])   # nothing started yet
                        raise ExecutionDenied("inference_claim_binding_failed") from None
                else:
                    if managed_activity.current(self.dir) != {"kind": "inference", "job_id": args["job_id"]}:
                        raise ExecutionDenied("activity_claim_changed")
                    from ..inference_settlement import record_evidence, unbind
                    evidence = self._settlement_evidence(args["job_id"], deadline=None, finishing=True)
                    managed_activity.finish(self.dir, "inference", args["job_id"])
                    _best_effort(unbind, self.dir)
                    _best_effort(record_evidence, self.dir, args["job_id"], evidence)
            except managed_activity.ActivityError as error:
                raise ExecutionDenied(error.code) from None
            return {"ok": True}
        if call in ("coding_job_state", "coding_job_settle"):
            # Dev43 review: owner-side recovery for ONE exact coding job id. No client is named or needed (so it still
            # works after that client was revoked, also for private DeckPlay jobs) and nothing private is returned.
            if set(args) != {"job_id"} or type(args["job_id"]) is not str:
                raise ExecutionDenied("runner_call_invalid")
            return (jobs.coding_state if call == "coding_job_state" else jobs.settle)(args["job_id"])
        if call == "selftest":
            return self._safe_selftest(jobs.selftest())
        if call == "workspace_edit_check":
            if set(args) != {"workspace", "client"} or type(client) is not str or not lab.CLIENT.fullmatch(client):
                raise ExecutionDenied("runner_call_invalid")
            path = self._workspace_path(args["workspace"])
            if not visible(path):
                raise ExecutionDenied("workspace_not_authorized")
            return jobs.check_edit_idle(path)
        if call in ("forgejo_read", "forgejo_write"):
            # Dev64-B GREEN: read the project's local Forgejo repository; open pull requests from work/ or test/,
            # comment, open issues. Merging is the owner's (forgejo_merge, YELLOW). Members of the project only.
            from . import forgejo_manage
            if (set(args) != {"client", "project", "what", "args"} or type(args["args"]) is not dict
                    or type(client) is not str):
                raise ExecutionDenied("runner_call_invalid")
            self._forgejo_member(args["project"], client)
            try:
                if call == "forgejo_read":
                    return forgejo_manage.read(self.dir, args["project"], args["what"], args["args"])
                done = forgejo_manage.write(self.dir, args["project"], args["what"], args["args"], client)
            except forgejo_manage.ManageError as error:
                raise ExecutionDenied(error.code) from None
            if args["what"] == "open_pull":
                # Dev64-F: who opened it, recorded by the installer (the evidence for a reviewed merge). Best effort:
                # without this record a merge simply needs the owner's passkey.
                from . import forgejo_review
                try:
                    done["recorded_author"] = forgejo_review.record_opened(self.dir, args["project"], done["opened"],
                                                                           client)
                except (forgejo_review.ReviewError, OSError):
                    done["recorded_author"] = False
            return done
        if call in ("forgejo_mirrors", "forgejo_mirror_sync"):
            # Dev64-D GREEN: status of the private GitHub/GitLab copies (privacy re-checked; a public target loses its
            # mirror at once) and "push now" (after the same check). Nothing else can be changed from here.
            from . import forgejo_mirrors, publishing
            shape = ({"client"}, {"client", "project"}) if call == "forgejo_mirrors" else ({"client", "project", "target"},)
            if set(args) not in shape or ("project" in args and not publishing.valid_project(args["project"])):
                raise ExecutionDenied("runner_call_invalid")
            try:
                if call == "forgejo_mirrors":
                    return {"mirrors": forgejo_mirrors.status(self.dir, args.get("project"))}
                if args["target"] not in forgejo_mirrors.TARGETS:
                    raise ExecutionDenied("runner_call_invalid")
                return forgejo_mirrors.sync_now(self.dir, args["project"], args["target"])
            except forgejo_mirrors.MirrorError as error:
                raise ExecutionDenied(error.code) from None
        if call in ("forgejo_mirror_remove_now", "publish_destination_remove_own"):
            # Dev64-F GREEN (owner decision 2026-12-03): removals that only REDUCE access. A mirror setting of a
            # project the caller works on (the GitHub/GitLab copy itself is untouched), or a publishing destination the
            # caller registered itself (never one of this computer's own Forgejo: the built-in 'local').
            from . import forgejo_mirrors, publishing
            want = {"client", "project", "target"} if call == "forgejo_mirror_remove_now" else {
                "client", "project", "destination"}
            if set(args) != want or type(client) is not str or not publishing.valid_project(args["project"]):
                raise ExecutionDenied("runner_call_invalid")
            if call == "forgejo_mirror_remove_now":
                if args["target"] not in forgejo_mirrors.TARGETS:
                    raise ExecutionDenied("runner_call_invalid")
                self._forgejo_member(args["project"], client)
                try:
                    return {"ok": True, **forgejo_mirrors.remove(self.dir, args["project"], args["target"])}
                except forgejo_mirrors.MirrorError as error:
                    raise ExecutionDenied(error.code) from None
            data = publishing.record(self.dir, args["project"], args["destination"])
            if data is None or data["registered_by"] != client or data["provider"] == publishing.LOCAL:
                raise ExecutionDenied("publish_destination_remove_needs_owner_approval")
            body = {"project": data["project"], "destination": data["destination"]}       # validated by record()
            return {"ok": True, "removed": publishing.remove(self.dir, body), "project": body["project"],
                    "destination": body["destination"]}
        if call in ("forgejo_review", "forgejo_merge_reviewed"):
            # Dev64-F GREEN (owner decision 2026-12-03): the OTHER assistant's installer-recorded review lets a pull
            # request into an ordinary work/ or test/ integration branch (forgejo_review explains every condition).
            from . import forgejo_review
            want = {"client", "project", "number", "comment", "head_sha", "base_sha"} if call == "forgejo_review" else {"client", "project",
                                                                                               "number"}
            if set(args) != want or type(client) is not str or type(args["number"]) is not int:
                raise ExecutionDenied("runner_call_invalid")
            self._forgejo_member(args["project"], client)

            def member(name):
                try:
                    self._forgejo_member(args["project"], name)
                    return True
                except ExecutionDenied:
                    return False
            try:
                if call == "forgejo_review":
                    return forgejo_review.review(self.dir, args["project"], args["number"], client,
                                                 head_sha=args["head_sha"], base_sha=args["base_sha"], comment=args["comment"])
                return forgejo_review.merge_reviewed(self.dir, args["project"], args["number"], client,
                                                     is_member=member)
            except forgejo_review.ReviewError as error:
                raise ExecutionDenied(error.code) from None
        if call == "forgejo_local_check":
            # Dev64 GREEN: the loopback-only sandbox, no credential, proves its own confinement (repo_push.loopback_gate).
            from .repo_push import Transport
            if set(args) != {"client"}:
                raise ExecutionDenied("runner_call_invalid")
            return Transport(self.dir).loopback_check()
        if call == "publish_destinations":
            # Dev62 GREEN read: registered destinations, never their tokens.
            from . import publishing
            if set(args) - {"project"} != {"client"} or (args.get("project") is not None
                                                         and not publishing.valid_project(args["project"])):
                raise ExecutionDenied("runner_call_invalid")
            return {"destinations": publishing.listing(self.dir, args.get("project"))}
        if call == "project_publish_routine":
            # Dev62 GREEN: an owner-registered destination with routine publishing ON, the assistant's own work/ or
            # test/ branch, from a workspace it may write. Anything else must be a fingerprint-approved request.
            from . import publishing
            request = args.get("request")
            if set(args) != {"client", "request"} or type(request) is not dict or request.get("client") != client:
                raise ExecutionDenied("runner_call_invalid")
            try:
                data = publishing.check_publish(request, self.dir)
                if not publishing.routine_allowed(data, request["branch"], client, request["expected"], self.dir):
                    raise publishing.PublishRefused("project_publish_needs_owner_approval")
                self._publish_source_allowed(request)
            except publishing.PublishRefused as error:
                raise ExecutionDenied(error.code) from None
            return self._project_publish(request, data)
        if call == "project_fetch":
            # Dev62 GREEN: import or sync one branch of a project's owner-registered repository into the caller's OWN
            # private checkout, as work/import-<destination>-<branch> (create or fast-forward only; files untouched).
            from .. import repo_git
            from . import publishing
            from .repo_push import Transport
            if (set(args) != {"client", "project", "destination", "branch", "expected"} or type(client) is not str
                    or not lab.CLIENT.fullmatch(client)):
                raise ExecutionDenied("runner_call_invalid")
            try:
                data = publishing.require_current(publishing.record(self.dir, args["project"], args["destination"]))
            except publishing.PublishRefused as error:
                raise ExecutionDenied(error.code) from None
            try:
                repo_git.validate_publish(args["branch"], "1" * 40, args["expected"])
            except repo_git.WorkspaceError as error:
                raise ExecutionDenied(error.code) from None
            if self.jobs is None or not self.jobs.enabled():
                raise ExecutionDenied("jobs_not_available")
            own = self._workspace_path(repo_git.project_workspaces.private_name(args["project"], client))
            if not self.jobs.workspace_allowed(own, client):
                raise ExecutionDenied("workspace_not_authorized")
            try:
                commit, bundle = Transport(self.dir).fetch_project(data, args["branch"])
                job = self.jobs.import_bundle(own, bundle, commit, publishing.import_branch(args["destination"],
                                                                                        args["branch"]),
                                         args["expected"])
            except (JobError, repo_git.WorkspaceError) as error:
                raise ExecutionDenied(getattr(error, "code", "git_fetch_failed")) from None
            return {"ok": True, "workspace": os.path.basename(own), "remote_commit": commit, **job}
        if call == "workspaces":
            return {"workspaces": [{"name": name_of(w["path"]), "enrolled_at": w["enrolled_at"]}
                                   for w in jobs.workspaces() if visible(w["path"])]}
        if call == "peer_workspaces":
            if set(args) != {"client"}:
                raise ExecutionDenied("runner_call_invalid")
            return {"workspaces": [name_of(w["path"]) for w in jobs.workspaces() if peer_visible(w["path"])]}
        if call in ("run", "coding_run"):
            recipe, extra = args.get("recipe"), args.get("args", [])
            if type(recipe) is not str or type(extra) is not list or not all(type(a) is str for a in extra):
                raise ExecutionDenied("runner_call_invalid")
            path = self._workspace_path(args.get("workspace"))
            if not visible(path) and not (call == "run" and recipe in PEER_RECIPES and peer_visible(path)):
                raise ExecutionDenied("workspace_not_authorized")
            if call == "coding_run":
                # Owner-side coordinator only: the job id of the inference claim it holds IS the relay id.
                relay_id = args.get("relay_id")
                try:
                    if managed_activity.current(self.dir) != {"kind": "inference", "job_id": relay_id}:
                        raise ExecutionDenied("coding_worker_needs_the_inference_claim")
                except managed_activity.ActivityError as error:
                    raise ExecutionDenied(error.code) from None
                writable, job_id = args.get("writable"), args.get("job_id")
                if writable is not None and (type(writable) is not list or not all(type(w) is str for w in writable)):
                    raise ExecutionDenied("runner_call_invalid")
                if job_id is not None and type(job_id) is not str:
                    raise ExecutionDenied("runner_call_invalid")
                from ..inference_settlement import binding
                bound = binding(self.dir, relay_id) if type(relay_id) is str else None
                if bound is None or bound["coding_job_id"] != job_id:
                    raise ExecutionDenied("coding_job_not_bound_to_the_inference_claim")   # review B1
                self._require_guest_confinement()
                extras = {k: v for k, v in (("writable", writable), ("job_id", job_id)) if v is not None}
            else:
                extras = {}
            with self.runs._tx() as db:
                if automation_policy.current(db)["paused"]:
                    raise ExecutionDenied("delegated_automation_paused")
                if call == "coding_run":
                    extras["relay_id"] = relay_id
                if type(client) is str and lab.CLIENT.fullmatch(client):
                    extras["client"] = client                   # Dev54: shown in the owner's live runner view
                started = jobs.run(path, recipe, extra, **extras)
            return {"job_id": started["job_id"], "argv": started["argv"], "limits": started["limits"]}
        if call in ("job_rerun", "jobs_interrupted"):
            # Dev62 GREEN: recover jobs interrupted by a restart (state 'lost'): list them, or start one again exactly.
            from ..job_queue import ALLOWED as RERUNNABLE
            if type(client) is not str or not lab.CLIENT.fullmatch(client) or set(args) != (
                    {"client", "job_id"} if call == "job_rerun" else {"client"}):
                raise ExecutionDenied("runner_call_invalid")
            if call == "jobs_interrupted":
                return {"jobs": [dict(r, workspace=name_of(r["workspace"])) for r in jobs.interrupted(client, RERUNNABLE)
                                 if visible(r["workspace"])]}
            with self.runs._tx() as db:
                if automation_policy.current(db)["paused"]:
                    raise ExecutionDenied("delegated_automation_paused")
                started = jobs.rerun(args["job_id"], client, RERUNNABLE, check=visible)
            return {"job_id": started["job_id"], "rerun_of": started["rerun_of"], "argv": started["argv"],
                    "limits": started["limits"]}
        if call == "jobs":
            ws = args.get("workspace")
            rows = jobs.recent(args.get("limit", 20), None if ws is None else self._workspace_path(ws))
            return {"jobs": [dict(r, workspace=name_of(r["workspace"])) for r in rows
                             if visible(r["workspace"]) or peer_job_visible(r["workspace"])]}
        if call in ("job_status", "job_output", "job_cancel"):
            job_id = args.get("job_id")
            st = jobs.status(job_id)
            if not visible(st["workspace"]) and not (call != "job_cancel" and peer_job_visible(st["workspace"])):
                raise ExecutionDenied("job_not_found")
            if call == "job_cancel":
                return jobs.cancel(job_id)
            if call == "job_output":
                return jobs.output(job_id, args.get("offset", 0), args.get("limit", 32768))
            st["workspace"] = name_of(st["workspace"])
            return st
        raise ExecutionDenied("runner_call_unknown")

    def _checkout_clients(self, client, authority):
        if type(client) is not str or not lab.CLIENT.fullmatch(client):
            raise ExecutionDenied("workspace_access_invalid")
        audience = authority["clients"]
        if audience is not None and client not in audience:
            raise ExecutionDenied("workspace_not_authorized")
        return [client] if audience is None else audience

    # -- self-upgrade ---------------------------------------------------------------------------
    def _check_upgrade_payload(self, payload):
        try:
            content, _, _ = self.upgrader.check(payload)
        except UpgradeRefused as refused:
            raise ExecutionDenied(refused.code) from None
        if self.needs_attention():
            raise ExecutionDenied("owner_intervention_required")
        self._rotation_guard()
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        return content

    def upgrade(self, payload, proof_token, challenge):
        """Execute an approved, signed StyNpilot upgrade. Everything that can fail BEFORE the machine changes happens
        first (proof check, records backup, download, package inspection, rollback copy); only then is the owner's
        one-time challenge consumed and the detached worker started. Returns immediately with ``pending``: the
        outcome is settled later from the worker's result (see status)."""
        content = self._check_upgrade_payload(payload)
        rid, _ = payload_hash(payload)
        if type(challenge) is not str or len(challenge) != 64:
            raise ExecutionDenied("challenge_unknown")
        fingerprint, passkey = self._prove(rid, proof_token, challenge, "approve")
        try:
            self._backup_records(rid)
            _, _, installed = self.upgrader.check(payload)
            with statelock.operation(self.dir):
                self._rotation_guard()                        # under the lock: a rotation cannot start or be mid-way now
                job = self.upgrader.prepare(rid, content, installed)
                try:
                    self._used_passkey(passkey, rid, "approve")
                    self.runs.consume(challenge=challenge, request_id=rid, decision="approve", proof=fingerprint,
                                      kind="upgrade")
                    unit = self.upgrader.start(rid, job)
                except BaseException:
                    if self.runs.status(rid)["state"] == "not_started":
                        shutil.rmtree(job, ignore_errors=True)
                    raise
        except statelock.Busy:
            raise ExecutionDenied("a_backup_or_restore_is_running_try_again") from None
        except UpgradeRefused as refused:
            raise ExecutionDenied(refused.code) from None
        except backup.BackupError as failed:
            raise ExecutionDenied("records_backup_failed_%s" % str(failed)[:40]) from None
        except ReleaseErrorTypes:
            raise ExecutionDenied("release_download_failed") from None
        except ExecutionDenied:
            raise
        except OSError as error:
            raise ExecutionDenied("could_not_prepare_%s" % type(error).__name__) from None
        return {"ok": None, "pending": True, "started": True, "request_id": rid, "unit": unit,
                "from_version": installed, "to_version": content["manifest"]["version"],
                "backup_scope": "installer_records_and_a_full_copy_of_the_current_version"}


    # -- release authority: build from an exact commit, then ONE approval signs, publishes and installs --------------------
    RELEASE_FIELDS = {"kind", "owner", "device", "intent", "expires_at"}

    def _need_authority(self):
        if self.authority is None:
            raise ExecutionDenied("release_publishing_not_configured")
        if self.authority.inspect is None:                # the package must pass exactly the checks the upgrade itself will make
            self.authority.inspect = lambda path, version: self.upgrader.inspect(
                path, {"version": version}, self.upgrader.installed_version())
        return self.authority

    def release_prepare(self, commit, version, branch=None, client=None):
        """GREEN: start building and verifying a release from an exact commit (background). Nothing is signed or published.
        Dev58: with ``branch`` the source is the owner's shared checkout itself (that branch must point at ``commit``),
        so nothing has to be on GitHub before the owner's single release approval. Dev62.1 ``client``: who asked (only
        that assistant, or the owner, may cancel the build)."""
        return self._prepare_verification(commit, version, allow_current=False, branch=branch, client=client)

    def release_build_cancel(self, commit, client=None, by_owner=False):
        """Dev62.1: stop a running release BUILD (never an approved release: see release_abandon). The assistant that
        started it may cancel it; the owner may cancel any build."""
        authority = self._need_authority()
        try:
            state = authority.status(commit)
        except AuthorityError as refused:
            raise ExecutionDenied(refused.code) from None
        if not by_owner:
            if type(client) is not str or not lab.CLIENT.fullmatch(client):
                raise ExecutionDenied("runner_call_invalid")
            if state.get("requested_by") != client:
                raise ExecutionDenied("build_not_yours_to_cancel")
        try:
            return authority.cancel_build(commit, "owner" if by_owner else client)
        except AuthorityError as refused:
            raise ExecutionDenied(refused.code) from None

    def _local_release_source(self, commit, branch):
        from .. import repo_git
        try:
            repo_git.validate_push(branch, commit, "0" * 40)
        except repo_git.WorkspaceError as error:
            raise ExecutionDenied(error.code) from None
        if self.jobs is None:
            raise ExecutionDenied("runner_not_available")
        try:
            bundle = self.jobs.export_push(self._workspace_path(repo_git.WORKSPACE), branch, commit)
        except (JobError, repo_git.WorkspaceError) as error:
            raise ExecutionDenied(getattr(error, "code", None) or "release_source_export_failed") from None
        return {"branch": branch, "bundle": bundle}

    def _prepare_verification(self, commit, version, *, allow_current, branch=None, client=None):
        self._no_lab_activity()
        authority = self._need_authority()
        if self._pending_release():                       # a pending release's inputs must not change under it
            raise ExecutionDenied("a_release_is_in_progress")
        try:
            installed = self.upgrader.installed_version()
            acceptable = self.upgrader.version_ge(version, installed) if allow_current else self.upgrader.version_gt(version, installed)
            if not acceptable:
                raise ExecutionDenied("not_newer_than_installed")
            with self._build_lock:
                state = authority.status(commit)
                active = self._builds.get(commit)
                if state.get("state") == "building" and (not allow_current or (active and active.is_alive())):
                    return state
                if (allow_current and state.get("state") == "ready" and state.get("version") == version
                        and state.get("lab_source_sha256") and state.get("checkout_bundle_sha256")):
                    return state
                authority.prepare_check(commit, version)
                self._builds = {sha: thread for sha, thread in self._builds.items() if thread.is_alive()}
                if self._builds:
                    raise ExecutionDenied("another_build_is_running")
                source = self._local_release_source(commit, branch) if branch is not None else None
                thread = threading.Thread(target=self._build_in_background,
                                          args=(commit, version, installed, source, client), daemon=True)
                self._builds[commit] = thread
                thread.start()
        except UpgradeRefused as refused:
            raise ExecutionDenied(refused.code) from None
        except AuthorityError as refused:
            raise ExecutionDenied(refused.code) from None
        return {"state": "building"}

    def _build_in_background(self, commit, version, installed, source=None, client=None):
        try:
            extra = {"requested_by": client} if client else {}
            if source is None:
                self.authority.prepare(commit, version, installed, **extra)
            else:
                self.authority.prepare(commit, version, installed, source=source, **extra)
        except Exception:
            pass                                               # the record (written by prepare) says what happened

    def release_status(self, commit):
        try:
            return self._need_authority().status(commit)
        except AuthorityError as refused:
            raise ExecutionDenied(refused.code) from None

    def release_intent(self, commit, version, review_note="", push=None, host=None):
        """What the owner would be asked to approve, derived ONLY from the installer's own verified build record.
        Dev58 ``push`` = {"branch", "expected_remote"}: the same approval first pushes that exact commit (non-forced).
        Dev64-C ``host`` = "forgejo-local": publish to (and push to) this computer's own Forgejo instead of GitHub."""
        from . import release_direct, release_local
        authority = self._need_authority()
        if host not in (None, "", "github", release_local.HOST, release_direct.HOST):
            raise ExecutionDenied("release_host_invalid")
        local = host == release_local.HOST
        # Dev68 SMOKE: host='direct-local' keeps the signed release on this computer and installs it from there. No Git
        # host is involved and nothing is pushed (mirroring is a separate, optional operation).
        direct = host == release_direct.HOST
        if direct and push is not None:
            raise ExecutionDenied("direct_install_does_not_push_mirror_separately")
        try:
            if local:
                binding = release_local.current_binding(self.dir)   # Dev64-C review-4: the exact repository, bound
            elif push is not None:
                from .repo_push import Transport
                if not Transport(self.dir).ready():
                    raise ExecutionDenied("git_push_credential_unavailable")
            out = (authority.intent(commit, version, review_note, push=push) if push is not None
                   else authority.intent(commit, version, review_note))
        except AuthorityError as refused:
            raise ExecutionDenied(refused.code) from None
        if local:
            out.update(host=release_local.HOST, local=binding)
        if direct:
            out.update(host=release_direct.HOST)
        return out

    def _publisher(self, intent):
        """Dev64-C: where an approved release is published. GitHub (the authority itself) unless the intent says local."""
        from . import release_direct, release_local
        if intent.get("host") == release_direct.HOST:
            return release_direct.DirectPublisher(self._need_authority(), self.dir)   # Dev68: kept on this computer
        if intent.get("host") == release_local.HOST:
            try:                                  # bound: the registration AND the live repository must still be the approved one
                return release_local.LocalPublisher(self._need_authority(), self.dir, binding=intent.get("local"))
            except AuthorityError as refused:
                raise ExecutionDenied(refused.code) from None
        return self._need_authority()

    def _check_release_payload(self, payload):
        authority = self._need_authority()
        if set(payload) != self.RELEASE_FIELDS or payload["owner"] != self.owner or payload["device"] != self.device:
            raise ExecutionDenied("plan_invalid_or_expired")
        expiry = payload["expires_at"]
        if type(expiry) is not str or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", expiry):
            raise ExecutionDenied("plan_invalid_or_expired")
        when = datetime.strptime(expiry, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if not 0 < (when - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        want = payload["intent"]
        if type(want) is not dict:
            raise ExecutionDenied("plan_invalid_or_expired")
        push = want.get("push")
        from . import release_direct, release_local
        direct = want.get("host") == release_direct.HOST
        if direct and ("local" in want or push is not None):
            raise ExecutionDenied("plan_invalid_or_expired")
        if (not direct and ("host" in want or "local" in want)
                and (want.get("host") != release_local.HOST or "local" not in want)):
            raise ExecutionDenied("plan_invalid_or_expired")
        try:
            if push is None:
                have = authority.intent(want.get("commit"), want.get("version"), want.get("review_note", ""))
            elif type(push) is not dict:
                raise ExecutionDenied("plan_invalid_or_expired")
            else:
                have = authority.intent(want.get("commit"), want.get("version"), want.get("review_note", ""),
                                        push={"branch": push.get("branch"), "expected_remote": push.get("expected_remote")})
        except AuthorityError as refused:
            raise ExecutionDenied(refused.code) from None
        if direct:
            have.update(host=release_direct.HOST)
        elif "host" in want:
            try:                                              # the CURRENT registration and live repository, before anything is spent
                owner, repo, _ = release_local.registration(self.dir)
                if (type(want["local"]) is not dict or want["local"].get("url")
                        != "%s/%s/%s.git" % (release_local.ORIGIN, owner, repo)):
                    raise ExecutionDenied("local_destination_changed_since_the_request")
                have.update(host=release_local.HOST, local=release_local.current_binding(self.dir))
            except AuthorityError as refused:
                raise ExecutionDenied(refused.code) from None
            if have["local"] != want["local"]:
                raise ExecutionDenied("local_destination_changed_since_the_request")
        if have != want:
            raise ExecutionDenied("release_intent_does_not_match_the_verified_build")
        try:
            trusted = self.upgrader.keys
            if have["key_id"] not in trusted:
                raise ExecutionDenied("release_key_not_trusted_by_this_machine")
            installed = self.upgrader.installed_version()
        except ReleaseErrorTypes:
            raise ExecutionDenied("trusted_keys_unreadable") from None
        except UpgradeRefused as refused:
            raise ExecutionDenied(refused.code) from None
        if not self.upgrader.version_gt(have["version"], installed):
            raise ExecutionDenied("not_newer_than_installed")
        if have["from_min"] and not self.upgrader.version_ge(installed, have["from_min"]):
            raise ExecutionDenied("installed_version_too_old_for_this_release")
        self._release_gate(payload_hash(payload)[0])
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        return have

    # The approval is RESERVED (challenge used, run recorded) before anything external happens. From then on the release is a
    # recorded transaction: authorized -> reserved -> signed -> drafted -> uploaded -> published -> started. An interruption at any
    # step leaves the transaction on disk and the approval spent; ``release_resume`` continues only that exact operation.
    TX_STATES = ("authorized", "reserved", "pushed", "signed", "drafted", "uploaded", "published", "started")
    TX_LIFETIME = 24 * 3600

    def _tx_path(self, rid):
        if type(rid) is not str or not re.fullmatch(r"[0-9a-f]{64}", rid):
            raise ExecutionDenied("request_id_invalid")
        return self.dir / "release-tx" / (rid + ".json")

    def _tx_load(self, rid):
        try:
            tx = json.loads(self._tx_path(rid).read_text())
        except (OSError, ValueError):
            return None
        return tx if type(tx) is dict and tx.get("state") in self.TX_STATES + ("abandoned",) else None

    def _tx_save(self, tx):
        path = self._tx_path(tx["rid"])
        path.parent.mkdir(exist_ok=True, mode=0o700)
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, json.dumps(tx, sort_keys=True).encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def _tx_resumable(self, tx):
        return bool(tx and tx["state"] in self.TX_STATES[:-1] and self.clock_now() - tx["created"] <= self.TX_LIFETIME)

    def clock_now(self):
        return time.time()

    def _settle(self, rid):
        """Settle an upgrade run from its job folder - except a release whose worker was never launched: that one belongs to its
        transaction (it can still be resumed) and must not be blamed on a vanished worker."""
        if self._release_pending(rid) and not (self.upgrader.job_dir(rid) / "unit").exists():
            return False
        return self.upgrader.reconcile(rid)

    def _release_gate(self, rid):
        """No release step while the machine needs the owner or another change is running."""
        self._no_lab_activity()
        if self.needs_attention():
            raise ExecutionDenied("owner_intervention_required")
        self._settle_upgrades()
        if self.needs_attention():                        # settling an outstanding upgrade can itself raise attention
            raise ExecutionDenied("owner_intervention_required")
        if [r for r in self.runs.running() if r != rid]:
            raise ExecutionDenied("another_change_is_still_running")
        self._rotation_guard()

    def _tx_copy_path(self, rid):
        return self._tx_path(rid).with_suffix(".deb")

    def _tx_data(self, tx):
        """The approved package as this transaction pinned it. Re-checked against the approved hash and size every time it is used."""
        intent = tx["intent"]
        try:
            fd = os.open(self._tx_copy_path(tx["rid"]), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            raise AuthorityError("approved_package_missing") from None
        try:
            data = os.read(fd, intent["size"] + 1)
        finally:
            os.close(fd)
        if len(data) != intent["size"] or hashlib.sha256(data).hexdigest() != intent["sha256"]:
            raise AuthorityError("approved_package_changed")
        return data

    def _pending_release(self):
        d = self.dir / "release-tx"
        for p in (d.glob("*.json") if d.is_dir() else ()):
            if self.runs.status(p.stem)["state"] == "running" and self._release_pending(p.stem):
                return True
        return False

    def _release_pending(self, rid):
        """True for a spent release approval whose transaction is not finished (it stays 'running' and is not 'attention')."""
        tx = self._tx_load(rid)
        if tx is None or tx["state"] in ("started", "abandoned"):
            return False
        if self.clock_now() - tx["created"] > self.TX_LIFETIME:
            self._tx_abandon(tx)
            return False
        return True

    def _tx_abandon(self, tx, why=None):
        rid = tx["rid"]
        tx["state"] = "abandoned"
        if why:
            tx["abandoned_because"] = why
        self._tx_save(tx)
        self._tx_copy_path(rid).unlink(missing_ok=True)
        self.runs.finish(rid, "failed", {"ok": False, "approval_spent": True, "release_state": "abandoned_after_%s" % tx.get("last", "?"),
                                         "resumable": False, **({"abandoned_because": why} if why else {})})

    # Before "published" nothing of the release is public (a GitHub draft at most) and nothing was installed.
    ABANDONABLE = ("authorized", "reserved", "pushed", "signed", "drafted", "uploaded")

    def release_abandon(self, rid, by="assistant"):
        """Dev62: give up a stalled release NOW instead of waiting for the 24-hour expiry. It only stops: nothing is
        installed or undone and the spent approval is never reused. Needs no approval (it can never make a change happen).
        A release that may already be public cannot be abandoned: once a GitHub release may exist (signed and later) the
        real GitHub state is checked under the lock first, and any doubt refuses (review: make_public can succeed and the
        reply be lost before 'published' is recorded). A source push that already happened is reported, not hidden."""
        tx = self._tx_load(rid)
        if tx is None or self.runs.status(rid)["state"] != "running":
            raise ExecutionDenied("nothing_to_abandon")
        if tx["state"] not in self.ABANDONABLE:
            raise ExecutionDenied("release_already_public_cannot_abandon")
        try:
            with statelock.operation(self.dir):
                tx = self._tx_load(rid)                          # again, under the lock
                if tx is None or tx["state"] not in self.ABANDONABLE or self.runs.status(rid)["state"] != "running":
                    raise ExecutionDenied("nothing_to_abandon")
                where = ("local" if tx["intent"].get("host") in ("forgejo-local", "direct-local")   # Dev64-C/Dev68 wording
                         else "github")
                remote = "no_%s_release_was_created" % where
                if tx["state"] in ("signed", "drafted", "uploaded"):
                    try:
                        private = self._publisher(tx["intent"]).still_private(tx["manifest"], tx.get("release_id"))
                    except Exception:                            # noqa: BLE001 - unknown is never "private"
                        raise ExecutionDenied("release_%s_state_unknown_try_again_or_resume" % where) from None
                    if not private:
                        raise ExecutionDenied("release_is_already_public_resume_it_to_finish")
                    remote = "%s_release_is_still_a_private_draft" % where
                pushed = None
                push = tx["intent"].get("push")
                if push and tx["state"] != "authorized":
                    # 'reserved' may have pushed and stopped before recording it: say "maybe", never "no".
                    pushed = {"branch": push["branch"], "commit": tx["intent"]["commit"],
                              "status": "possibly_pushed" if tx["state"] == "reserved" else "pushed"}
                tx.update(abandoned_at=int(self.clock_now()), abandoned_by=by, remote_check=remote)
                self._tx_abandon(tx, "abandoned_on_request")
        except statelock.Busy:
            raise ExecutionDenied("a_backup_or_restore_is_running_try_again") from None
        out = {"ok": True, "request_id": rid, "abandoned_after": tx.get("last", "?"), "release_published": False,
               "installed": False, "remote_check": remote, "approval_spent": True,
               "note": "The release was not published or installed. A new release needs a new approval."}
        if pushed:
            out["source_push"] = dict(pushed, note="The source branch was (or may have been) pushed to %s before "
                                                    "the stop; a push is never undone." % (
                                                        "this computer's Forgejo" if where == "local" else "GitHub"))
        return out

    def release(self, payload, proof_token, challenge):
        """ONE approval. Order: validate everything that can be validated; check the owner's proof and that the challenge is fresh,
        unused and for this decision; do the checks that need no external effect; THEN reserve the approval durably; only then
        sign, publish (draft -> verified -> public) and start the protected upgrade. Never half-spends silently."""
        authority = self._need_authority()
        intent = self._check_release_payload(payload)
        rid, _ = payload_hash(payload)
        if type(challenge) is not str or len(challenge) != 64:
            raise ExecutionDenied("challenge_unknown")
        fingerprint, passkey = self._prove(rid, proof_token, challenge, "approve")
        self.runs.peek(challenge=challenge, request_id=rid, decision="approve")
        try:
            self._publisher(intent).preflight(intent)
            self._backup_records(rid)
            data = authority.package_bytes(intent["commit"])
            if len(data) != intent["size"] or hashlib.sha256(data).hexdigest() != intent["sha256"]:
                raise AuthorityError("verified_package_was_altered")
            with statelock.operation(self.dir):
                self._rotation_guard()                        # before anything is reserved or spent
                tx = {"rid": rid, "intent": intent, "state": "authorized", "created": self.clock_now(), "last": "authorized"}
                self._tx_path(rid).parent.mkdir(exist_ok=True, mode=0o700)
                self._tx_copy_path(rid).unlink(missing_ok=True)
                _write_private(self._tx_copy_path(rid), data)         # this release's own copy: rebuilds and pruning cannot touch it
                self._tx_save(tx)
                try:
                    self._used_passkey(passkey, rid, "approve")
                    self.runs.consume(challenge=challenge, request_id=rid, decision="approve", proof=fingerprint, kind="release")
                except BaseException:
                    if self.runs.status(rid)["state"] == "not_started":
                        self._tx_path(rid).unlink(missing_ok=True)       # nothing was spent: nothing to resume
                        self._tx_copy_path(rid).unlink(missing_ok=True)
                    raise
                tx.update(state="reserved", last="reserved")
                try:
                    self._tx_save(tx)
                except OSError:
                    pass                                              # the run record itself still says approval was spent
                return self._release_continue(tx)
        except statelock.Busy:
            raise ExecutionDenied("a_backup_or_restore_is_running_try_again") from None
        except AuthorityError as failed:
            raise ExecutionDenied("release_" + failed.code) from None
        except backup.BackupError as failed:
            raise ExecutionDenied("records_backup_failed_%s" % str(failed)[:40]) from None
        except OSError as error:
            raise ExecutionDenied("could_not_prepare_%s" % type(error).__name__) from None

    def release_resume(self, rid):
        """Continue a release whose approval was already spent and which stopped part-way. Needs no new approval and can do nothing
        but finish the exact operation the owner approved (the intent is re-derived and must still match)."""
        self._need_authority()
        tx = self._tx_load(rid)
        if tx is None or tx["state"] in ("started", "abandoned") or self.runs.status(rid)["state"] != "running":
            raise ExecutionDenied("nothing_to_resume")
        if not self._release_pending(rid):
            raise ExecutionDenied("release_approval_expired_start_again_with_a_new_approval")
        try:
            with statelock.operation(self.dir):
                self._rotation_guard()
                if tx["state"] == "authorized":              # the approval WAS spent (the run is 'running'); only the note was lost
                    tx.update(state="reserved", last="reserved")
                    self._tx_save(tx)
                return self._release_continue(tx)
        except statelock.Busy:
            raise ExecutionDenied("a_backup_or_restore_is_running_try_again") from None

    def _release_continue(self, tx):
        """Run the remaining steps of a RESERVED release. Any failure is reported as 'approval spent, here is where it stopped'."""
        authority, rid, intent = self.authority, tx["rid"], tx["intent"]

        def at(state):
            new = dict(tx, state=state, last=state)
            self._tx_save(new)                                 # only a state that reached the disk counts as reached
            tx.update(new)
        try:
            self._release_gate(rid)
            if intent["key_id"] not in self.upgrader.keys or authority.key_entry()["key_id"] != intent["key_id"]:
                raise ExecutionDenied("release_key_not_trusted_by_this_machine")
            installed = self.upgrader.installed_version()
            if not self.upgrader.version_gt(intent["version"], installed):
                raise ExecutionDenied("not_newer_than_installed")
            if intent["from_min"] and not self.upgrader.version_ge(installed, intent["from_min"]):
                raise ExecutionDenied("installed_version_too_old_for_this_release")
            data = self._tx_data(tx)
            if tx["state"] == "reserved" and intent.get("push"):
                self._release_push(intent)
                at("pushed")
            publisher = self._publisher(intent)                 # Dev64-C: GitHub, or this computer's Forgejo
            if tx["state"] in ("reserved", "pushed"):
                note = ["Release approved on the owner's phone; built from commit %s." % intent["commit"][:12],
                        "Tests: %d passed, %d failed; the package built identically twice." % (intent["tests_passed"], intent["tests_failed"])]
                manifest = publisher.manifest_for(intent, note)
                tx.update(manifest=manifest, signature=authority.sign(manifest))
                at("signed")
            manifest, signature = tx["manifest"], tx["signature"]
            if tx["state"] == "signed":
                tx["release_id"] = publisher.draft(manifest, intent["commit"], rid)
                at("drafted")
            if tx["state"] == "drafted":
                authority._inspect(self._tx_copy_path(rid), intent["version"])
                data = self._tx_data(tx)                           # the actual bytes, against the approved hash and size, right now
                publisher.upload_and_verify(tx["release_id"], manifest, signature, data, intent["commit"], rid)
                at("uploaded")
            if tx["state"] == "uploaded":
                publisher.make_public(tx["release_id"], manifest, signature, self._tx_data(tx), intent["commit"], rid)
                at("published")
            unit, installed = self._release_start_upgrade(tx, manifest, signature)
            at("started")
            self._tx_copy_path(rid).unlink(missing_ok=True)        # the pinned copy is only needed until the upgrade has its own
        except BaseException as failed:
            if isinstance(failed, (KeyboardInterrupt, SystemExit)):
                raise
            code = (failed.code if isinstance(failed, (AuthorityError, ExecutionDenied, UpgradeRefused)) else
                    "download_failed" if isinstance(failed, ReleaseErrorTypes) else type(failed).__name__)
            raise ExecutionDenied("release_approval_spent_stopped_after_%s_resumable_%s_%s" % (
                tx["state"], "yes" if self._tx_resumable(tx) else "no", str(code)[:60])) from None
        return {"ok": None, "pending": True, "started": True, "request_id": rid, "unit": unit,
                "from_version": installed, "to_version": manifest["version"],
                "backup_scope": "installer_records_and_a_full_copy_of_the_current_version"}

    def _release_push(self, intent):
        """Dev58: the approved, non-forced push of the exact commit from the very bundle the build used. A resumed release
        whose push already landed sees the branch at ``commit``: pushing again with that as the expected value is a
        no-op that proves it; anything else stops (nothing is forced)."""
        from .. import repo_git
        from .repo_push import Transport
        push, commit = intent["push"], intent["commit"]
        bundle = self.authority.source_bundle(commit)
        if hashlib.sha256(bundle).hexdigest() != push["bundle_sha256"]:
            raise AuthorityError("source_bundle_changed")
        transport = Transport(self.dir)
        send = transport.publish
        from . import release_local
        if intent.get("host") == release_local.HOST:
            # Dev64-C: push to the owner-registered local Forgejo repository (Dev64-A2 path, loopback-gated sandbox).
            from . import publishing
            try:
                data = publishing.require_current(publishing.record(self.dir, "stynpilot", release_local.DESTINATION))
            except publishing.PublishRefused as refused:
                raise AuthorityError("local_release_" + refused.code) from None
            self._publisher(intent)                       # the bound repository, live, before the push
            if data["url"] != (intent.get("local") or {}).get("url"):
                raise AuthorityError("local_destination_changed_since_approval")

            def send(bundle, branch, commit, expected):
                transport.publish_project(bundle, data, branch, commit, expected)
        try:
            send(bundle, push["branch"], commit, push["expected_remote"])
        except repo_git.WorkspaceError as first:
            try:
                send(bundle, push["branch"], commit, commit)
            except repo_git.WorkspaceError:
                raise ExecutionDenied("release_push_" + str(first.code if hasattr(first, "code") else first)[:40]) from None

    def _release_start_upgrade(self, tx, manifest, signature):
        rid = tx["rid"]
        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        upgrade_payload = {"kind": "upgrade", "software": "stynpilot-self", "owner": self.owner, "device": self.device,
                           "manifest": manifest, "signature": signature, "expires_at": expires}
        content, _, installed = self.upgrader.check(upgrade_payload)
        job = self.upgrader.job_dir(rid)
        if job.exists() and not (job / "job.json").exists():
            shutil.rmtree(job, ignore_errors=True)               # an interrupted preparation: start that part over
        if not job.exists():
            for attempt in range(6):                              # GitHub can take a few seconds to serve a new release
                try:
                    job = self.upgrader.prepare(rid, content, installed)
                    break
                except ReleaseErrorTypes:
                    if attempt == 5:
                        raise
                    self._sleep(5)
                except UpgradeRefused as refused:
                    if refused.code != "download_does_not_match_signed_manifest" or attempt == 5:
                        raise
                    self._sleep(5)
        unit_file = job / "unit"
        unit = unit_file.read_text() if unit_file.exists() else self.upgrader.start(rid, job)
        return unit, installed

    def _backup_records(self, rid):
        """The installer's own records (ledgers, snapshots) saved before an upgrade, hash-verified on the way."""
        out = self.dir / "upgrade-backups" / ("records-%s.tar" % rid[:16])
        if out.exists():
            return
        backup.make_backup(self.dir, out, kind="root")
        backup.read_backup(out, expected_kind="root")             # read back and verify every hash
        keep = sorted((self.dir / "upgrade-backups").glob("records-*.tar"), key=lambda p: p.stat().st_mtime)
        for old in keep[:-5]:
            old.unlink()

    # -- install ------------------------------------------------------------------------------
    def _check_software_profile(self, payload):
        from . import software_profiles
        if self.passkeys is None:
            raise ExecutionDenied("software_profile_requires_passkey")
        try:
            software_profiles.check(payload, self.owner, self.device, self.runs.clock())
        except software_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        if self.software_profiles.status(payload["client"])["revision"] != payload["revision"]:
            raise ExecutionDenied("software_profile_changed")
        if payload["mode"] == "grant" and (not apt.archive_signer_pinned(self.sources_root)
                                           or apt.policy_fingerprint(self.run) != payload["apt_policy"]):
            raise ExecutionDenied("software_profile_apt_policy_changed_or_unpinned")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        return payload

    def _check_service_profile(self, payload):
        if self.passkeys is None or type(self.owner_uid) is not int or self.owner_uid <= 0:
            raise ExecutionDenied("service_profile_requires_passkey")
        try:
            service_profiles.check(payload, self.owner, self.device, self.runs.clock())
            state = self.services.status(payload["client"])
            if state["revision"] != payload["revision"]:
                raise ExecutionDenied("service_profile_changed")
            if payload["mode"] == "grant" and any(
                    self.services.identity(unit) != digest for unit, digest in payload["targets"].items()):
                raise ExecutionDenied("service_definition_changed")
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        return payload

    def _check_system_service_profile(self, payload):
        from . import system_service_profiles
        if self.passkeys is None:
            raise ExecutionDenied("system_service_profile_requires_passkey")
        try:
            system_service_profiles.check(payload, self.owner, self.device, self.runs.clock())
            if self.system_services.status(payload["client"])["revision"] != payload["revision"]:
                raise ExecutionDenied("system_service_profile_changed")
            if payload["mode"] == "grant" and any(
                    self.system_services.identity(unit) != digest for unit, digest in payload["targets"].items()):
                raise ExecutionDenied("system_service_definition_changed")
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        return payload

    def _desktop_digest(self, app_id):
        """Root-side SHA-256 of the .desktop file the owner's session would use for ``app_id``."""
        import pwd
        from .. import desktop_session
        try:
            home = pwd.getpwuid(self.owner_uid).pw_dir
            return desktop_session.locate(home, app_id)[1]
        except (KeyError, TypeError):
            raise ExecutionDenied("desktop_owner_unknown") from None
        except desktop_session.DesktopError as error:
            raise ExecutionDenied(error.code) from None

    def _check_desktop_profile(self, payload):
        if self.passkeys is None or type(self.owner_uid) is not int or self.owner_uid <= 0:
            raise ExecutionDenied("desktop_app_profile_requires_passkey")
        try:
            self.desktop.check(payload, self.owner, self.device, self.runs.clock())
            if self.desktop.status(payload["client"])["revision"] != payload["revision"]:
                raise ExecutionDenied("desktop_app_profile_changed")
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        if payload["mode"] == "grant" and any(self._desktop_digest(app) != digest
                                              for app, digest in payload["targets"].items()):
            raise ExecutionDenied("desktop_app_definition_changed")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        return payload

    def _check_hardware_profile(self, payload):
        from .. import hardware_controls
        if self.passkeys is None:
            raise ExecutionDenied("hardware_profile_requires_passkey")
        try:
            self.hardware.check(payload, self.owner, self.device, self.runs.clock())
            if self.hardware.status(payload["client"])["revision"] != payload["revision"]:
                raise ExecutionDenied("hardware_profile_changed")
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        if payload["mode"] == "grant" and any(hardware_controls.digest(control) != value
                                              for control, value in payload["targets"].items()):
            raise ExecutionDenied("hardware_profile_invalid")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        return payload

    def _check_fixed_book(self, payload):
        book, digest = self._fixed_books[payload["action"]]
        if self.passkeys is None:
            raise ExecutionDenied(payload["action"] + "_requires_passkey")
        try:
            book.check(payload, self.owner, self.device, self.runs.clock())
            if book.status(payload["client"])["revision"] != payload["revision"]:
                raise ExecutionDenied(payload["action"] + "_changed")
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        try:
            changed = payload["mode"] == "grant" and any(digest(t) != v for t, v in payload["targets"].items())
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        if changed:
            raise ExecutionDenied(payload["action"] + "_invalid")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        return payload

    def _container_digest(self, target):
        """Dev46: SHA-256 over the compose file and the project's .env, inside an ENROLLED workspace only."""
        import hashlib
        from .. import containers
        try:
            workspace, rel = containers.split_target(target)
        except containers.ContainerError as error:
            raise service_profiles.ProfileError(error.code) from None
        if self.jobs is None:
            raise service_profiles.ProfileError("container_workspace_not_authorized")
        path = self._workspace_path(workspace)
        if not any(row["path"] == path for row in self.jobs.workspaces()):
            raise service_profiles.ProfileError("container_workspace_not_authorized")
        # Dev58: the installer runs with ProtectHome=yes, so it cannot (and must not) open workspace files itself; live
        # Dev57 refused every grant with container_compose_file_missing. The owner-identity helper reads them
        # fd-relative (regular, single-link, same file system, no links, bounded) and the digest is unchanged.
        try:
            compose, env = self.jobs.compose_files(path, rel)
        except JobError as error:
            code = str(getattr(error, "code", None) or error)
            known = ("container_compose_file_missing", "container_file_is_a_link", "container_compose_file_unreadable",
                     "container_target_invalid")
            raise service_profiles.ProfileError(code if code in known else "container_compose_file_unreadable") from None
        digest = hashlib.sha256(b"stynpilot-compose-v1\0")
        for data in (compose, env or b""):
            digest.update(hashlib.sha256(data).digest())
        return digest.hexdigest()

    def _screen_input(self, args, confirm):
        """Dev46: keyboard/pointer input within the screen grant (the owner service checked the visible session)."""
        from . import uinput_input
        if (type(args) is not dict or set(args) != {"client", "actions"} or type(args["client"]) is not str
                or not service_profiles.CLIENT.fullmatch(args["client"])):
            raise ExecutionDenied("input_request_invalid")
        try:
            actions = [uinput_input.validate(a) for a in args["actions"]] if type(args["actions"]) is list else None
        except uinput_input.InputError as error:
            raise ExecutionDenied(error.code) from None
        if not actions or len(actions) > 20:
            raise ExecutionDenied("input_actions_invalid")
        if confirm is None:
            raise ExecutionDenied("software_dispatch_confirmation_required")
        try:
            audit = self.screen.admit(args["client"], "input", _screen_digest("input"), "session", confirm())
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        outcome = "failed"
        try:
            sent = uinput_input.perform(actions)
            outcome = "done"
            return {"audit_id": audit, "sent": sent}
        except uinput_input.InputError as error:
            outcome = error.code
            raise ExecutionDenied(error.code) from None
        finally:
            self.screen.record(args["client"], audit, outcome)

    # -- Dev46 M15: install anything, owner decides ------------------------------------------------------------
    _FOREIGN_KEYS = {"client", "source", "scope", "tier", "file_type", "sha256", "file", "package", "risks",
                     "alternatives", "undo_text"}

    def _owner_account(self):
        if type(self.owner_uid) is not int or self.owner_uid <= 0:
            raise ExecutionDenied("foreign_install_unavailable")
        try:
            entry = pwd.getpwuid(self.owner_uid)
        except KeyError:
            raise ExecutionDenied("foreign_install_unavailable") from None
        return entry.pw_uid, entry.pw_gid, entry.pw_dir

    def _foreign_runner(self):
        from .. import foreign_software
        uid, gid, home = self._owner_account()
        return foreign_software.Runner(uid, gid, home)

    def _check_foreign_payload(self, payload):
        from .. import foreign_software as fs
        if set(payload) != self._RUNNER_KEYS | self._FOREIGN_KEYS or payload["owner"] != self.owner \
                or payload["device"] != self.device or type(payload["client"]) is not str \
                or not lab.CLIENT.fullmatch(payload["client"]):
            raise ExecutionDenied("foreign_install_invalid")
        try:
            source = fs.check_source(payload["source"])
        except fs.ForeignError:
            raise ExecutionDenied("foreign_install_invalid") from None
        is_file = source["kind"] == "url"
        if (source != payload["source"] or payload["name"] != fs.label(source)[:64]
                or payload["tier"] not in ("green", "yellow") or payload["scope"] not in ("user", "system")
                or (payload["file_type"] not in fs.FILE_TYPES if is_file else payload["file_type"] != "")
                or not (fs._match(payload["sha256"], fs.SHA256) if is_file else payload["sha256"] == "")
                or not (fs._match(payload["file"], fs.FILENAME) and payload["file"] == fs.file_name(source["url"])
                        if is_file else payload["file"] == "")
                or not (fs._match(payload["package"], fs.DEB_NAME) if payload["file_type"] == "deb"
                        else payload["package"] == "")
                or type(payload["risks"]) is not list or len(payload["risks"]) > 24
                or not all(type(r) is str and len(r) <= 400 for r in payload["risks"])
                or type(payload["alternatives"]) is not list or len(payload["alternatives"]) > 10
                or not all(type(r) is str and len(r) <= 200 for r in payload["alternatives"])
                or type(payload["undo_text"]) is not str or len(payload["undo_text"]) > 300):
            raise ExecutionDenied("foreign_install_invalid")
        # Scope follows the type (only a script may be run as the user OR as administrator).
        wanted = {"snap": "system", "ppa": "system", "pipx": "user", "npm": "user", "cargo": "user"}.get(source["kind"])
        if is_file:
            wanted = {"deb": payload["scope"], "script": payload["scope"]}.get(payload["file_type"], "user")
        if payload["scope"] != wanted:
            raise ExecutionDenied("foreign_install_invalid")
        if fs.native_review_required(source, payload["file_type"], payload["scope"]):
            raise ExecutionDenied("native_owner_review_required")
        # The one hard no: StyNpilot's own control system.
        if fs.protected_name(payload["name"]) or fs.protected_name(payload["package"]) or (
                source["kind"] == "ppa" and any(fs.protected_name(p) for p in source["packages"])):
            raise ExecutionDenied("foreign_install_protects_stynpilot")
        if self.passkeys is None:
            raise ExecutionDenied("foreign_install_unavailable")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            raise ExecutionDenied("foreign_install_invalid") from None
        if not 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        if self.needs_attention() or self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("foreign_install_decision_unavailable")
        return payload

    def _foreign_stage(self, payload):
        """Copy the owner's downloaded file into the installer's own folder and check it is byte-for-byte the file the
        owner approved. Returns the root-held path; nothing the owner account controls is used after this."""
        from .. import foreign_software as fs
        _uid, _gid, home = self._owner_account()
        src = fs.downloads_dir(home) / payload["sha256"] / payload["file"]
        folder = Path(self.dir) / "foreign"
        folder.mkdir(mode=0o700, exist_ok=True)
        target = folder / ("%s-%s" % (payload["sha256"][:16], payload["file"]))
        temp = folder / (".in-" + secrets.token_hex(6))
        digest, size = hashlib.sha256(), 0
        # Resolve every directory without following owner-controlled symlinks. Root must never
        # become a reader of privileged files on behalf of a foreign download request.
        parent = None
        try:
            if not src.is_absolute():
                raise OSError("nonabsolute download path")
            parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            for component in src.parts[1:-1]:
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                dir_fd=parent)
                os.close(parent)
                parent = child
            if os.fstat(parent).st_uid != _uid:
                raise OSError("download directory owner changed")
            fd = os.open(src.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        except OSError:
            raise ExecutionDenied("foreign_install_file_missing") from None
        finally:
            if parent is not None:
                os.close(parent)
        try:
            with os.fdopen(fd, "rb") as inp, open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                                          0o600), "wb") as out:
                info = os.fstat(inp.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != _uid or info.st_nlink != 1:
                    raise ExecutionDenied("foreign_install_file_missing")
                for block in iter(lambda: inp.read(1 << 20), b""):
                    size += len(block)
                    if size > fs.MAX_DOWNLOAD:
                        raise ExecutionDenied("foreign_install_file_changed")
                    digest.update(block)
                    out.write(block)
                out.flush()
                os.fsync(out.fileno())
            if digest.hexdigest() != payload["sha256"]:
                raise ExecutionDenied("foreign_install_file_changed")
            os.chmod(temp, 0o644)
            os.replace(temp, target)
        finally:
            temp.unlink(missing_ok=True)
        return target

    def _foreign_install(self, payload):
        from .. import foreign_software as fs
        if managed_activity.held(self.dir):
            raise JobError("managed_activity_busy")
        runner = self._foreign_runner()
        staged, handle = None, None
        rid = payload_hash(payload)[0]
        rows, row = None, None
        try:
            if payload["source"]["kind"] == "url":
                staged = self._foreign_stage(payload)
                if fs.detect(staged) != payload["file_type"]:
                    return {"ok": False, "action": "foreign_install", "stopped": "foreign_install_file_changed",
                            "changed_anything": False}
                if payload["file_type"] == "deb":
                    facts = fs.inspect_deb(staged)
                    if facts["package"] != payload["package"] or facts["touches_stynpilot"]:
                        return {"ok": False, "action": "foreign_install", "stopped": "foreign_install_protects_stynpilot"
                                if facts["touches_stynpilot"] else "foreign_install_file_changed", "changed_anything": False}
                handle = open(staged, "rb")
            folder, target = fs.import_destination(payload, runner.home)
            rows, row = fs.ledger_begin(self.dir, {"id": rid[:16], "request_id": rid, "client": payload["client"],
                         "destination": folder + "/" + target,
                         "name": payload["name"], "source": payload["source"], "file_type": payload["file_type"],
                         "sha256": payload["sha256"], "scope": payload["scope"], "at": int(time.time())})
            done = fs.perform(dict(payload, _root_path=str(staged) if staged else ""), handle, runner)
            if done["ok"]:
                row.update(phase="installed", installed=done["installed"], undo=done["undo"])
            else:
                row.update(phase="uncertain", stopped=done.get("stopped", "import_failed"))
            fs.ledger_save(self.dir, rows)
        except (fs.ForeignError, ExecutionDenied, OSError) as error:
            # A durable installing record survives any crash or error after dispatch.
            return {"ok": False, "action": "foreign_install", "stopped": getattr(error, "code", "foreign_io_failed"),
                    "changed_anything": None if row is not None else False,
                    "needs_owner_intervention": row is not None}
        finally:
            if handle is not None:
                handle.close()
            if staged is not None:
                staged.unlink(missing_ok=True)
        return {"action": "foreign_install", "changed_anything": True if done["ok"] else None, "install_id": rid[:16],
                "needs_owner_intervention": not done["ok"],
                **{k: v for k, v in done.items() if k != "undo"}, "undoable": bool(done.get("undo"))}

    def _check_foreign_recovery(self, payload):
        from .. import foreign_software as fs
        keys = {"install_id", "client", "record_sha256", "phase", "destination", "observation", "quiescent", "boot"}
        if (set(payload) != self._RUNNER_KEYS | keys or not self.passkeys
                or payload["name"] != "foreign-recovery" or payload["owner"] != self.owner
                or payload["device"] != self.device or type(payload["client"]) is not str
                or not lab.CLIENT.fullmatch(payload["client"])):
            raise ExecutionDenied("foreign_recovery_invalid")
        try:
            expiry = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            _, _, context = fs.recovery_context(self.dir, payload["install_id"], payload["client"], self._foreign_runner())
        except (ValueError, TypeError, fs.ForeignError) as error:
            raise ExecutionDenied(getattr(error, "code", "foreign_recovery_invalid")) from None
        if (not 0 < expiry.timestamp() - self.runs.clock() <= 3600
                or self.runs.status(payload_hash(payload)[0])["state"] != "not_started"):
            raise ExecutionDenied("foreign_recovery_decision_unavailable")
        if any(payload[k] != context[k] for k in keys):
            raise ExecutionDenied("foreign_recovery_evidence_changed")
        if not context["quiescent"] or context["observation"] == "unverified":
            raise ExecutionDenied("foreign_recovery_unverified")
        return payload

    def _recover_foreign_request(self, payload, proof, challenge):
        from .. import foreign_software as fs
        if self.runs.running() or managed_activity.held(self.dir):
            raise ExecutionDenied("managed_activity_busy")
        self._check_foreign_recovery(payload)
        rid = self._decide(payload, proof, challenge, "approve", "runner")
        try:
            context = {k: v for k, v in payload.items() if k not in self._RUNNER_KEYS}
            result = fs.acknowledge_recovery(self.dir, context, self._foreign_runner(), rid)
        except (fs.ForeignError, OSError) as error:
            result = {"ok": False, "stopped": getattr(error, "code", "foreign_recovery_io_failed"),
                      "changed_anything": None, "needs_owner_intervention": True}
        self._record_result(rid, "done" if result["ok"] else "needs_owner_intervention", result)
        return result

    def _foreign_call(self, call, args, confirm):
        from .. import foreign_software as fs
        if call == "foreign_recovery_status":
            if (type(args) is not dict or set(args) != {"client", "install_id"}
                    or type(args["client"]) is not str or not lab.CLIENT.fullmatch(args["client"])):
                raise ExecutionDenied("foreign_recovery_invalid")
            try:
                return fs.recovery_context(self.dir, args["install_id"], args["client"], self._foreign_runner())[2]
            except fs.ForeignError as error:
                raise ExecutionDenied(error.code) from None
        if call == "safe_install_profile":
            return self._fixed_book_call("safe_install_profile", "profile", args, confirm)
        if call == "foreign_list":
            if args:
                raise ExecutionDenied("foreign_request_invalid")
            return {"installs": [{k: r.get(k) for k in ("id", "client", "name", "source", "file_type", "scope",
                                                         "installed", "destination", "at", "removed", "phase", "stopped")} |
                                 {"undoable": bool(r.get("undo")) and r.get("phase", "installed") == "installed"}
                                 for r in fs.ledger_load(self.dir)][-100:]}
        if confirm is None:
            raise ExecutionDenied("software_dispatch_confirmation_required")
        if call == "foreign_uninstall":
            if (type(args) is not dict or set(args) != {"client", "install_id"}
                    or not re.fullmatch(r"[0-9a-f]{16}", str(args["install_id"]))):
                raise ExecutionDenied("foreign_request_invalid")
            confirm()
            rows = fs.ledger_load(self.dir)
            row = next((r for r in rows if r.get("id") == args["install_id"] and r.get("client") == args["client"]
                        and not r.get("removed")), None)
            if row is None:
                raise ExecutionDenied("foreign_install_not_found")
            if not row.get("undo") or row.get("phase", "installed") != "installed":
                raise ExecutionDenied("software_not_undoable")
            row.update(phase="removing", dispatch_boot=fs.boot_id())
            fs.ledger_save(self.dir, rows)
            try:
                result = fs.undo(row, self._foreign_runner())
            except fs.ForeignError as error:
                row.update(phase="uncertain", stopped=error.code)
                fs.ledger_save(self.dir, rows)
                raise ExecutionDenied(error.code) from None
            if result["ok"]:
                row.update(phase="removed", removed=True, removed_at=int(time.time()), removed_by=args["client"])
            else:
                row.update(phase="uncertain", stopped="foreign_remove_unconfirmed")
            fs.ledger_save(self.dir, rows)
            return {"install_id": row["id"], "removed": result["ok"], "output": result["output"],
                    "needs_owner_intervention": not result["ok"]}
        # safe_install_root: a strictly confined Snap, within the owner's one-time safe-installs permission.
        if (type(args) is not dict or set(args) != {"client", "source"} or type(args["client"]) is not str
                or not service_profiles.CLIENT.fullmatch(args["client"])):
            raise ExecutionDenied("safe_install_request_invalid")
        try:
            source = fs.check_source(args["source"])
        except fs.ForeignError:
            raise ExecutionDenied("safe_install_request_invalid") from None
        if source["kind"] != "snap" or source.get("classic") or fs.protected_name(source["name"]):
            raise ExecutionDenied("safe_install_needs_approval")
        if fs.native_review_required(source, ""):
            raise ExecutionDenied("safe_install_revision_review_required")
        try:
            audit = self.safe_installs.admit(args["client"], "strict-snaps", _safe_install_digest("strict-snaps"),
                                             "install", confirm())
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        outcome = "failed"
        try:
            done = fs.perform({"source": source, "scope": "system", "file_type": ""}, None, self._foreign_runner())
            outcome = "done" if done["ok"] else done["stopped"]
        except fs.ForeignError as error:
            outcome = error.code
            raise ExecutionDenied(error.code) from None
        finally:
            self.safe_installs.record(args["client"], audit, outcome)
        if done["ok"]:
            rows = fs.ledger_load(self.dir)
            rows.append({"id": secrets.token_hex(8),
                         "request_id": None, "client": args["client"], "name": source["name"], "source": source,
                         "file_type": "", "sha256": "", "scope": "system", "installed": done["installed"],
                         "undo": done["undo"], "at": int(time.time()), "removed": False})
            fs.ledger_save(self.dir, rows)
            done["install_id"] = rows[-1]["id"]
        return {"audit_id": audit, **{k: v for k, v in done.items() if k != "undo"}}

    def _root_device_call(self, call, args, confirm):
        """Dev46: installer-side Wake-on-LAN card settings and supervised fan control, within their grants."""
        from .. import wake_on_lan
        from . import fan_control
        if call == "fan_status":
            if args:
                raise ExecutionDenied("fan_request_invalid")
            try:
                hottest, tripped = fan_control.temperatures()
            except (fan_control.FanError, OSError):
                hottest, tripped = None, None
            return {"channels": fan_control.channels(), "supervised": sorted(k for k in fan_control._load(self.dir)
                                                                            if not k.startswith("__")),
                    "hottest_c": hottest, "trip": tripped}
        if call == "fan_restore":
            if args:
                raise ExecutionDenied("fan_request_invalid")
            return {"restored": fan_control.restore_all(self.dir)}       # only ever returns control to firmware
        keys = {"wol_root": {"client", "target", "operation"}, "fan_set": {"client", "target", "percent", "seconds"}}
        if (type(args) is not dict or set(args) != keys[call] or type(args["client"]) is not str
                or not service_profiles.CLIENT.fullmatch(args["client"])):
            raise ExecutionDenied(call.split("_")[0] + "_request_invalid")
        if confirm is None:
            raise ExecutionDenied("software_dispatch_confirmation_required")
        book, digest = (self.wol, wake_on_lan.digest) if call == "wol_root" else (self.fans, fan_control.digest)
        operation = args["operation"] if call == "wol_root" else "set"
        if call == "wol_root" and (operation not in ("enable", "disable", "status")
                                   or not wake_on_lan.NIC.fullmatch(str(args["target"]))):
            raise ExecutionDenied("wol_request_invalid")
        try:
            audit = book.admit(args["client"], args["target"], digest(args["target"]) if book.valid_target(
                args["target"]) else "0" * 64, operation, confirm())
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        outcome = "failed"
        try:
            if call == "wol_root":
                result = (wake_on_lan.nic_status(args["target"]) if operation == "status"
                          else wake_on_lan.nic_set(args["target"], operation == "enable"))
            else:
                result = fan_control.set_duty(self.dir, args["target"], args["percent"], args["seconds"])
            outcome = "done"
            return {"audit_id": audit, **result}
        except (wake_on_lan.WakeError, fan_control.FanError) as error:
            outcome = error.code
            raise ExecutionDenied(error.code) from None
        finally:
            book.record(args["client"], audit, outcome)

    def _check_adapter_profile(self, payload):
        from .. import adapters
        if self.passkeys is None:
            raise ExecutionDenied("adapter_profile_requires_passkey")
        try:
            self.adapters.check(payload, self.owner, self.device, self.runs.clock())
            if self.adapters.status(payload["client"])["revision"] != payload["revision"]:
                raise ExecutionDenied("adapter_profile_changed")
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        if payload["mode"] == "grant":
            definitions = payload["definitions"]
            if type(definitions) is not dict or set(definitions) != set(payload["targets"]):
                raise ExecutionDenied("adapter_profile_invalid")
            try:
                for name, definition in definitions.items():
                    if (type(definition) is not dict or definition.get("name") != name
                            or adapters.digest(definition) != payload["targets"][name]):
                        raise ExecutionDenied("adapter_definition_changed")
            except adapters.AdapterError as error:
                raise ExecutionDenied(error.code) from None
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        return payload

    def _adapter_call(self, call, args, confirm):
        """Dev46: profile | admit {client, definition, values} (owner-scope; the owner service runs it) |
        record {client, audit_id, outcome} | root_run {client, definition, values} (admit, run here, record)."""
        from .. import adapters
        keys = {"adapter_profile": {"client"}, "adapter_record": {"client", "audit_id", "outcome"},
                "adapter_admit": {"client", "definition", "values"}, "adapter_root_run": {"client", "definition", "values"}}
        if (type(args) is not dict or set(args) != keys[call] or type(args["client"]) is not str
                or not service_profiles.CLIENT.fullmatch(args["client"])):
            raise ExecutionDenied("adapter_request_invalid")
        try:
            if call == "adapter_profile":
                return self.adapters.status(args["client"])
            if call == "adapter_record":
                return self.adapters.record(args["client"], args["audit_id"], args["outcome"])
            definition = adapters.check_definition(args["definition"])
            if (definition["scope"] == "root") != (call == "adapter_root_run"):
                raise ExecutionDenied("adapter_scope_mismatch")
            command = adapters.argv(definition, args["values"])
            if confirm is None:
                raise ExecutionDenied("software_dispatch_confirmation_required")
            audit = self.adapters.admit(args["client"], definition["name"], adapters.digest(definition), "run",
                                        confirm())
            if call == "adapter_admit":
                return {"audit_id": audit, "argv": command}
            outcome = "failed"
            try:
                result = adapters.run_root(definition, args["values"])
                outcome = "done" if result["exit_code"] == 0 else "exit_%d" % (result["exit_code"] & 0xff)
                return {"audit_id": audit, **result}
            finally:
                self.adapters.record(args["client"], audit, outcome)
        except adapters.AdapterError as error:
            raise ExecutionDenied(error.code) from None
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None

    def _fixed_book_call(self, action, verb, args, confirm):
        """profile {client} | admit {client, target, operation} (confirmed authority) | record {client, audit_id,
        outcome}. The owner service performs the admitted operation itself (owner-scope tools)."""
        book, digest = self._fixed_books[action]
        keys = {"profile": {"client"}, "admit": {"client", "target", "operation"},
                "record": {"client", "audit_id", "outcome"}}
        if (type(args) is not dict or set(args) != keys[verb] or type(args["client"]) is not str
                or not service_profiles.CLIENT.fullmatch(args["client"])):
            raise ExecutionDenied(action.replace("_profile", "") + "_request_invalid")
        try:
            if verb == "profile":
                return book.status(args["client"])
            if verb == "record":
                return book.record(args["client"], args["audit_id"], args["outcome"])
            if confirm is None:
                raise ExecutionDenied("software_dispatch_confirmation_required")
            if not book.valid_target(args["target"]):
                raise ExecutionDenied(action.replace("_profile", "") + "_request_invalid")
            return {"audit_id": book.admit(args["client"], args["target"], digest(args["target"]), args["operation"],
                                           confirm())}
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None

    def _hardware(self, call, args, confirm):
        """Dev46: bounded hardware controls within the owner's grant. Owner-session controls are admitted here and
        run by the owner service; the backlight (sysfs, root) is admitted and written here."""
        from .. import hardware_controls as hw
        keys = {"hardware_profile": {"client"}, "hardware_admit": {"client", "control", "settings"},
                "hardware_record": {"client", "audit_id", "outcome"},
                "hardware_root_set": {"client", "control", "settings"}}
        if type(args) is not dict or set(args) != keys[call]:
            raise ExecutionDenied("hardware_request_invalid")
        if type(args["client"]) is not str or not service_profiles.CLIENT.fullmatch(args["client"]):
            raise ExecutionDenied("hardware_request_invalid")
        try:
            if call == "hardware_profile":
                return self.hardware.status(args["client"])
            if call == "hardware_record":
                return self.hardware.record(args["client"], args["audit_id"], args["outcome"])
            settings = hw.validate(args["control"], args["settings"])
            if (args["control"] in hw.ROOT_CONTROLS) != (call == "hardware_root_set"):
                raise ExecutionDenied("hardware_request_invalid")
            if confirm is None:
                raise ExecutionDenied("software_dispatch_confirmation_required")
            audit = self.hardware.admit(args["client"], args["control"], hw.digest(args["control"]), "set", confirm())
            if call == "hardware_admit":
                return {"audit_id": audit, "settings": settings}
            outcome = "failed"
            try:
                result = hw.apply_root(args["control"], settings)
                outcome = "done"
                return {"ok": True, "audit_id": audit, **result}
            except hw.HardwareError as error:
                outcome = error.code
                raise ExecutionDenied(error.code) from None
            finally:
                self.hardware.record(args["client"], audit, outcome)
        except hw.HardwareError as error:
            raise ExecutionDenied(error.code) from None
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None

    def _desktop_apps(self, call, args, confirm):
        """Dev46: the root-held grant for owner-session application launch/close (the owner service launches)."""
        keys = {"desktop_app_profile": {"client"}, "desktop_app_targets": {"app_ids"},
                "desktop_app_admit": {"client", "app_id", "operation"}, "desktop_app_record": {"client", "audit_id",
                                                                                             "outcome"}}
        if type(args) is not dict or set(args) != keys[call]:
            raise ExecutionDenied("desktop_request_invalid")
        if "client" in args and (type(args["client"]) is not str or not service_profiles.CLIENT.fullmatch(args["client"])):
            raise ExecutionDenied("desktop_request_invalid")
        try:
            if call == "desktop_app_profile":
                return self.desktop.status(args["client"])
            if call == "desktop_app_targets":
                apps = args["app_ids"]
                if (type(apps) is not list or not 1 <= len(apps) <= self.desktop.max_targets
                        or len(set(apps)) != len(apps) or not all(self.desktop.valid_target(a) for a in apps)):
                    raise ExecutionDenied("desktop_request_invalid")
                return {app: self._desktop_digest(app) for app in apps}
            if call == "desktop_app_record":
                return self.desktop.record(args["client"], args["audit_id"], args["outcome"])
            if confirm is None:
                raise ExecutionDenied("software_dispatch_confirmation_required")
            authority = confirm()
            digest = self._desktop_digest(args["app_id"]) if self.desktop.valid_target(args["app_id"]) else ""
            return {"audit_id": self.desktop.admit(args["client"], args["app_id"], digest or "0" * 64,
                                                   args["operation"], authority), "sha256": digest}
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None

    def _system_services(self, call, args, confirm):
        """Dev46: system service lifecycle within an owner-approved, per-client, per-unit grant."""
        keys = {"system_service_profile": {"client"}, "system_service_targets": {"units"},
                "system_service_change": {"client", "unit", "mode"}}
        if type(args) is not dict or set(args) != keys[call]:
            raise ExecutionDenied("system_service_request_invalid")
        if "client" in args and (type(args["client"]) is not str or not service_profiles.CLIENT.fullmatch(args["client"])):
            raise ExecutionDenied("system_service_request_invalid")
        try:
            if call == "system_service_profile":
                return self.system_services.status(args["client"])
            if call == "system_service_targets":
                return self.system_services.targets(args["units"])
            if confirm is None:
                raise ExecutionDenied("software_dispatch_confirmation_required")
            with statelock.operation(self.dir):
                self._no_other_change()
                if managed_activity.held(self.dir):
                    raise ExecutionDenied("managed_activity_busy")
                return self.system_services.change(args["client"], args["unit"], args["mode"], confirm)
        except (service_profiles.ProfileError, statelock.Busy, managed_activity.ActivityError) as error:
            raise ExecutionDenied(error.code) from None

    def _check_automation_pause(self, payload):
        if self.passkeys is None:
            raise ExecutionDenied("automation_pause_requires_passkey")
        try:
            automation_policy.check(payload, self.owner, self.device, self.runs.clock())
        except service_profiles.ProfileError as error:
            raise ExecutionDenied(error.code) from None
        with self.runs._tx() as db:
            if automation_policy.current(db)["revision"] != payload["revision"]:
                raise ExecutionDenied("automation_pause_changed")
        return payload

    def _user_services(self, call, args, confirm):
        keys = {"user_service_list": set(), "user_service_status": {"unit"}, "user_service_profile": {"client"},
                "user_service_targets": {"units"}, "user_service_change": {"client", "unit", "mode", "settings"}}
        if set(args) != keys[call] or type(self.owner_uid) is not int or self.owner_uid <= 0:
            raise ExecutionDenied("user_service_request_invalid")
        if "client" in args and (type(args["client"]) is not str or not service_profiles.CLIENT.fullmatch(args["client"])):
            raise ExecutionDenied("user_service_request_invalid")
        try:
            if call == "user_service_list":
                return self.services.list()
            if call == "user_service_status":
                return self.services.inspect(args["unit"])
            if call == "user_service_profile":
                return self.services.status(args["client"])
            if call == "user_service_targets":
                units = args["units"]
                if (type(units) is not list or not 1 <= len(units) <= 12
                        or not all(service_profiles.allowed_unit(unit) for unit in units) or len(set(units)) != len(units)):
                    raise ExecutionDenied("user_service_request_invalid")
                return {unit: self.services.identity(unit) for unit in units}
            if confirm is None:
                raise ExecutionDenied("software_dispatch_confirmation_required")
            with statelock.operation(self.dir):
                self._no_other_change()
                if managed_activity.held(self.dir):
                    raise ExecutionDenied("managed_activity_busy")
                return self.services.change(args["client"], args["unit"], args["mode"], args["settings"], confirm)
        except (service_profiles.ProfileError, statelock.Busy, managed_activity.ActivityError) as error:
            raise ExecutionDenied(error.code) from None

    def _software_profile_admin(self, payload, proof, challenge):
        from .software_profiles import ProfileError
        self._check_software_profile(payload)
        rid = self._decide(payload, proof, challenge, "approve", "runner")
        try:
            result = self.software_profiles.apply(payload, rid)
        except ProfileError as denied:
            result = {"ok": False, "stopped": denied.code, "changed_anything": False}
        result["client"] = payload["client"]
        self._record_result(rid, "done" if result["ok"] else "failed", result)
        return result

    def install_routine(self, client, packages, *, confirm=None):
        """Resolve and install within an active root-held grant, or return to the owner review route."""
        from . import software_profiles
        state = self.software_profiles.status(client)
        if not state["active"]:
            raise ExecutionDenied("software_profile_inactive_or_changed")
        if confirm is None:
            raise ExecutionDenied("software_dispatch_confirmation_required")
        if not apt.archive_signer_pinned(self.sources_root):
            raise ExecutionDenied("software_profile_apt_policy_changed_or_unpinned")
        with statelock.operation(self.dir):
            self._no_other_change()
            now = datetime.fromtimestamp(self.runs.clock(), timezone.utc)
            try:
                plan, _, _ = catalog.generic_install_plan(
                    packages, owner=self.owner, device=self.device,
                    analyze=lambda names: apt.analyze(names, self.run),
                    installed=lambda names: apt.installed_versions(names, self.run), now=now)
                content = self._check_install_payload(plan.content(), now)
            except catalog.CatalogError as denied:
                if denied.code == "already_installed":
                    return {"ok": True, "already_installed": True}
                raise ExecutionDenied(denied.code) from None
            except PlanError:
                raise ExecutionDenied("plan_invalid_or_expired") from None
            rid = secrets.token_hex(32)

            def dispatch(hashes, rollback_id):
                authority = confirm()
                self.software_profiles.dispatch(client, state["revision"], rid, content, hashes, rollback_id,
                                                authority=authority, apt_policy=apt.policy_fingerprint(self.run))

            try:
                result = self._install_apt(rid, content, routine=dispatch, routine_updates=state["grant"]["updates"] == 1,
                                           apt_policy=state["grant"]["apt_policy"])
            except software_profiles.ProfileError as denied:
                raise ExecutionDenied(denied.code) from None
            finally:
                shutil.rmtree(self.dir / "downloads" / rid, ignore_errors=True)
            result["request_id"] = rid
            result["software"] = content["software"]
            state = ("needs_owner_intervention" if result.get("needs_owner_intervention")
                     else "done" if result.get("ok") else "failed")
            self._record_result(rid, state, result)
            return result

    def _check_install_payload(self, payload, now=None):
        try:
            plan = validate_plan(payload, expected_owner=self.owner, expected_device=self.device,
                                 now=now or datetime.now(timezone.utc))
        except PlanError:
            raise ExecutionDenied("plan_invalid_or_expired") from None
        if plan.plan_sha256 != payload_hash(payload)[0]:
            raise ExecutionDenied("plan_hash_mismatch")
        if self.needs_attention():
            raise ExecutionDenied("owner_intervention_required")
        content = plan.content()
        if any(step["kind"] != "apt" for step in content["steps"]):
            raise ExecutionDenied("step_kind_not_supported_yet")
        if self.runs.status(payload_hash(payload)[0])["state"] != "not_started":
            raise ExecutionDenied("already_decided_or_used")
        wanted = {p["name"]: p["version"] for step in content["steps"] for p in step["packages"]}
        if catalog.is_generic(content.get("software")):
            self._check_generic(content, wanted)
            return content
        try:
            entry = catalog.entry(content.get("software"))
        except catalog.CatalogError:
            raise ExecutionDenied("software_not_in_plan_or_catalog") from None
        if entry["kind"] != "apt":
            raise ExecutionDenied("plan_does_not_match_catalog_entry")
        # The root installer derives the allowed package set ITSELF: the catalog's packages plus
        # exactly the dependencies apt resolves for them now. Extra packages, even real Ubuntu ones,
        # are refused before anyone is asked to approve.
        try:
            allowed = {p["name"]: p["version"] for p in apt.resolve(list(entry["packages"]), self.run)}
            already = set(entry["packages"]) - allowed.keys()
            if already and not all(apt.installed_versions(sorted(already), self.run).values()):
                raise ExecutionDenied("plan_does_not_match_catalog_entry")
        except (RuntimeError, ValueError):
            raise ExecutionDenied("catalog_resolution_failed") from None
        if wanted != allowed:
            raise ExecutionDenied("plan_is_not_the_exact_catalog_closure")
        return content

    def _check_generic(self, content, wanted):
        """AI-named Ubuntu packages: the root side re-derives everything from the requested names alone."""
        steps = content["steps"]
        requested = steps[0].get("requested") if len(steps) == 1 else None
        if not requested or content["software"] != catalog.generic_slug(requested):
            raise ExecutionDenied("generic_install_not_well_formed")
        for name in requested:
            code = impact.refusal_for(name)
            if code:
                raise ExecutionDenied("blocked_package:" + code)
        try:
            analysis = apt.analyze(list(requested), self.run)
        except (RuntimeError, ValueError):
            raise ExecutionDenied("catalog_resolution_failed") from None
        code, _ = impact.check_transaction(requested, analysis)
        if code:
            raise ExecutionDenied("blocked_package:" + code)
        if not set(requested) <= set(analysis["installs"]) or wanted != analysis["installs"]:
            raise ExecutionDenied("plan_is_not_the_exact_package_closure")

    def install(self, payload, proof_token, challenge, *, now=None):
        """Execute an approved install. Raises ExecutionDenied before any change; else returns a result.
        Holds the operation lock for the whole change so a backup can never read half-written records."""
        try:
            with statelock.operation(self.dir):
                return self._install_locked(payload, proof_token, challenge, now=now)
        except statelock.Busy:
            raise ExecutionDenied("a_backup_or_restore_is_running_try_again") from None

    def _rotation_guard(self):
        """No install, rollback, upgrade, release (or release resume) while the installer's backup key rotation is active or its
        journal is damaged - also between interrupted attempts, when no lock is held. Called UNDER the operation lock by every
        change path (a rotation takes the same lock and checks for running changes under it)."""
        vault_ = getattr(self, "vault", None)
        if vault_ is None:
            return
        try:
            rotating = vault_._rotation_active()
        except Exception:
            rotating = True
        if rotating:
            raise ExecutionDenied("key_rotation_in_progress")

    def attach_vault(self, vault_):
        """Wire the installer's own vault: rotations see running changes, and report their real final outcome here."""
        self.vault = vault_
        vault_.change_running = lambda own: (any(r != own for r in self.runs.running()) or self._pending_release()
                                             or any((self.dir / "attention").glob("*.json")))
        vault_.on_rotation_finished = self._rotation_finished
        vault_.tick_hooks.append(self.reconcile_rotations)
        self.reconcile_rotations()
        return vault_

    def _rotation_finished(self, rid, result):
        """A root rotation that was interrupted when its approval was handled finished later: replace the stale record."""
        record = self.runs.status(rid)
        old = record.get("result") or {}
        if record["state"] == "failed" and old.get("action") == "rotate_key" and old.get("side") == "root" \
                and old.get("rotation") == "in_progress":
            final = dict(old, ok=bool(result.get("ok")), rotation=result.get("rotation"), progress=None, finished_later=True)
            final.pop("stopped", None)
            if not result.get("ok"):
                final["stopped"] = result.get("stopped") or result.get("error") or "key_rotation_failed"
            for key in ("reencrypted", "left_with_old_key", "moved_unreadable", "generations_kept"):
                if key in result:
                    final[key] = result[key]
            self.runs.finish(rid, "done" if result.get("ok") else "failed", final)

    def reconcile_rotations(self):
        """At start and on every vault tick: a rotation whose completion was durably recorded by the vault but not yet here."""
        vault_ = getattr(self, "vault", None)
        if vault_ is None:
            return
        for rid in self.runs.unsettled_rotations():
            if vault_.rotation_outcome(rid) == "completed" and vault_.journal_request() is None:
                self._rotation_finished(rid, {"ok": True, "rotation": "completed"})

    def _no_other_change(self, *, repository_action=False):
        self._no_lab_activity(repository_action=repository_action)
        if self.needs_attention():
            raise ExecutionDenied("owner_intervention_required")
        self._rotation_guard()
        self._settle_upgrades()
        if self.runs.running():
            raise ExecutionDenied("another_change_is_still_running")

    def _no_lab_activity(self, *, repository_action=False):
        if self.lab is not None or self.archive_jobs is not None:
            try:
                claim = managed_activity.current(self.dir)
            except managed_activity.ActivityError as error:
                raise ExecutionDenied(error.code) from None
            if claim and claim["kind"] == "dev_lab":
                raise ExecutionDenied("development_lab_is_running")
            if claim and claim["kind"] == archive_jobs.KIND and not repository_action:
                raise ExecutionDenied("private_archive_intake_running")

    def _install_locked(self, payload, proof_token, challenge, *, now=None):
        self._no_other_change()
        content = self._check_install_payload(payload, now)
        rid = self._decide(payload, proof_token, challenge, "approve", "install", package_review=True)
        review = self.runs.package_review(challenge)
        try:
            result = self._install_apt(rid, content, reviewed_hashes=review["hashes"],
                                       elevated=review["elevated"], apt_policy=review["apt_policy"])
        except ExecutionDenied as stopped:
            result = {"ok": False, "stopped": stopped.code, "changed_anything": False}
        except Exception as error:
            result = {"ok": False, "stopped": "unexpected_%s" % type(error).__name__, "changed_anything": False}
        finally:
            shutil.rmtree(self.dir / "downloads" / rid, ignore_errors=True)
        state = ("needs_owner_intervention" if result.get("needs_owner_intervention")
                 else "done" if result.get("ok") else "failed")
        self._record_result(rid, state, result)
        return result

    def _record_result(self, rid, state, result):
        """Save the outcome. If that fails after the machine may have changed, leave a durable owner-must-check
        record (new installs are refused) and let the failure surface: the run row stays 'running', which
        reconciliation reports as unknown, never as 'nothing changed'."""
        try:
            self.runs.finish(rid, state, result)
        except Exception as error:
            if result.get("changed_anything") is not False:
                try:
                    self._attention(rid, result.get("rollback_id"), "result_not_recorded_%s" % type(error).__name__,
                                    "the run finished but its result could not be saved")
                except Exception:
                    pass
            raise

    def _fetch_verified(self, pins, cache, *, canonical=False, cancelled=None):
        """Source checks, then download the exact files and prove each is the one the signed index lists."""
        if apt.untrusted_sources(self.sources_root) or apt.insecure_config(self.run):
            raise ExecutionDenied("untrusted_package_source_configured")
        for name, version in pins:
            if cancelled is not None and cancelled():
                raise ExecutionDenied("install_preview_cancelled")
            if not apt.origin_is_ubuntu(name, version, self.run, canonical=canonical):
                raise ExecutionDenied("package_not_from_the_ubuntu_archive")
        hashes = {}
        for name, version in pins:
            if cancelled is not None and cancelled():
                raise ExecutionDenied("install_preview_cancelled")
            found = apt.sha256_of_version(name, version, self.run)
            if len(found) != 1:
                raise ExecutionDenied("package_source_ambiguous")
            hashes[name] = next(iter(found))
        if cancelled is not None and cancelled():
            raise ExecutionDenied("install_preview_cancelled")
        if not apt.download(pins, cache, self.run):
            raise ExecutionDenied("download_failed")
        for name, version in pins:                                   # the file apt fetched is the indexed one
            if cancelled is not None and cancelled():
                raise ExecutionDenied("install_preview_cancelled")
            files = sorted(cache.glob("%s_*.deb" % name))
            if len(files) != 1 or _sha256(files[0]) != hashes[name]:
                raise ExecutionDenied("downloaded_file_does_not_match_the_signed_index")
        return hashes

    def _inspect_downloads(self, pins, cache, *, routine=False, cancelled=None):
        """Describe verified archives and identify changes reserved for the machine owner."""
        notes, protected = [], []
        for name, version in pins:
            if cancelled is not None and cancelled():
                raise ExecutionDenied("install_preview_cancelled")
            files = sorted(cache.glob("%s_*.deb" % name))
            if len(files) != 1:
                raise ExecutionDenied("package_contents_unreadable")
            listing = apt.deb_listing(files[0], self.run)
            code, found, paths = impact.listing_impact(listing)
            if code:
                raise ExecutionDenied("blocked_package:" + code)
            protected.extend((name, version, path) for path in paths)
            if routine and (paths or found or not impact.routine_listing(listing)
                            or apt.deb_has_install_actions(files[0], self.run)):
                raise ExecutionDenied("software_requires_owner_review")
            notes += ["%s: %s" % (name, n) for n in found]
            try:
                notes += ["%s: %s" % (name, n) for n in impact.inspect_scripts(
                    apt.deb_script(files[0], "preinst", self.run), apt.deb_script(files[0], "postinst", self.run))]
            except Exception:
                pass                                                     # notes only; the listing check above is the gate
        return notes, protected

    def package_impact(self, content, *, cancelled=None):
        """Findings the owner must see BEFORE approving an assistant-named install: downloads the exact files into a
        private folder, verifies them against the signed index and inspects them. Nothing is installed."""
        wanted = {p["name"]: p["version"] for step in content["steps"] for p in step["packages"]}
        pins = sorted(wanted.items())
        cache = self.dir / "preview" / secrets.token_hex(8)
        try:
            hashes = self._fetch_verified(pins, cache, cancelled=cancelled) if cancelled else self._fetch_verified(pins, cache)
            notes, protected = (self._inspect_downloads(pins, cache, cancelled=cancelled)
                                if cancelled else self._inspect_downloads(pins, cache))
            if cancelled is not None and cancelled():
                raise ExecutionDenied("install_preview_cancelled")
            hooks = self._reviewed_hooks(pins, protected, cache)
            notes += ["%s ships %s (%s)." % (hook[0], hook[1], hook[2]) for hook in hooks]
            return notes, protected, hashes, hooks
        finally:
            shutil.rmtree(cache, ignore_errors=True)

    def _reviewed_hooks(self, pins, protected, cache):
        if not protected or not apt.archive_signer_pinned(self.sources_root):
            return []
        if not all(apt.origin_is_ubuntu(name, version, self.run, canonical=True) for name, version in pins):
            return []
        if any(os.path.lexists(self.file_root / path.lstrip("/")) for _, _, path in protected):
            return []
        hooks = []
        for name in sorted({name for name, _, _ in protected}):
            archive, = cache.glob("%s_*.deb" % name)
            paths = [path for owner, _, path in protected if owner == name]
            # Dev58: besides declarative APT hooks, a narrowly recognized polkit rule (one allow-listed action for one
            # allow-listed group) is reviewable on the phone; every protected file must be one or the other.
            rules = [path for path in paths if path.startswith("/usr/share/polkit-1/rules.d/")]
            others = [path for path in paths if path not in rules]
            found = {}
            if others:
                apt_hooks = apt.reviewed_install_hooks(archive, others)
                if apt_hooks is None:
                    return []
                found.update({path: ("APT hook that starts " + program, digest)
                              for path, (program, digest) in apt_hooks.items()})
            if rules:
                polkit = apt.reviewed_polkit_rules(archive, rules)
                if polkit is None:
                    return []
                found.update(polkit)
            hooks.extend((name, path, what, digest) for path, (what, digest) in sorted(found.items()))
        return hooks

    def _install_apt(self, rid, content, *, routine=None, routine_updates=False, reviewed_hashes=None, elevated=False,
                     apt_policy=None, approval_run=None):
        if not apt.audit_clean(self.run):
            raise ExecutionDenied("package_database_requires_owner_repair")
        wanted = {p["name"]: p["version"] for step in content["steps"] for p in step["packages"]}
        pins = sorted(wanted.items())
        before = apt.state(self.run)
        manual_before = apt.manual_packages(self.run)
        upgraded = sorted(n for n in wanted if n in before and before[n] != wanted[n])
        expected = {n: v for n, v in wanted.items() if before.get(n) != v}
        cache = self.dir / "downloads" / rid
        if routine is not None:
            from .software_profiles import MAX_SIZE_KB
            meta = apt.package_info(sorted(wanted), self.run)
            sizes = [meta.get(name, {}).get("installed_size_kb") for name in wanted]
            if ((upgraded and not routine_updates) or any(meta.get(name, {}).get("version") != version for name, version in pins)
                    or any(type(size) is not int or size <= 0 for size in sizes) or sum(sizes) > MAX_SIZE_KB):
                raise ExecutionDenied("software_requires_owner_review")
        hashes = self._fetch_verified(pins, cache, canonical=routine is not None)
        if routine is None and hashes != reviewed_hashes:
            raise ExecutionDenied("package_artifacts_changed_since_review")
        _, protected = self._inspect_downloads(pins, cache, routine=routine is not None)
        hooks = self._reviewed_hooks(pins, protected, cache) if elevated else []
        if protected and not hooks:
            raise ExecutionDenied("blocked_package:package_touches_login_or_boot_files")
        if any(name in before for name, _, _, _ in hooks):
            raise ExecutionDenied("existing_hook_package_requires_native_review")
        try:
            would, removals, chosen = apt.simulate_install(apt._pins(pins), self.run, cache=cache, no_download=True,
                                                           with_origins=True, only_configure_planned=True)
        except RuntimeError:
            raise ExecutionDenied("approved_version_no_longer_available") from None
        if any(not apt.origins_trusted(chosen.get(n)) for n in would):
            raise ExecutionDenied("package_not_from_the_ubuntu_archive")
        if removals:
            raise ExecutionDenied("would_remove_packages")
        if would != expected:
            raise ExecutionDenied("drift_from_approved_plan")
        if not expected:
            raise ExecutionDenied("approved_packages_already_installed")

        rollback_id = secrets.token_hex(16)
        transaction = {"before": before, "expected": expected, "request_id": rid,
                       "approval_run": approval_run or rid, "software": content["software"]}
        manifest = self._backup(rollback_id, before, manual_before, upgraded, wanted, transaction=transaction,
                                created_hooks={path: digest for _, path, _, digest in hooks})
        if apt_policy is not None and apt.policy_fingerprint(self.run) != apt_policy:
            shutil.rmtree(self.dir / "snapshots" / rollback_id, ignore_errors=True)
            raise ExecutionDenied("apt_policy_changed_since_review")
        dispatch = None
        try:
            if routine is None:
                self.runs.checkpoint_running(approval_run or rid, {"rollback_id": rollback_id, "package_request": rid})

                def authorize():
                    if apt_policy is not None and apt.policy_fingerprint(self.run) != apt_policy:
                        raise ExecutionDenied("apt_policy_changed_since_review")
                    self.runs.checkpoint_running(approval_run or rid, {"rollback_id": rollback_id,
                                                                       "package_request": rid, "native_admitted": True})
            else:
                if upgraded:
                    self._check_routine_rollback(rollback_id, manifest)
                if not apt.audit_clean(self.run):
                    raise ExecutionDenied("package_database_requires_owner_repair")

                def authorize():
                    routine(hashes, rollback_id)

            with apt.LockedDispatch(authorize) as dispatch:
                guard = apt.transaction_guard(cache, before, installs=expected, hashes=hashes, dispatch=dispatch.address,
                                              absent=(str(self.file_root / path.lstrip("/"))
                                                      for path in manifest.get("created_hooks", {})))
                installed = apt.install(pins, self.run, cache=cache, no_download=True, guard=guard)
            if not dispatch.committed:
                if dispatch.error is not None:
                    raise dispatch.error
                raise ExecutionDenied("apt_locked_dispatch_not_reached")
            return self._change_and_record(rid, rollback_id, manifest, pins, wanted, expected, before, cache,
                                           content, installed)
        except Exception as error:
            if not (dispatch and dispatch.committed):
                shutil.rmtree(self.dir / "snapshots" / rollback_id, ignore_errors=True)
                raise
            return self._recover(rid, rollback_id, manifest, before, "post_change_failure_%s" % type(error).__name__)

    def _check_routine_rollback(self, rollback_id, manifest):
        if manifest["files"]:
            raise ExecutionDenied("software_requires_owner_review")
        old = [(name, item["version"]) for name, item in manifest["debs"].items()]
        for name, version in old:
            if (not apt.origin_is_ubuntu(name, version, self.run, canonical=True)
                    or apt.sha256_of_version(name, version, self.run) != {manifest["debs"][name]["sha256"]}):
                raise ExecutionDenied("software_requires_owner_review")
        self._inspect_downloads(old, self.dir / "snapshots" / rollback_id / "debs", routine=True)

    def _change_and_record(self, rid, rollback_id, manifest, pins, wanted, expected, before, cache, content, installed):
        if not installed:
            return self._recover(rid, rollback_id, manifest, before, "install_failed")
        after = apt.state(self.run)
        if self._diff(before, after) != expected or not apt.audit_clean(self.run):
            return self._recover(rid, rollback_id, manifest, before, "transaction_differed_from_plan")
        manifest["after"] = {n: after.get(n) for n in wanted}
        self._write_manifest(rollback_id, manifest)
        self.ledger.record(rollback_id=rollback_id, software=content["software"], owner=self.owner,
                           device=self.device, request_id=rid, snapshot_id=rollback_id, snapshot_verified=True)
        shutil.rmtree(cache, ignore_errors=True)
        return {"ok": True, "installed": [{"name": n, "version": v} for n, v in pins],
                "rollback_id": rollback_id, "backup_verified": True, "backup_scope": BACKUP_SCOPE, "limits": LIMITS,
                "backup": {"saved_package_files": len(manifest["debs"]), "saved_settings_files": len(manifest["files"])}}

    def _recover(self, rid, rollback_id, manifest, before, reason):
        """Put the machine back from the backup. If we can't PROVE it is back, record that durably."""
        left, detail = None, None
        try:
            try:
                now = apt.state(self.run)
            except RuntimeError:
                now = None
                detail = "package_baseline_unreadable"
            if now is not None:
                changes = self._diff(before, now)
                outside = changes.keys() - manifest["before"].keys()
                if outside:
                    detail = "unattributed_package_changes: %s" % ", ".join(sorted(outside))
                    left = changes
                elif any(manifest["transaction"]["expected"].get(name) != version for name, version in changes.items()):
                    detail = "package_versions_outside_review"
                    left = changes
            if detail is None:
                restored = self._restore(manifest, strict_recovery=True)
                left = self._diff(before, apt.state(self.run))
            if detail is None and not left and (not restored or not apt.audit_clean(self.run)):
                # Package versions match but a settings file or an auto/manual mark did not come back.
                detail = "settings_or_marks_not_restored"
                left = None
        except Exception as error:
            detail = "recovery_failed_%s" % type(error).__name__
        if left == {}:
            return {"ok": False, "stopped": reason, "changed_anything": False, "restored_from_backup": True}
        detail = detail or "not_restored: %s" % ", ".join(sorted(left or []))
        self._attention(rid, rollback_id, reason, detail)
        return {"ok": False, "stopped": reason, "changed_anything": True, "restored_from_backup": False,
                "rollback_id": rollback_id,
                "not_restored": sorted(left or []), "needs_owner_intervention": True, "limits": LIMITS}

    @staticmethod
    def _diff(before, after):
        changed = {n: v for n, v in after.items() if before.get(n) != v}
        for n in before:
            if n not in after:
                changed[n] = None
        return changed

    # -- backup ---------------------------------------------------------------------------------
    def _backup(self, rollback_id, before, manual_before, upgraded, wanted, *, transaction=None, created_hooks=None):
        root = self.dir / "snapshots" / rollback_id
        (root / "debs").mkdir(parents=True, mode=0o700)
        (root / "files").mkdir(mode=0o700)
        debs = {}
        if upgraded:
            old = [(n, before[n]) for n in upgraded]
            if not apt.download(old, root / "debs", self.run):
                raise ExecutionDenied("backup_not_possible_current_version_unavailable")
            for name, version in old:
                matches = sorted((root / "debs").glob("%s_*.deb" % name))
                if len(matches) != 1:
                    raise ExecutionDenied("backup_not_possible_current_version_unavailable")
                debs[name] = {"version": version, "file": matches[0].name, "sha256": _sha256(matches[0])}
        files = {}
        for path in (apt.conffiles(upgraded, self.run) if upgraded else []):
            source = self.file_root / path.lstrip("/")
            if source.is_file() and not source.is_symlink():
                target = root / "files" / hashlib.sha256(path.encode()).hexdigest()
                shutil.copy2(source, target)
                files[path] = {"copy": target.name, "sha256": _sha256(target), "mode": source.stat().st_mode & 0o7777}
        manifest = {"rollback_id": rollback_id, "before": {n: before.get(n) for n in wanted},
                    "manual_before": sorted(n for n in wanted if n in manual_before),
                    "debs": debs, "files": files, "after": None}
        if transaction is not None:
            manifest["transaction"] = transaction
        if created_hooks:
            manifest["created_hooks"] = created_hooks
        self._write_manifest(rollback_id, manifest)
        self._verify_backup(rollback_id)
        return manifest

    def _write_manifest(self, rollback_id, manifest):
        path = self.dir / "snapshots" / rollback_id / "manifest.json"
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, json.dumps(manifest, sort_keys=True).encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        vault._fsync_dir(path.parent)

    def _verify_backup(self, rollback_id):
        """Every saved file is still there with its recorded hash. Returns the manifest."""
        root = self.dir / "snapshots" / rollback_id
        try:
            manifest = json.loads((root / "manifest.json").read_text())
            for item in manifest["debs"].values():
                if _sha256(root / "debs" / item["file"]) != item["sha256"]:
                    raise ExecutionDenied("backup_damaged")
            for item in manifest["files"].values():
                if _sha256(root / "files" / item["copy"]) != item["sha256"]:
                    raise ExecutionDenied("backup_damaged")
            if any(not (apt._APT_HOOK_CONF.fullmatch(path) or apt._POLKIT_RULE_PATH.fullmatch(path))
                   or not re.fullmatch(r"[a-f0-9]{64}", digest)
                   for path, digest in manifest.get("created_hooks", {}).items()):
                raise ExecutionDenied("backup_damaged")
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            raise ExecutionDenied("backup_damaged") from None
        return manifest

    def _restore(self, manifest, *, strict_recovery=False):
        """Put the affected packages, settings files and marks back. True if dpkg agrees afterwards."""
        root = self.dir / "snapshots" / manifest["rollback_id"]
        before = manifest["before"]
        hooks = manifest.get("created_hooks", {})
        if hooks and (not apt.audit_clean(self.run) or not self._created_hooks_match(hooks)):
            return False
        baseline = apt.state(self.run)
        if strict_recovery:
            transaction = manifest["transaction"]
            planned = transaction["expected"]
            if any(name not in planned or planned[name] != version
                   for name, version in self._diff(transaction["before"], baseline).items()):
                return False
        current = {name: baseline.get(name) for name in before}
        added = sorted(n for n, v in before.items() if v is None and current[n] is not None)
        ok = True
        if added:
            if set(apt.simulate_remove(added, self.run)) != set(added):
                return False
            guard = apt.transaction_guard(root / "debs", baseline, removals=added)
            if not apt.remove(added, self.run, cache=root / "debs", guard=guard):
                return False
            baseline = {name: version for name, version in baseline.items() if name not in added}
            if apt.state(self.run) != baseline:
                return False
        if hooks:
            try:
                with apt.exclusive_dpkg_locks():
                    if apt.state(self.run) != baseline or not self._created_hooks_match(hooks, remove=True):
                        return False
            except OSError:
                return False
        olds = sorted((n, item["version"]) for n, item in manifest["debs"].items())
        if olds:
            would, removals = apt.simulate_install(apt._pins(olds), self.run, cache=root / "debs", no_download=True,
                                                   allow_downgrades=True)
            if removals or would != {name: version for name, version in olds if current[name] != version}:
                return False
            guard = apt.transaction_guard(root / "debs", baseline, installs=would,
                                          hashes={name: item["sha256"] for name, item in manifest["debs"].items()})
            ok = apt.install(olds, self.run, cache=root / "debs", no_download=True, allow_downgrades=True, guard=guard) and ok
        for path, item in manifest["files"].items():
            target = self.file_root / path.lstrip("/")
            try:
                shutil.copy2(root / "files" / item["copy"], target)
                os.chmod(target, item["mode"])
            except OSError:
                ok = False
        manual = set(manifest["manual_before"])
        present = [n for n, v in before.items() if v is not None]
        ok = apt.set_marks(manual & set(present), set(present) - manual, self.run) and ok
        return ok and apt.installed_versions(sorted(before), self.run) == before

    def _created_hooks_match(self, hooks, *, remove=False):
        """Undo only installer-created hook files that still exactly match their reviewed bytes."""
        try:
            for path, expected in hooks.items():
                target = self.file_root / path.lstrip("/")
                if not (apt._APT_HOOK_CONF.fullmatch(path) or apt._POLKIT_RULE_PATH.fullmatch(path)) \
                        or target.parent.resolve() != target.parent:
                    return False
                try:
                    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
                except FileNotFoundError:
                    continue
                with os.fdopen(fd, "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                            or not 0 < info.st_size <= 16384 or info.st_mode & 0o7022
                            or hashlib.sha256(stream.read(16385)).hexdigest() != expected):
                        return False
                    current = target.lstat()
                    if ((current.st_dev, current.st_ino, current.st_mode, current.st_ctime_ns)
                            != (info.st_dev, info.st_ino, info.st_mode, info.st_ctime_ns)):
                        return False
                    if remove:
                        target.unlink()
                        vault._fsync_dir(target.parent)
            return True
        except (OSError, RuntimeError):
            return False

    def _apt_recovery_context(self, failed):
        if type(failed) is not str or not re.fullmatch(r"[a-f0-9]{64}", failed):
            raise ExecutionDenied("apt_recovery_invalid")
        path = self.dir / "attention" / (failed + ".json")
        try:
            if path.is_symlink():
                raise ValueError
            record = json.loads(path.read_text())
            snapshot = record["rollback_id"]
            if record["request_id"] != failed or not re.fullmatch(r"[a-f0-9]{32}", snapshot):
                raise ValueError
            manifest = self._verify_backup(snapshot)
            transaction = manifest["transaction"]
            if failed not in (transaction["request_id"], transaction["approval_run"]):
                raise ValueError
        except (OSError, ValueError, KeyError, TypeError, ExecutionDenied):
            raise ExecutionDenied("apt_recovery_snapshot_unavailable") from None
        if manifest["files"] or not apt.audit_clean(self.run):
            raise ExecutionDenied("apt_recovery_requires_native_owner_review")
        if not self._created_hooks_match(manifest.get("created_hooks", {})):
            raise ExecutionDenied("reviewed_hook_changed_since_install")
        before, planned = transaction["before"], transaction["expected"]
        try:
            remaining = self._diff(before, apt.state(self.run))
        except RuntimeError:
            raise ExecutionDenied("apt_recovery_requires_native_owner_review") from None
        if any(name not in planned or planned[name] != version for name, version in remaining.items()):
            raise ExecutionDenied("apt_recovery_detected_unrelated_package_changes")
        return path, manifest, {"failed_request": failed, "snapshot": snapshot, "packages": sorted(planned)}

    def _check_apt_recovery(self, payload):
        required = {"kind", "action", "name", "owner", "device", "failed_request", "snapshot", "packages", "expires_at"}
        if (not self.passkeys or payload.keys() != required or payload["name"] != "ubuntu-recovery"
                or (payload["owner"], payload["device"]) != (self.owner, self.device)):
            raise ExecutionDenied("apt_recovery_invalid")
        try:
            deadline = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            raise ExecutionDenied("apt_recovery_invalid") from None
        if not 0 < deadline.timestamp() - self.runs.clock() <= 3600:
            raise ExecutionDenied("plan_invalid_or_expired")
        _, _, current = self._apt_recovery_context(payload["failed_request"])
        if any(current[key] != payload[key] for key in current):
            raise ExecutionDenied("apt_recovery_snapshot_changed")
        return payload

    def _recover_apt_request(self, payload, proof, challenge):
        try:
            with statelock.operation(self.dir):
                self._no_lab_activity()
                self._rotation_guard()
                if self.runs.running() or managed_activity.held(self.dir):
                    raise ExecutionDenied("managed_activity_busy")
                self._check_apt_recovery(payload)
                path, manifest, status = self._apt_recovery_context(payload["failed_request"])
                rid = self._decide(payload, proof, challenge, "approve", APT_RECOVERY,
                                   initial_result={"failed_request": status["failed_request"], "rollback_id": status["snapshot"]})
                try:
                    if (not self._restore(manifest, strict_recovery=True) or not apt.audit_clean(self.run)
                            or apt.state(self.run) != manifest["transaction"]["before"]):
                        raise ExecutionDenied("apt_recovery_unverified")
                    try:
                        entry = self.ledger.rollbackable(status["snapshot"], software=manifest["transaction"]["software"],
                                                         owner=self.owner, device=self.device)
                    except LedgerError as error:
                        if error.code not in ("unknown_rollback_id", "already_rolled_back"):
                            raise
                    else:
                        if entry["request_id"] != manifest["transaction"]["request_id"]:
                            raise ExecutionDenied("apt_recovery_ledger_changed")
                        self.ledger.mark_rolled_back(status["snapshot"])
                    resolved = json.loads(path.read_text())
                    resolved["resolution"] = {"by": "owner_approved_apt_recovery", "approval": rid}
                    target = self.dir / "attention-resolved" / path.name
                    _write_private(target, json.dumps(resolved, sort_keys=True).encode(), replace=True)
                    vault._fsync_dir(target.parent)
                    path.unlink()
                    vault._fsync_dir(path.parent)
                    result = {"ok": True, **status}
                except Exception as error:
                    result = {"ok": False, **status, "needs_owner_intervention": True,
                              "stopped": getattr(error, "code", "apt_recovery_unverified")}
                self.runs.finish(rid, "done" if result["ok"] else "needs_owner_intervention", result)
                return result
        except (statelock.Busy, managed_activity.ActivityError) as error:
            raise ExecutionDenied(error.code) from None

    def _reconcile_apt_recovery(self, rid):
        saved = self.runs.status(rid).get("result") or {}
        failed, snapshot = saved.get("failed_request"), saved.get("rollback_id")
        if (type(failed) is not str or not re.fullmatch(r"[a-f0-9]{64}", failed)
                or type(snapshot) is not str or not re.fullmatch(r"[a-f0-9]{32}", snapshot)):
            self._attention(rid, None, "apt_recovery_journal_invalid", None)
            self.runs.finish(rid, "needs_owner_intervention", {"ok": False, "stopped": "apt_recovery_journal_invalid"})
            return
        active = self.dir / "attention" / (failed + ".json")
        resolved = self.dir / "attention-resolved" / active.name
        try:
            audit = json.loads(resolved.read_text())
            manifest = self._verify_backup(snapshot)
            if (audit["request_id"] != failed or audit["rollback_id"] != snapshot
                    or audit["resolution"]["approval"] != rid or not apt.audit_clean(self.run)
                    or apt.state(self.run) != manifest["transaction"]["before"]):
                raise ValueError
            active.unlink(missing_ok=True)
            vault._fsync_dir(active.parent)
        except (OSError, ValueError, KeyError, RuntimeError, ExecutionDenied):
            if not os.path.lexists(active):
                self._attention(failed, snapshot, "interrupted_apt_recovery", None)
            self.runs.finish(rid, "needs_owner_intervention",
                             {"ok": False, **saved, "stopped": "apt_recovery_interrupted_retry_original"})
        else:
            self.runs.finish(rid, "done", {"ok": True, **saved, "reconciled": True})

    # -- rollback -------------------------------------------------------------------------------
    def _check_rollback_payload(self, payload):
        if (payload.get("kind") != "rollback" or payload.get("owner") != self.owner
                or payload.get("device") != self.device):
            raise ExecutionDenied("rollback_request_invalid")
        try:
            expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (KeyError, TypeError, ValueError):
            raise ExecutionDenied("rollback_request_invalid") from None
        if expires <= datetime.now(timezone.utc):
            raise ExecutionDenied("plan_invalid_or_expired")
        try:
            entry = self.ledger.rollbackable(payload.get("rollback_id"), software=payload.get("software"),
                                             owner=self.owner, device=self.device)
        except LedgerError as refused:
            raise ExecutionDenied(refused.code) from None
        if payload.get("request_id") != entry["request_id"] or payload.get("snapshot_id") != entry["snapshot_id"]:
            raise ExecutionDenied("rollback_request_invalid")
        return entry

    def rollback(self, payload, proof_token, challenge):
        try:
            with statelock.operation(self.dir):
                return self._rollback_locked(payload, proof_token, challenge)
        except statelock.Busy:
            raise ExecutionDenied("a_backup_or_restore_is_running_try_again") from None

    def _rollback_locked(self, payload, proof_token, challenge):
        self._no_other_change()
        entry = self._check_rollback_payload(payload)
        manifest = self._verify_backup(entry["snapshot_id"])
        self._rollback_preflight(manifest)                      # refuses before the approval is consumed
        rid = self._decide(payload, proof_token, challenge, "approve", "rollback")
        try:
            self._rollback_preflight(manifest)                  # and again, right before acting
        except ExecutionDenied as stopped:
            result = {"ok": False, "stopped": stopped.code, "changed_anything": False}
        except Exception as error:
            result = {"ok": False, "stopped": "unexpected_%s" % type(error).__name__, "changed_anything": False}
        else:
            try:                                                # from here the machine changes
                ok = self._restore(manifest)
                if ok:
                    self.ledger.mark_rolled_back(entry["rollback_id"])
                    result = {"ok": True, "restored": manifest["before"], "limits": LIMITS}
                else:
                    self._attention(rid, entry["rollback_id"], "rollback_restore_incomplete", None)
                    result = {"ok": False, "stopped": "restore_incomplete", "changed_anything": True,
                              "needs_owner_intervention": True, "limits": LIMITS}
            except Exception as error:
                reason = "rollback_failed_%s" % type(error).__name__
                try:
                    self._attention(rid, entry["rollback_id"], reason, None)
                except Exception:
                    pass
                result = {"ok": False, "stopped": reason, "changed_anything": True, "needs_owner_intervention": True}
        state = ("needs_owner_intervention" if result.get("needs_owner_intervention")
                 else "done" if result["ok"] else "failed")
        self._record_result(rid, state, result)
        return result

    def _rollback_preflight(self, manifest):
        after, before = manifest["after"], manifest["before"]
        if after is None or apt.installed_versions(sorted(after), self.run) != after:
            raise ExecutionDenied("changed_since_install")
        if not self._created_hooks_match(manifest.get("created_hooks", {})):
            raise ExecutionDenied("reviewed_hook_changed_since_install")
        added = sorted(n for n, v in before.items() if v is None)
        if added:
            try:
                removals = apt.simulate_remove(added, self.run)
            except RuntimeError:
                raise ExecutionDenied("rollback_simulation_failed") from None
            if set(removals) != set(added):
                raise ExecutionDenied("rollback_would_affect_other_packages")
        olds = sorted((n, item["version"]) for n, item in manifest["debs"].items())
        if olds:
            root = self.dir / "snapshots" / manifest["rollback_id"] / "debs"
            try:
                would, removals = apt.simulate_install(apt._pins(olds), self.run, cache=root, no_download=True,
                                                       allow_downgrades=True)
            except RuntimeError:
                raise ExecutionDenied("rollback_simulation_failed") from None
            if removals or would != dict(olds):
                raise ExecutionDenied("rollback_would_affect_other_packages")
