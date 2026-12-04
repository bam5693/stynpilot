"""Installer-side enrollment, execution and private evidence for fixed lab jobs."""
from __future__ import annotations

import json
import os
import pwd
import re
import secrets
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

from .. import dev_lab_policy, dev_lab_source, dev_lab_worker, managed_activity, release, vault
from ..job_performance import JobTelemetry
from ..job_cgroup_telemetry import JobSampler

REPOSITORY = release.REPOSITORY
PROFILE = "offline_normal"
POLICY = "offline-normal-v1"
JOB_SECONDS = 660
RETAIN = 16
CLIENT = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
GUEST_SECONDS = 1800
CALLS = frozenset(("lab_guest_status", "lab_guest_prepare", "lab_enrollment", "lab_prepare", "lab_start", "lab_jobs", "lab_job_status", "lab_job_output", "lab_cancel", "lab_checkout", "lab_checkout_self", "lab_fetch", "lab_promote", "lab_push_ready", "lab_credential_ready"))
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
_WORKER = ("import sys;sys.pycache_prefix='/usr/lib/stynpilot/.source-only';"
           "sys.path.insert(0,'/usr/lib/stynpilot/lib');"
           "from stynpilot.dev_lab_worker import installed;raise SystemExit(installed(*sys.argv[1:]))")


class LabError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _name(job):
    if type(job) is not str or not managed_activity.ID.fullmatch(job):
        raise LabError("lab_unknown_job")
    return "stynpilot-lab-" + job + ".service"


def _control(argv, timeout):
    return subprocess.run(argv, env=_ENV, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=timeout, check=False)


class SystemdLab:
    """The root controller can start and stop only its own named transient units."""

    def __init__(self, *, control=_control, cgroups="/sys/fs/cgroup", unit_name=_name):
        self.control, self.cgroups = control, Path(cgroups)
        self.unit_name = unit_name

    def ready(self):
        return self.guest_ready() and all(os.access(path, os.X_OK) for path in ("/usr/bin/bwrap", "/usr/bin/pytest"))

    def guest_ready(self):
        return (all(os.access(path, os.X_OK) for path in ("/usr/bin/systemd-run", "/usr/bin/systemctl"))
                and (self.cgroups / "cgroup.controllers").is_file())

    def start(self, row, folder):
        name = _name(row["id"])
        try:
            pwd.getpwnam("stynpilot-lab")
        except KeyError:
            pass
        else:
            # DynamicUser may reuse a statically provisioned account with the
            # same name. The lab requires a fresh, dedicated runtime identity.
            raise LabError("lab_worker_identity_already_exists")
        props = {
            "Slice": "system.slice", "DynamicUser": "yes", "User": "stynpilot-lab",
            "ExitType": "cgroup", "KillMode": "control-group", "SendSIGKILL": "yes", "Delegate": "no",
            "TimeoutStartSec": "20s", "TimeoutStopSec": "5s", "RuntimeMaxSec": str(JOB_SECONDS),
            "CPUQuota": "200%", "MemoryMax": "2G", "MemorySwapMax": "0", "TasksMax": "64",
            **({"CPUWeight": str(row["weights"]["cpu"]), "IOWeight": str(row["weights"]["io"])}
               if isinstance(row.get("weights"), dict) and all(type(v) is int and 1 <= v <= 100
                                                               for v in row["weights"].values()) else {}),
            "ProtectHome": "yes", "ProtectSystem": "strict", "ProtectControlGroups": "yes",
            "PrivateNetwork": "yes", "NoNewPrivileges": "yes", "UMask": "0077",
            "TemporaryFileSystem": "/tmp:rw,nosuid,nodev,noexec,size=192M,mode=1777",
            "InaccessiblePaths": "-/run/stynpilot",
            "BindReadOnlyPaths": (str(folder / "source.tar") + ":/run/stynpilot-lab-source.tar "
                                  + str(folder / "dispatch") + ":/run/stynpilot-lab-dispatch"),
            "StandardOutput": "append:" + str(folder / "result"),
            "StandardError": "journal", "LimitFSIZE": "64M", "LimitCORE": "0",
            "MemoryAccounting": "yes", "IOAccounting": "yes",   # Dev66: totals only (CPU is always accounted)
        }
        command = ["/usr/bin/systemd-run", "--quiet", "--collect", "--service-type=exec", "--unit=" + name]
        command.extend("--property=" + key + "=" + value for key, value in props.items())
        command += ["/usr/bin/python3", "-IB", "-c", _WORKER, row["commit"], row["artifact_sha256"]]
        if self.control(command, 24).returncode:
            raise LabError("lab_start_failed")

    def start_guest(self, row, folder, image):
        """Dev43 re-review 3: the QEMU/KVM guest job unit (see broker.lab_guest)."""
        from . import lab_guest
        name = self.unit_name(row["id"])
        seconds = row.get("seconds", GUEST_SECONDS)
        if type(seconds) is not int or not 600 <= seconds <= 14400:
            raise LabError("lab_job_record_invalid")
        command = lab_guest.guest_command(row, folder, image, seconds, name)
        if self.control(command, 24).returncode:
            raise LabError("lab_start_failed")

    def cleanup(self, job):
        from . import lab_guest
        lab_guest.cleanup_state(self.unit_name(job))

    def _properties(self, job):
        unit = self.unit_name(job)
        request = ["/usr/bin/systemctl", "show", "--all", "--no-pager",
                   "--property=LoadState,ActiveState,ControlGroup,Job", unit]
        result = self.control(request, 3)
        data = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if (result.returncode not in (0, 1)
                or data.get("LoadState") not in ("loaded", "not-found")
                or data.get("ActiveState") not in ("active", "inactive", "failed", "activating", "deactivating", "reloading")
                or data.get("ControlGroup") not in ("", "/system.slice/" + unit)
                or data.get("Job") is None):
            raise LabError("lab_quiescence_unverified")
        return data

    def idle(self, job):
        data = self._properties(job)
        if data["ActiveState"] not in ("inactive", "failed") or data["Job"] not in ("", "0"):
            return False
        if not (self.cgroups / "cgroup.controllers").is_file():
            raise LabError("lab_quiescence_unverified")
        events = self.cgroups / "system.slice" / self.unit_name(job) / "cgroup.events"
        try:
            values = dict(line.split() for line in events.read_text().splitlines())
        except FileNotFoundError:
            if events.parent.exists():
                raise LabError("lab_quiescence_unverified") from None
        else:
            if values.get("populated") != "0":
                return False
        return True

    def stop(self, job):
        if not self.idle(job):
            self.control(["/usr/bin/systemctl", "stop", self.unit_name(job)], 12)
        if not self.idle(job):
            raise LabError("lab_quiescence_unverified")


def _guest_errors():
    from .lab_guest import GuestError
    return (GuestError,)


def _read(path, limit=32768):
    return json.loads(vault._read_private(path, limit))


def _write(path, value):
    vault._write_atomic(path.parent, path.name, json.dumps(value, ensure_ascii=False).encode())


class LabJobs:
    """All calls are serialized by the installer's exclusive restore admission lock."""

    def __init__(self, state, authority, *, owner, device, backend=None, clock=time.time,
                 memory=dev_lab_policy._available_memory, guest=None, policy=None, facts=None):
        self.state = Path(state)
        # Dev67: runtime policy (owner state, private) and measured host facts size resource-sized guest scenarios.
        from .. import resource_plan, runtime_policy
        self.policy = policy if policy is not None else runtime_policy.PolicyStore(self.state / "runtime-policy.json")
        self.facts = facts if facts is not None else resource_plan.facts
        self.root = vault._private_folder(self.state / "dev-lab")
        self.authority, self.owner, self.device = authority, owner, device
        self.backend, self.clock, self.memory = backend or SystemdLab(), clock, memory
        self.grants = self.root / "grants.json"
        self.guest = guest                         # broker.lab_guest.GuestCache, or None (guest jobs unavailable)
        self._performance = {}                     # only the current installer-owned lab job

    # -- Dev43 re-review 3: the installer's own KVM guest lab -----------------------------------------
    def guest_status(self, client):
        self._scope(client)
        if self.guest is None:
            return {"launch_ready": False, "reason": "lab_guest_unavailable"}
        status = self.guest.status()
        if status["launch_ready"] and not self.backend.guest_ready():
            status.update(launch_ready=False, next="check systemd and cgroup v2")
        return status

    def guest_confinement_passed(self):
        """A clean, quiescent KVM run must match the exact confinement code in this installation."""
        try:
            expected = dev_lab_source.CLAIMED_PATHS_FINGERPRINT.read_text(encoding="ascii").strip()
            receipt = _read(self.root / "guest-confinement.json", 4096)
            return (dev_lab_source.SHA256.fullmatch(expected) is not None and receipt["source_fingerprint"] == expected
                    and receipt["scenario"] == "guest_claimed_paths" and receipt["state"] == "passed"
                    and receipt["exit_code"] == 0)
        except (OSError, KeyError, ValueError, vault.VaultError):
            return False

    def guest_prepare(self, client):
        """GREEN for an enrolled lab client: fetch and verify the fixed guest image into the root-held cache."""
        from .lab_guest import GuestError
        if not self.enrollment(client, REPOSITORY)["enrolled"]:
            raise LabError("lab_enrollment_required")
        if self.guest is None:
            raise LabError("lab_guest_unavailable")
        try:
            return self.guest.start()
        except GuestError as error:
            raise LabError(error.code) from None

    def _scope(self, client):
        if type(client) is not str or not CLIENT.fullmatch(client):
            raise LabError("lab_client_invalid")
        return {"owner": self.owner, "device": self.device, "client": client,
                "repository": REPOSITORY, "profile": POLICY}

    def _grants(self):
        try:
            return _read(self.grants)
        except FileNotFoundError:
            return {}

    def enrollment(self, client, repository):
        scope = self._scope(client)
        if repository != REPOSITORY:
            raise LabError("lab_repository_not_supported")
        return {"enrolled": self._grants().get(client) == scope, "ready": self.backend.ready(),
                "repository": REPOSITORY, "scenario": PROFILE}

    def enroll(self, client):
        scope = self._scope(client)
        grants = self._grants()
        if client not in grants and len(grants) >= RETAIN:
            raise LabError("lab_enrollment_limit")
        grants[client] = scope
        _write(self.grants, grants)
        return {"ok": True, "action": "lab_enroll", "enabled": True}

    def _folder(self, job):
        _name(job)
        return self.root / job

    def _rows(self):
        return [_read(child / "job.json") for child in self.root.iterdir() if managed_activity.ID.fullmatch(child.name)]

    def _owned(self, client, job):
        try:
            row = _read(self._folder(job) / "job.json")
        except FileNotFoundError:
            raise LabError("lab_unknown_job") from None
        if row["scope"] != self._scope(client):
            raise LabError("lab_unknown_job")
        return row

    def _public(self, row):
        public = {key: value for key, value in row.items() if key not in ("scope", "requested_stop")}
        if row.get("scenario") == "guest_audit":
            public["evidence_scope"] = "candidate_controlled_diagnostic_only"
            public["independent_qualification"] = False
        return public

    def start(self, client, repository, commit, artifact_sha256, scenario):
        scope = self._scope(client)
        if not self.enrollment(client, repository)["enrolled"]:
            raise LabError("lab_enrollment_required")
        dev_lab_policy.scenario_request(commit, scenario)
        guest = scenario != PROFILE
        from .lab_guest import GUEST_SCENARIOS
        if guest and (scenario not in GUEST_SCENARIOS or self.guest is None):
            raise LabError("lab_scenario_not_implemented")
        image = None
        if guest:
            from .lab_guest import GuestError, MIN_MEMORY
            if self.guest.status()["checks"]["tools_installed"] is not True:
                raise LabError("lab_guest_tools_missing_install_kvm_lab")
            try:
                image = self.guest.image()               # re-hashed against its verified record now
            except GuestError as error:
                raise LabError(error.code) from None
        if not (self.backend.guest_ready() if guest else self.backend.ready()):
            raise LabError("lab_executor_unavailable")
        self.reconcile()
        if managed_activity.held(self.state):
            raise LabError("managed_activity_busy")
        profile = None
        if guest:
            from .lab_guest import SCENARIO_MINIMUMS, SIZED_SCENARIOS
            if scenario in SIZED_SCENARIOS:
                # Dev67: sized from runtime policy and the measured host (no hardcoded size); the host must keep the
                # guest plus QEMU overhead plus the desktop reserve available.
                # Dev68: shrunk to the current headroom, never below the scenario's minimum (precise refusal).
                from .. import resource_plan
                try:
                    profile = resource_plan.lab_guest_profile(self.policy, self.facts(),
                                                              minimum=SCENARIO_MINIMUMS.get(scenario))
                except resource_plan.LedgerError as error:
                    raise LabError(error.code) from None
        available = self.memory()
        disk = os.statvfs(self.root)
        needed = (profile["host_min_available_mb"] << 20) if profile else (MIN_MEMORY if guest else 3 << 30)
        # Dev68: a larger guest overlay needs that much more host disk (the base 22 GiB covers a 16 GiB overlay).
        disk_needed = ((22 + max(0, profile.get("disk_gb", 16) - 16)) << 30) if profile else (
            (22 << 30) if guest else (512 << 20))
        if (available is None or available < needed
                or disk.f_bavail * disk.f_frsize < disk_needed or disk.f_favail < 1024):
            raise LabError("lab_insufficient_headroom")
        if isinstance(self.backend, SystemdLab):
            # Dev66: a VM run is the heaviest workload; under sustained host memory/I-O pressure its start is refused
            # (lab_host_memory_pressure / lab_host_io_pressure). Nothing is queued; the caller may try again later.
            from .. import resource_gate, runner_capacity
            if getattr(self, "_pressure_gate", None) is None:
                self._pressure_gate = runner_capacity.PressureGate(thresholds=lambda: tuple(
                    self.policy.effective(key) for key in ("pressure.memory_pause_avg10", "pressure.memory_resume_avg10",
                                                           "pressure.io_pause_avg10", "pressure.io_resume_avg10")),
                    thermal=lambda: (self.policy.effective("pressure.temperature_pause_c"),
                                     self.policy.effective("pressure.temperature_resume_c")))
            reason = self._pressure_gate.check(resource_gate.snapshot(), update=True)
            if reason:
                raise LabError("lab_" + reason)
        started = self.clock()
        source = self.authority.lab_artifact(commit, artifact_sha256)
        if not 0 < len(source) <= dev_lab_source.MAX_ARCHIVE:
            raise LabError("lab_source_archive_invalid")
        from .lab_guest import RELEASE_SCENARIO
        # Dev64 L2: the verified package of the same build (read before anything is staged, like the source).
        package = self.authority.lab_package(commit, artifact_sha256) if scenario == RELEASE_SCENARIO else None
        source_fingerprint = None
        if guest:
            try:
                source_fingerprint = dev_lab_source.qualification_archive_digest(source)
            except (tarfile.TarError, dev_lab_policy.LabError) as error:
                raise LabError("lab_guest_source_fingerprint_invalid") from error
        seconds = JOB_SECONDS
        if guest:
            # Dev67: the guest's time limit is live policy (next start); bad or missing policy => the reviewed 30 min.
            seconds = GUEST_SECONDS
            try:
                wanted = int(self.policy.effective("lab.guest_seconds"))
            except Exception:                               # noqa: BLE001 - policy trouble keeps the reviewed value
                wanted = GUEST_SECONDS
            if 600 <= wanted <= 14400:
                seconds = wanted
        rows = sorted(self._rows(), key=lambda row: row["started"])
        while len(rows) >= RETAIN:
            shutil.rmtree(self._folder(rows.pop(0)["id"]))
        job = secrets.token_hex(16)
        folder = self._folder(job)
        # Write the durable intent before claiming admission; interrupted pre-claim
        # staging is collected on the next reconciliation without launching it.
        vault._private_folder(folder)
        row = {"id": job, "scope": scope, "repository": repository, "commit": commit, "scenario": scenario,
               "artifact_sha256": artifact_sha256, "started": started,
               "deadline": started + seconds,
               "state": "starting", "exit_code": None}
        if scenario == "guest_audit":
            # Guest-root commands can fabricate serial output; never treat this as independent qualification.
            row["evidence_scope"] = "candidate_controlled_diagnostic_only"
        if guest:
            row["source_fingerprint"] = source_fingerprint
            if seconds != GUEST_SECONDS:
                row["seconds"] = seconds
        if profile:
            row["guest_profile"] = {"memory_mb": profile["memory_mb"], "vcpus": profile["vcpus"]}
            if "disk_gb" in profile:
                row["guest_profile"]["disk_gb"] = profile["disk_gb"]
        try:
            weights = {"cpu": int(self.policy.effective("resources.cpu_weight")),
                       "io": int(self.policy.effective("resources.io_weight"))}
            if all(1 <= v <= 100 for v in weights.values()):
                row["weights"] = weights                 # Dev67: lab runs yield to everything else, like jobs
        except Exception:                                   # noqa: BLE001 - no weights is the reviewed behaviour
            pass
        _write(folder / "job.json", row)
        managed_activity.claim(self.state, "dev_lab", job)
        if isinstance(self.backend, SystemdLab):
            # Dev67: the same cross-family ledger as the runner, released at reconciliation once proven idle.
            from .. import resource_plan
            from .lab_guest import GUEST_MEMORY_MIB
            memory = (profile["memory_mb"] + 1024) if profile else ((GUEST_MEMORY_MIB + 1024) if guest else 2048)
            try:
                self._ledger().release("lab", job)          # a concurrent reconcile may have adopted it; book properly
                # Disk: the same 22 GiB a guest run already requires free (512 MiB for the baseline check).
                self._ledger().reserve("lab", job, cpus=profile["vcpus"] if profile else 2, memory_mb=memory,
                                       disk_mb=(disk_needed >> 20) if guest else 512, f=self.facts())
            except resource_plan.LedgerError as error:
                row["start_error"] = error.code
                self._request_stop(row, "start_failed")
                self.reconcile()
                raise LabError(error.code) from None
        stage = "staging"
        try:
            # The private ancestor protects this inode on the host. The worker can
            # read it solely through the exact read-only service bind mount.
            vault._write_atomic(folder, "source.tar", source, mode=0o644)
            vault._write_atomic(folder, "result", b"")
            vault._write_atomic(folder, "dispatch", b"")
            if guest:
                from . import lab_guest
                stage = "media"
                lab_guest.media(source, commit, artifact_sha256, folder,
                                cache_dir=self.root / "verified-prereqs", scenario=scenario, package=package)
                stage = "launch"
                self.backend.start_guest(row, folder, image)
            else:
                stage = "launch"
                self.backend.start(row, folder)
        except (OSError, LabError, subprocess.SubprocessError, vault.VaultError) + _guest_errors() as error:
            # Keep a bounded, typed diagnostic in the caller's durable job
            # record; never copy command output, paths or exception text.
            code = "lab_start_" + stage + "_failed"
            if stage == "media" and isinstance(error, _guest_errors()) and error.code in (
                    "lab_guest_acl_download_timeout", "lab_guest_acl_archive_unverified",
                    "lab_guest_forgejo_binary_unavailable", "lab_guest_drill_prerequisites_unverified",
                    "lab_guest_package_dependencies_unresolved", "lab_guest_package_dependencies_too_large",
                    "lab_guest_package_invalid", "lab_audit_plan_missing", "lab_audit_plan_invalid",
                    "lab_source_digest_required", "lab_source_digest_mismatch"):
                code = error.code
            elif isinstance(error, subprocess.TimeoutExpired):
                code = "lab_start_" + stage + "_timeout"
            row["start_error"] = code
            self._request_stop(row, "start_failed")
            self.reconcile()
            raise LabError(code) from None
        row["state"] = "running"
        _write(folder / "job.json", row)
        if isinstance(self.backend, SystemdLab):
            try:
                telemetry = JobTelemetry(job, job=JobSampler(job, root=self.backend.cgroups, kind="lab"),
                                         checkpoint=lambda report: _write(folder / "performance-checkpoint.json", report))
                telemetry.start()
                self._performance[job] = telemetry
            except Exception:
                pass  # optional telemetry must never change launch or settlement
        return self._public(row)

    def _ledger(self):
        from .. import resource_plan
        return resource_plan.ledger_for(self.state / "runtime-policy.json")

    @staticmethod
    def unit_accounting(unit, *, since):
        from .. import unit_accounting
        return unit_accounting.read(unit, since=since)

    def _request_stop(self, row, reason):
        folder = self._folder(row["id"])
        (folder / "dispatch").unlink(missing_ok=True)
        vault._fsync_dir(folder)
        row["requested_stop"] = reason
        _write(folder / "job.json", row)

    def reconcile(self, *, startup=False):
        claim = managed_activity.current(self.state)
        current = claim["job_id"] if claim and claim["kind"] == "dev_lab" else None
        if current is None:
            self._prune_staging()
            return
        folder = self._folder(current)
        row = _read(folder / "job.json")
        if row["id"] != current:
            raise LabError("lab_job_record_invalid")
        if isinstance(self.backend, SystemdLab) and not self._ledger().holds("lab", current):
            # Dev67: a lab run that survived an installer restart still uses the machine; count it until proven idle.
            profile = row.get("guest_profile") or {}
            from .lab_guest import GUEST_MEMORY_MIB
            memory = int(profile.get("memory_mb", GUEST_MEMORY_MIB if row["scenario"] != PROFILE else 1024)) + 1024
            self._ledger().adopt("lab", current, cpus=int(profile.get("vcpus", 2)), memory_mb=memory,
                                 disk_mb=(22528 + 1024 * max(0, int(profile.get("disk_gb", 16)) - 16))
                                 if row["scenario"] != PROFILE else 512)
        if not row.get("requested_stop"):
            if startup or row["state"] == "starting" or self.clock() >= row["deadline"]:
                reason = "timeout" if self.clock() >= row["deadline"] else "interrupted"
                self._request_stop(row, reason)
            elif not self.backend.idle(current):
                return
        # Revoke even on normal completion. A delayed manager dispatch cannot
        # execute after settlement, and a surviving child keeps the claim held.
        (folder / "dispatch").unlink(missing_ok=True)
        vault._fsync_dir(folder)
        self.backend.stop(current)
        if not self.backend.idle(current):
            raise LabError("lab_quiescence_unverified")
        self._ledger().release("lab", current)            # Dev67: proven idle, so its reservation is free
        if row["state"] in ("starting", "running"):
            try:
                result = _read(folder / "result", 2 << 20)
            except (OSError, ValueError, vault.VaultError):
                result = {}
            valid = (isinstance(result, dict) and result.get("commit") == row["commit"]
                     and result.get("scenario") == row["scenario"]
                     and result.get("state") in ("passed", "failed", "timeout", "output_limit")
                     and type(result.get("output")) is str)
            if row.get("requested_stop") or not valid:
                row.update(state=row.get("requested_stop", "interrupted"), exit_code=None)
                vault._write_atomic(folder, "evidence", b"")
            else:
                clean, _ = dev_lab_worker.redact(result["output"])
                vault._write_atomic(folder, "evidence", clean[:dev_lab_worker.OUTPUT_LIMIT].encode())
                row.update(state=result["state"], exit_code=result.get("exit_code"))
            row["ended"] = self.clock()
            telemetry = self._performance.pop(current, None)
            if telemetry is not None:
                try:
                    telemetry.finish()
                    # Dev66: quiescence is proven above, so systemd's whole-lifetime record for the unit exists. It
                    # gives the workload's real start-to-stop time, separate from the sampler's (later) settlement.
                    telemetry.attach_unit_accounting(self.unit_accounting(_name(current),
                                                                          since=row["started"]))
                    row["performance"] = telemetry.report()
                except Exception:
                    row["performance"] = None
            if row.get("performance") is None:
                try:
                    checkpoint = _read(folder / "performance-checkpoint.json", 16384)
                    if isinstance(checkpoint, dict) and checkpoint.get("schema") in (1, 2):
                        row["performance"] = {**checkpoint, "sampling_finished": False}
                except (OSError, ValueError, vault.VaultError):
                    pass
            _write(folder / "job.json", row)
        for name in ("source.tar", "result", "seed.iso", "payload.iso"):
            (folder / name).unlink(missing_ok=True)
        # Media preparation can fail before its own cleanup. Only remove
        # the fixed staging directory after native quiescence is proven.
        media = folder / "media"
        if media.is_symlink():
            media.unlink()
        elif media.exists():
            shutil.rmtree(media)
        cleanup = getattr(self.backend, "cleanup", None)
        if cleanup is not None and row.get("scenario", PROFILE) != PROFILE:
            cleanup(current)                         # the guest's disk overlay, only after proven quiescence
        vault._fsync_dir(folder)
        if (row.get("source_fingerprint") and row["scenario"] == "guest_claimed_paths"
                and row["state"] == "passed" and row["exit_code"] == 0):
            expected = dev_lab_source.CLAIMED_PATHS_FINGERPRINT
            if expected.is_file() and expected.read_text(encoding="ascii").strip() == row["source_fingerprint"]:
                _write(self.root / "guest-confinement.json", {key: row[key] for key in (
                    "id", "commit", "scenario", "state", "exit_code", "artifact_sha256", "source_fingerprint", "ended")})
        managed_activity.finish(self.state, "dev_lab", current)
        if startup:
            self._prune_staging()

    def _prune_staging(self):
        # Dispatch is possible only after a durable claim. Orphaned records
        # created before it can be removed, never adopted into a new job.
        for child in self.root.iterdir():
            if managed_activity.ID.fullmatch(child.name) and (
                    not (child / "job.json").exists() or _read(child / "job.json")["state"] == "starting"):
                shutil.rmtree(child)

    def jobs(self, client):
        scope = self._scope(client)
        return {"jobs": [self._public(row) for row in sorted(self._rows(), key=lambda r: r["started"], reverse=True)
                         if row["scope"] == scope]}

    def status(self, client, job):
        row = self._owned(client, job)
        public = self._public(row)
        if row.get("state") in ("starting", "running"):
            public["performance_live"] = self._live_performance(job)
        return public

    def _live_performance(self, job):
        """Dev66 review (finding 09): bounded live telemetry for the caller's OWN running lab job. The in-memory
        sampler's current report when this process launched it; otherwise (for example after a restart) the last
        durable checkpoint, marked as such; otherwise None. Never starts, stops or changes anything."""
        telemetry = self._performance.get(job)
        if telemetry is not None:
            try:
                return {**telemetry.report(), "live": True, "source": "sampler"}
            except Exception:
                pass
        try:
            checkpoint = _read(self._folder(job) / "performance-checkpoint.json", 16384)
        except (OSError, ValueError, vault.VaultError):
            return None
        if isinstance(checkpoint, dict) and checkpoint.get("schema") in (1, 2):
            return {**checkpoint, "live": False, "source": "last_checkpoint"}
        return None

    def output(self, client, job, offset, limit):
        row = self._owned(client, job)
        if type(offset) is not int or type(limit) is not int or offset < 0 or not 1 <= limit <= 16384:
            raise LabError("lab_output_window_invalid")
        if row["state"] in ("starting", "running"):
            return {"text": "", "next_offset": 0, "complete": False}
        text = vault._read_private(self._folder(job) / "evidence", 4 * dev_lab_worker.OUTPUT_LIMIT).decode()
        start = min(offset, len(text))
        return {"text": text[start:start + limit], "next_offset": min(start + limit, len(text)),
                "complete": start + limit >= len(text)}

    def cancel(self, client, job):
        row = self._owned(client, job)
        if row["state"] in ("starting", "running"):
            if managed_activity.current(self.state) != {"kind": "dev_lab", "job_id": job}:
                raise LabError("lab_reservation_mismatch")
            self._request_stop(row, "cancelled")
            self.reconcile()
        return self.status(client, job)
