"""StyNpilot upgrades itself: the root installer's part (it runs as root; the AI side can only ASK).

What the installer does for an owner-approved upgrade, stopping at the first failure BEFORE anything is changed:

 1. The plan is a signed release manifest (release.py): exact shape, trusted Ed25519 key, newer than what is
    installed, download address built from the pinned repository. The summary the owner reads comes from here.
 2. The owner's Auth0-signed proof is verified (the same proof as installs); the pre-change backup of the installer's
    own records is made; then the package is downloaded to a root-only folder and checked: size, SHA-256 against the
    signed manifest, the package's own name/version/architecture, the SAME dependency line as the installed package
    (an upgrade that needs new dependencies is refused here), no install scripts of any kind, only StyNpilot's own
    file locations, nothing owned by anyone but root, no setuid files, no links.
 3. A full copy of the CURRENT version is saved (the previous release if we kept it, otherwise the installed files
    re-packed and re-checked byte for byte against dpkg's own checksums). This is the rollback.
 4. Only then is the owner's challenge consumed and a separate worker started (its own systemd unit, so it survives
    the restart of this installer). The worker installs, restarts, checks health and rolls back by itself on failure.

Everything the installer will not do: install anything but the ``stynpilot`` package, trust a download address or
key that arrived with the request, run install scripts, or continue when the saved rollback cannot be proven good.
"""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import io
import re
import resource
import selectors
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from .. import debfile, release, upgrade_worker
from ..release import ReleaseError

PAYLOAD_FIELDS = {"kind", "software", "owner", "device", "manifest", "signature", "expires_at"}
SOFTWARE = "stynpilot-self"
PACKAGE = "stynpilot"
KEEP = 3                                                      # previous packages kept for rollback
JOB_GRACE = 90                                                # seconds before "no unit, no result" means vanished
DISK_RESERVE = 300 * 1024 * 1024        # free space kept beyond 6x the package size before an upgrade starts
_ALLOWED_PREFIXES = ("usr/lib/stynpilot/", "usr/libexec/stynpilot/", "usr/share/stynpilot/", "usr/share/doc/stynpilot/",
                     "usr/lib/systemd/system/stynpilot-", "usr/lib/systemd/user/stynpilot-",
                     "usr/share/applications/stynpilot-", "usr/share/polkit-1/actions/org.stynpilot.policy",
                     "usr/bin/stynpilot")
_DIRS = {"", "usr", "usr/lib", "usr/libexec", "usr/bin", "usr/share", "usr/lib/systemd", "usr/lib/systemd/system",
         "usr/lib/systemd/user", "usr/share/applications", "usr/share/polkit-1", "usr/share/polkit-1/actions",
         "usr/share/doc"}
_CONTROL_OK = {"control", "md5sums"}
MAX_CONTROL_BYTES, MAX_LISTING_BYTES, MAX_LISTING_LINES = 1 << 20, 8 << 20, 50000
_EXPIRY = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


class UpgradeRefused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _field(text, name):
    for line in text.splitlines():
        if line.startswith(name + ":"):
            return line.split(":", 1)[1].strip()
    return ""


class Upgrader:
    def __init__(self, executor, *, keys=None, fetch=None, launch=None, options=None):
        self.ex = executor
        self._keys, self.fetch, self.launch = keys, fetch or release.https_get, launch or self._systemd_launch
        self.local_fetch = None                               # Dev64-C tests: replaces release_local.download
        o = options or {}
        self.root = Path(o.get("root", "/"))                  # where installed files live (tests use a fake root)
        self.dpkg_extra = list(o.get("dpkg_extra", []))       # e.g. ["--root=/x"] in a disposable test machine
        self.query_extra = list(o.get("query_extra", []))
        self.config_files = o.get("config_files")             # None = default places
        self.owner_user = o.get("owner_user")
        self.doctor = o.get("doctor", True)
        self.restart = o.get("restart", True)
        self.health_wait = o.get("health_wait", 90)
        self.settle_seconds = o.get("settle_seconds", 8)
        self.socket_path = o.get("socket_path", "/run/stynpilot/installer.sock")
        self.worker_source = Path(o.get("worker_source", Path(__file__).resolve().parent.parent / "upgrade_worker.py"))
        self.python = o.get("python", "/usr/bin/python3")
        self.endpoint_check = o.get("endpoint_check", upgrade_worker.endpoint_answers)
        self.installer_answers = o.get("installer_answers", upgrade_worker.socket_answers)
        self.installer_config = Path(o.get("installer_config", "/etc/stynpilot/installer.json"))
        self.disk_reserve = int(o.get("disk_reserve", DISK_RESERVE))   # tests in a small private /tmp lower it; the machine never does
        self.jobs = executor.dir / "upgrades"
        self.jobs.mkdir(exist_ok=True, mode=0o700)
        (executor.dir / "kept").mkdir(exist_ok=True, mode=0o700)
        (executor.dir / "upgrade-backups").mkdir(exist_ok=True, mode=0o700)

    # -- small helpers ----------------------------------------------------------------------------------
    @property
    def keys(self):
        if self._keys is None:                                # read fresh every time: a console-added or revoked key counts at once
            return release.load_trusted_keys()
        return self._keys

    def _run(self, argv, timeout=120):
        return self.ex.run(argv, timeout)

    def installed_version(self):
        code, out = self._run(["dpkg-query", *self.query_extra, "-W", "-f", "${Version}", PACKAGE], 30)
        version = out.strip()
        if code != 0 or not version:
            raise UpgradeRefused("stynpilot_not_installed_as_a_package")
        return version

    def _installed_field(self, name):
        code, out = self._run(["dpkg-query", *self.query_extra, "-W", "-f", "${%s}" % name, PACKAGE], 30)
        return out.strip() if code == 0 else ""

    def version_gt(self, a, b):
        return self._run(["dpkg", *self.dpkg_extra, "--compare-versions", a, "gt", b], 30)[0] == 0

    def version_ge(self, a, b):
        return self._run(["dpkg", *self.dpkg_extra, "--compare-versions", a, "ge", b], 30)[0] == 0

    def job_dir(self, rid):
        return self.jobs / rid[:32]

    # -- 1. the plan ------------------------------------------------------------------------------------
    def check(self, payload):
        """Validate an upgrade payload completely. Returns (content, key_id, installed_version) or raises."""
        if type(payload) is not dict or set(payload) != PAYLOAD_FIELDS or payload["software"] != SOFTWARE:
            raise UpgradeRefused("plan_invalid_or_expired")
        if payload["owner"] != self.ex.owner or payload["device"] != self.ex.device:
            raise UpgradeRefused("plan_invalid_or_expired")
        expiry = payload["expires_at"]
        if type(expiry) is not str or not _EXPIRY.fullmatch(expiry):
            raise UpgradeRefused("plan_invalid_or_expired")
        when = datetime.strptime(expiry, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        if not 0 < (when - now).total_seconds() <= 86400:
            raise UpgradeRefused("plan_invalid_or_expired")
        try:
            key = release.verify(payload["manifest"], payload["signature"], self.keys)
        except ReleaseError as bad:
            raise UpgradeRefused(bad.code) from None
        manifest = payload["manifest"]
        installed = self.installed_version()
        if not self.version_gt(manifest["version"], installed):
            raise UpgradeRefused("not_newer_than_installed")
        if manifest["from_min"] and not self.version_ge(installed, manifest["from_min"]):
            raise UpgradeRefused("installed_version_too_old_for_this_release")
        return payload, key, installed

    def summary(self, payload):
        content, key, installed = self.check(payload)
        return release.summary_lines(content["manifest"], key, installed)

    # -- 2. the package ---------------------------------------------------------------------------------
    def download(self, manifest, dest):
        if release.is_direct(manifest):
            # Dev68: a release this computer's installer keeps itself (no network, no Git host).
            from .release_direct import download as direct_download
            data = (getattr(self, "direct_fetch", None) or direct_download)(self.ex.dir, manifest)
        elif release.local_origin_parts(manifest):
            # Dev64-C: a release on this computer's own Forgejo (the SIGNED origin names the owner-registered repository).
            from .release_local import download as local_download
            data = (self.local_fetch or local_download)(self.ex.dir, manifest)
        else:
            data = self.fetch(release.download_url(manifest), manifest["size"] + 1)
        if len(data) != manifest["size"] or hashlib.sha256(data).hexdigest() != manifest["sha256"]:
            raise UpgradeRefused("download_does_not_match_signed_manifest")
        fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)

    def inspect(self, deb, manifest, installed):
        """The package must be exactly a plain StyNpilot file set. Raises UpgradeRefused."""
        # The package is untrusted until these checks pass: every inspection command is bounded in output, memory, CPU and file size,
        # and nothing is extracted to disk (the control data is read from a size-limited stream and checked in memory).
        code, raw, over = self._bounded(["dpkg-deb", "-f", str(deb)], 65536)
        info = raw.decode("utf-8", "replace")
        if code != 0 or over:
            raise UpgradeRefused("package_unreadable")
        if (_field(info, "Package") != PACKAGE or _field(info, "Version") != manifest["version"]
                or _field(info, "Architecture") != "all"):
            raise UpgradeRefused("package_identity_differs_from_manifest")
        if _field(info, "Depends") != self._installed_field("Depends"):
            raise UpgradeRefused("package_changes_dependencies_not_allowed_here")
        code, raw, over = self._bounded(["dpkg-deb", "--ctrl-tarfile", str(deb)], MAX_CONTROL_BYTES)
        if code != 0 or over:
            raise UpgradeRefused("package_unreadable" if not over else "package_control_data_too_large")
        try:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as control:
                members = control.getmembers()
        except (tarfile.TarError, OSError, EOFError):
            raise UpgradeRefused("package_unreadable") from None
        names = {m.name.removeprefix("./").rstrip("/") for m in members} - {"", "."}
        if len(members) > 16 or names - _CONTROL_OK or any(not (m.isreg() or m.isdir()) for m in members):
            raise UpgradeRefused("package_has_install_scripts_or_extra_control_files")
        code, raw, over = self._bounded(["dpkg-deb", "-c", str(deb)], MAX_LISTING_BYTES)
        if code != 0:
            raise UpgradeRefused("package_unreadable")
        if over or raw.count(b"\n") > MAX_LISTING_LINES:
            raise UpgradeRefused("package_listing_too_large")
        listing = raw.decode("utf-8", "replace")
        for line in listing.splitlines():
            parts = line.split(None, 5)
            if len(parts) < 6:
                raise UpgradeRefused("package_listing_unreadable")
            perms, owner, path = parts[0], parts[1], parts[5]
            if owner != "root/root" or perms[0] not in "-d" or "s" in perms or "t" in perms[1:] or " -> " in path:
                raise UpgradeRefused("package_contains_a_disallowed_file_type_or_owner")
            rel = path.removeprefix("./").rstrip("/")
            if ".." in rel.split("/"):
                raise UpgradeRefused("package_path_not_allowed")
            if perms[0] == "d":
                if rel not in _DIRS and not (rel + "/").startswith(_ALLOWED_PREFIXES[:4]):
                    raise UpgradeRefused("package_path_not_allowed")
            elif not (rel.startswith(_ALLOWED_PREFIXES)):
                raise UpgradeRefused("package_path_not_allowed")
        return True

    @staticmethod
    def _bounded(argv, limit, timeout=60):
        """(exit code, up to ``limit`` bytes of stdout, whether there was more). Memory, CPU and file size are rlimited, output is
        bounded while read, and the whole process group is killed on excess or timeout. For commands run on untrusted files."""
        def confine():
            resource.setrlimit(resource.RLIMIT_CPU, (timeout, timeout))
            resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
            resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    preexec_fn=confine, start_new_session=True)
        except OSError:
            return 127, b"", False
        chunks, size, over = [], 0, False
        deadline = time.monotonic() + timeout
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ)
        while time.monotonic() < deadline:
            if sel.select(0.5):
                block = os.read(proc.stdout.fileno(), 65536)
                if not block:
                    break
                size += len(block)
                if size > limit:
                    over = True
                    break
                chunks.append(block)
        else:
            over = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        sel.close()
        proc.stdout.close()
        try:
            code = proc.wait(10)
        except subprocess.TimeoutExpired:
            code = 124
        return code, b"".join(chunks), over

    # -- 3. the rollback copy ---------------------------------------------------------------------------
    def previous_package(self, installed, dest):
        """A complete, proven copy of the installed version at ``dest``. Prefer the exact package we kept."""
        kept = self.ex.dir / "kept" / ("stynpilot_%s_all.deb" % installed.replace(":", "_"))
        if kept.is_file() and not kept.is_symlink():
            shutil.copyfile(kept, dest)
            return "kept_original"
        self.repack(installed, dest)
        return "repacked_from_installed_files"

    def repack(self, installed, dest):
        info_dir = self.root / "var/lib/dpkg/info"
        sums = info_dir / (PACKAGE + ".md5sums")
        try:
            entries = [line.split(None, 1) for line in sums.read_text().splitlines() if line.strip()]
        except OSError:
            raise UpgradeRefused("installed_file_list_unreadable") from None
        fields = {n: self._installed_field(n) for n in ("Package", "Version", "Architecture", "Depends", "Section",
                                                         "Priority", "Maintainer")}
        if fields["Version"] != installed:
            raise UpgradeRefused("installed_version_changed")
        with tempfile.TemporaryDirectory(dir=self.jobs) as tmp:
            stage = Path(tmp) / "pkg"
            for digest, rel in entries:
                rel = rel.strip()
                src = self.root / rel
                if ".." in rel.split("/") or rel.startswith("/") or src.is_symlink() or not src.is_file():
                    raise UpgradeRefused("installed_files_do_not_match_package_records")
                data = src.read_bytes()
                if hashlib.md5(data).hexdigest() != digest:
                    raise UpgradeRefused("installed_files_modified_so_no_trustworthy_rollback_copy")
                out = stage / rel
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(data)
                out.chmod(src.stat().st_mode & 0o7777)
            for path in [stage, *stage.rglob("*")]:
                if path.is_dir():
                    path.chmod(0o755)
            lines = ["Package: %s" % PACKAGE, "Version: %s" % installed, "Architecture: all"]
            lines += ["%s: %s" % (k, fields[k]) for k in ("Section", "Priority", "Maintainer", "Depends") if fields[k]]
            lines += ["Description: StyNpilot (rollback copy re-packed from the installed files before an upgrade)"]
            control = [("./", 0o755, None), ("./control", 0o644, ("\n".join(lines) + "\n").encode()),
                       ("./md5sums", 0o644, "".join("%s  %s\n" % (d, r.strip()) for d, r in entries).encode())]
            # Built in-process (stynpilot.debfile): no tar child, so it works the same inside the release sandbox.
            try:
                data_entries = debfile.tree_entries(stage)
                blob = debfile.build_deb_bytes(control, data_entries, int(time.time()))
            except debfile.DebError:
                raise UpgradeRefused("rollback_copy_could_not_be_built") from None
            want_control = {name[2:]: (mode, data) for name, mode, data in control if data is not None}
            want_modes = {name[2:]: mode & 0o777 for name, mode, data in data_entries if data is not None}
            want_dirs = {name[2:].rstrip("/") for name, mode, data in data_entries if data is None}
            fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.write(fd, blob)
                os.fsync(fd)
            finally:
                os.close(fd)
            # Proof, read back from the disk and checked in memory (never unpacked): exactly the recorded files, each identical.
            try:
                got = debfile.read_deb_file(dest)
            except debfile.DebError:
                raise UpgradeRefused("rollback_copy_could_not_be_verified") from None
            wanted = {rel.strip(): digest for digest, rel in entries}
            fields_back = debfile.control_fields(got["control"].get("control", (0, b""))[1].decode("utf-8", "replace"))
            if set(got["files"]) != set(wanted) or fields_back.get("Package") != PACKAGE or fields_back.get("Version") != installed:
                raise UpgradeRefused("rollback_copy_differs_from_installed_files")
            # control metadata byte-for-byte, the exact folders, and every file's mode as well as its content
            if got["control"] != want_control or set(got["dirs"]) != want_dirs:
                raise UpgradeRefused("rollback_copy_differs_from_installed_files")
            for rel, digest in wanted.items():
                mode, content = got["files"][rel]
                if hashlib.md5(content).hexdigest() != digest or mode != want_modes.get(rel):
                    raise UpgradeRefused("rollback_copy_differs_from_installed_files")

    # -- 4. the job -------------------------------------------------------------------------------------
    def _owner_user(self):
        if self.owner_user:
            return self.owner_user
        return pwd.getpwuid(self.ex.owner_uid).pw_name

    def _default_config_files(self):
        files = sorted(str(p) for p in Path("/etc/stynpilot").glob("*") if p.is_file())
        try:
            home = Path(pwd.getpwuid(self.ex.owner_uid).pw_dir)
            for rel in (".config/stynpilot/owner.json",):
                if (home / rel).is_file():
                    files.append(str(home / rel))
        except (KeyError, TypeError):
            pass
        return files

    def _endpoint_target(self):
        """Where the owner's local MCP endpoint listens (from the owner's settings file), or None."""
        try:
            home = Path(pwd.getpwuid(self.ex.owner_uid).pw_dir)
            data = json.loads((home / ".config/stynpilot/owner.json").read_text())
            port, host = data["mcp_port"], data["mcp_public_host"]
            if type(port) is int and 0 < port < 65536 and type(host) is str and host:
                return {"port": port, "host": host}
        except (KeyError, TypeError, ValueError, OSError):
            pass
        return None

    def _is_active(self, scope, unit):
        argv = ["systemctl"] + (["--user", "--machine=%s@.host" % self._owner_user()] if scope == "user" else [])
        return self._run(argv + ["is-active", unit], 30)[1].strip() == "active"

    def _installer_configured(self):
        """Set up on this computer (its settings exist, or its unit is enabled). A package installed but never set up
        (the intentional state right after 'apt install') is NOT configured and is not restarted."""
        if self.installer_config.is_file():
            return True
        return self._run(["systemctl", "is-enabled", "stynpilot-installer.service"], 30)[1].strip() == "enabled"

    def _baseline_installer(self, uid, gid):
        """Dev65 (live lab L2): the worker proves the NEW installer healthy only when it restarts it, and it restarts
        it only when it was running before. So a configured installer that is not running and answering BEFORE the
        upgrade would let a broken package through unchecked. Fail closed instead: refuse, change nothing."""
        if not self.restart:
            return False, False
        if not self._installer_configured():
            return self._is_active("system", "stynpilot-installer.service"), False
        if not (self._is_active("system", "stynpilot-installer.service")
                and self.installer_answers(self.socket_path, uid, gid)):
            raise UpgradeRefused("installer_not_healthy_before_upgrade")
        return True, True

    def prepare(self, rid, content, installed):
        """Download, inspect, save the rollback copy, write job.json. Nothing on the machine changes. Returns job dir."""
        manifest = content["manifest"]
        free = shutil.disk_usage(self.ex.dir).free
        if free < 6 * manifest["size"] + self.disk_reserve:
            raise UpgradeRefused("not_enough_free_disk_space")
        job = self.job_dir(rid)
        if job.exists():
            raise UpgradeRefused("already_decided_or_used")
        job.mkdir(mode=0o700)
        try:
            user = self._owner_user()
            restart_installer, installer_configured = self._baseline_installer(pwd.getpwnam(user).pw_uid,
                                                                               pwd.getpwnam(user).pw_gid)
            new_deb, old_deb = job / "new.deb", job / "previous.deb"
            self.download(manifest, new_deb)
            self.inspect(new_deb, manifest, installed)
            how = self.previous_package(installed, old_deb)
            if self._run(["dpkg-deb", "-f", str(old_deb), "Version"], 30)[1].strip() != installed:
                raise UpgradeRefused("rollback_copy_is_not_the_installed_version")
            config_files = self.config_files if self.config_files is not None else self._default_config_files()
            hashes = {f: hashlib.sha256(Path(f).read_bytes()).hexdigest() for f in config_files}
            restart_owner = self.restart and self._is_active("user", "stynpilot-owner.service")
            doctor = None
            if self.doctor and self.restart:
                uid = pwd.getpwnam(user).pw_uid
                doctor = ["runuser", "-u", user, "--", "env", "HOME=" + pwd.getpwnam(user).pw_dir,
                          "XDG_RUNTIME_DIR=/run/user/%d" % uid, "/usr/bin/stynpilot", "doctor"]
            baseline = self._run(doctor, 120)[0] if doctor else 0
            endpoint = self._endpoint_target() if self.restart else None
            baseline_endpoint_ok = bool(endpoint and self.endpoint_check(endpoint))
            data = {"request_id": rid, "from_version": installed, "to_version": manifest["version"],
                    "new_deb": str(new_deb), "new_sha256": hashlib.sha256(new_deb.read_bytes()).hexdigest(),
                    "old_deb": str(old_deb), "old_sha256": hashlib.sha256(old_deb.read_bytes()).hexdigest(),
                    "previous_copy": how, "installer_unit": "stynpilot-installer.service",
                    "owner_unit": "stynpilot-owner.service", "owner_user": user, "owner_uid": pwd.getpwnam(user).pw_uid,
                    "owner_gid": pwd.getpwnam(user).pw_gid, "socket_path": self.socket_path,
                    "restart_installer": bool(restart_installer), "restart_owner": bool(restart_owner),
                    "installer_configured": bool(installer_configured),
                    "config_hashes": hashes, "doctor_command": doctor, "baseline_doctor_code": baseline,
                    "endpoint": endpoint, "baseline_endpoint_ok": baseline_endpoint_ok,
                    "dpkg_extra": self.dpkg_extra, "query_extra": self.query_extra,
                    "health_wait": self.health_wait, "settle_seconds": self.settle_seconds,
                    "started_at": int(time.time())}
            worker = job / "upgrade_worker.py"
            shutil.copyfile(self.worker_source, worker)
            worker.chmod(0o700)
            (job / "job.json").write_text(json.dumps(data, sort_keys=True))
            (job / "README.txt").write_text(
                "If StyNpilot is broken after an interrupted upgrade, run as root:\n"
                "  dpkg -i --force-downgrade --force-confold %s\nthen: systemctl restart stynpilot-installer.service\n"
                % old_deb)
            for p in (job / "job.json", job / "README.txt"):
                p.chmod(0o600)
            return job
        except BaseException:
            shutil.rmtree(job, ignore_errors=True)
            raise

    def _systemd_launch(self, rid, job):
        unit = "stynpilot-upgrade-" + rid[:12]
        code, out = self._run(["systemd-run", "--unit", unit, "--collect", "--quiet",
                               "--description=StyNpilot upgrade worker", "--property=RuntimeMaxSec=1800",
                               self.python, "-I", str(job / "upgrade_worker.py"), str(job)], 60)
        if code != 0:
            raise UpgradeRefused("could_not_start_the_upgrade_worker")
        return unit

    def start(self, rid, job):
        unit = self.launch(rid, job)
        (job / "unit").write_text(str(unit))
        return unit

    # -- 5. outcome -------------------------------------------------------------------------------------
    def is_job(self, rid):
        return self.job_dir(rid).is_dir()

    def reconcile(self, rid):
        """Settle a 'running' upgrade from its job folder. True once the run has a final state."""
        job = self.job_dir(rid)
        result_file = job / "result.json"
        if not job.is_dir():
            return False
        if result_file.is_file() and not result_file.is_symlink():
            try:
                result = json.loads(result_file.read_text())
                if type(result) is not dict or "ok" not in result:
                    raise ValueError
            except (OSError, ValueError):
                result = {"ok": False, "stopped": "upgrade_result_unreadable", "changed_anything": None,
                          "needs_owner_intervention": True}
            self._finish(rid, result)
            return True
        try:
            started = json.loads((job / "job.json").read_text()).get("started_at", 0)
        except (OSError, ValueError):
            started = 0
        unit = "stynpilot-upgrade-" + rid[:12]
        alive = self._run(["systemctl", "is-active", unit], 30)[1].strip() in ("active", "activating")
        if alive or time.time() - started < JOB_GRACE:
            return False
        self._finish(rid, {"ok": False, "stopped": "upgrade_worker_vanished_without_a_result", "changed_anything": None,
                           "needs_owner_intervention": True})
        return True

    def _finish(self, rid, result):
        state = ("needs_owner_intervention" if result.get("needs_owner_intervention")
                 else "done" if result.get("ok") else "failed")
        if state == "needs_owner_intervention":
            self.ex._attention(rid, None, str(result.get("stopped", "upgrade_needs_attention"))[:60],
                               "see the upgrade job folder; its README names the manual rollback command")
        if state == "done":
            self._keep(rid)
        self.ex.runs.finish(rid, state, result)

    # -- 6. a stale "owner must look" record -------------------------------------------------------------
    # Only a failure the installer can PROVE is over is ever released: the worker's own health check failed (not a
    # crash, not a dpkg error, not an interrupted run), and right now every check below passes on the real machine.
    RESOLVABLE = ("health_check_failed",)

    def verify_recovered(self, rid):
        """(True, checks) only if this failed upgrade left a package-consistent, healthy, unchanged-config machine."""
        checks = {}
        job = self.job_dir(rid)
        try:
            data = json.loads((job / "job.json").read_text())
            result = json.loads((job / "result.json").read_text())
            hashes, from_version = data["config_hashes"], data["from_version"]
            if type(data) is not dict or type(result) is not dict or type(hashes) is not dict:
                raise ValueError
        except (OSError, ValueError, KeyError):
            return False, {"job_record": False}
        checks["failure_kind"] = result.get("ok") is False and result.get("stopped") in self.RESOLVABLE
        checks["no_unfinished_change"] = result.get("rolled_back") is False and not job.is_symlink()
        if not (checks["failure_kind"] and checks["no_unfinished_change"]):
            return False, checks
        try:
            installed = self.installed_version()
        except UpgradeRefused:
            return False, dict(checks, installed=False)
        checks["version_not_older_than_before_the_upgrade"] = self.version_ge(installed, from_version)
        status = self._installed_field("db:Status-Status") or self._installed_field("Status")
        checks["package_state_installed"] = status.split()[-1:] == ["installed"] or status == "installed"
        audit_code, audit_out = self._run(["dpkg", *self.dpkg_extra, "--audit"], 60)
        checks["package_database_clean"] = audit_code == 0 and not audit_out.strip()
        checks["installer_service_active"] = (not data.get("restart_installer")) or self._is_active("system", data["installer_unit"])
        checks["owner_service_active"] = (not data.get("restart_owner")) or self._is_active("user", data["owner_unit"])
        same = True
        for path, digest in hashes.items():
            try:
                same = same and hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest
            except OSError:
                same = False
        checks["settings_unchanged"] = same
        doctor = data.get("doctor_command")
        if doctor:
            code = self._run(doctor, 120)[0]
            baseline = data.get("baseline_doctor_code", 0)
            checks["doctor_not_worse"] = code == 0 or (baseline != 0 and code == baseline)
        target = self._endpoint_target() if data.get("baseline_endpoint_ok") else None
        if target:
            checks["mcp_endpoint_answers"] = bool(self.endpoint_check(target))
        return all(v is True for v in checks.values()), checks

    def _keep(self, rid):
        """After a good upgrade the exact package that ran becomes the next rollback source."""
        job = self.job_dir(rid)
        try:
            data = json.loads((job / "job.json").read_text())
            new = job / "new.deb"
            target = self.ex.dir / "kept" / ("stynpilot_%s_all.deb" % data["to_version"].replace(":", "_"))
            shutil.copyfile(new, target)
            target.chmod(0o600)
            kept = sorted((self.ex.dir / "kept").glob("stynpilot_*_all.deb"), key=lambda p: p.stat().st_mtime)
            for old in kept[:-KEEP]:
                old.unlink()
        except (OSError, ValueError, KeyError):
            pass
