"""Installer-managed KVM lab guests (Dev43 re-review 3): no owner terminal, no owner-home cache, no root shell.

* Tools come from the Ubuntu archive through the ordinary catalog install (``kvm-lab``: qemu-system-x86, qemu-utils,
  ovmf, genisoimage, ubuntu-cloudimage-keyring), with its signed downloads, backup and rollback.
* The guest image is fetched by a confined unit (dynamic user, no AF_UNIX, IP egress only to
  cloud-images.ubuntu.com) and kept ROOT-owned in ``CACHE`` only after root verified the Ubuntu cloud-image
  signature over SHA256SUMS (gpgv, distribution keyring) and the image digest. It is re-hashed at every launch.
* A guest job boots a fresh copy-on-write overlay of that image under QEMU/KVM in a transient unit: dynamic user in
  the ``kvm`` group, only ``/dev/kvm`` as a device, ``PrivateNetwork=yes`` and ``-nic none``, no home folders, the
  image and two root-built read-only ISOs bound in, bounded memory, tasks and time. Inside the disposable guest the
  candidate's fixed check runs as root and must print the scenario marker on the serial line.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import tarfile
import threading
import time
from pathlib import Path

from .. import dev_lab_guest, dev_lab_policy
from ..lab_guest_fetch import BASE, FILES, IMAGE, public_ipv4
from . import apt, fetch_lifecycle

CACHE = Path("/var/lib/stynpilot-lab-guest")
HOST = "cloud-images.ubuntu.com"
TOOLS = {"emulator": "/usr/bin/qemu-system-x86_64", "image_tool": "/usr/bin/qemu-img",
         "firmware": "/usr/share/ovmf/OVMF.fd", "firmware_data": "/usr/share/qemu",
         "iso_tool": "/usr/bin/genisoimage", "verifier": "/usr/bin/gpgv",
         "keyring": "/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg"}
CATALOG_ENTRY = "kvm-lab"
MIN_DISK = 22 << 30
MIN_MEMORY = 6 << 30
GUEST_MEMORY_MIB = 3072
FETCH_TIMEOUT = 3600
_ENTRY = ("import sys;sys.pycache_prefix='/usr/lib/stynpilot/.source-only';sys.path.insert(0,'/usr/lib/stynpilot/lib');"
          "from stynpilot.lab_guest_fetch import main;raise SystemExit(main(canary=int(sys.argv[1]), addresses=sys.argv[2:]))")
EXIT = {4: "lab_guest_fetch_egress_not_restricted", 5: "lab_guest_fetch_failed"}
SCENARIO = "guest_claimed_paths"
MARKER = dev_lab_policy.SCENARIOS[SCENARIO][2]
# Dev64: the Forgejo drill runs THIS computer's installed Forgejo binary (exactly the version the owner uses; no new
# download source) inside the offline guest, as an unprivileged guest user (Forgejo refuses to run as root).
FORGEJO_SCENARIO = "guest_forgejo_drill"
RELEASE_SCENARIO = "guest_release_rollback"
PERFORMANCE_SCENARIO = "guest_job_performance"      # Dev66 (broker.lab_performance)
AUDIT_SCENARIO = "guest_audit"                      # Dev68 SMOKE: general disposable audit guest
GUEST_SCENARIOS = frozenset({SCENARIO, FORGEJO_SCENARIO, RELEASE_SCENARIO, PERFORMANCE_SCENARIO, AUDIT_SCENARIO})
AUDIT_PLAN = "audit/plan.json"
AUDIT_PLAN_MAX = 64 << 10
AUDIT_MAX_STEPS = 64
MAX_DEPENDENCIES = 160                       # packages of the guest-side dependency closure
MAX_DEPENDENCY_BYTES = 160 << 20
MAX_PACKAGE = 64 << 20
FORGEJO_BINARY = Path("/usr/local/bin/forgejo")
FORGEJO_MAX = 256 << 20
DRILL_PACKAGES = ("python3-cryptography", "python3-cffi-backend")   # installed only if the image lacks them


class GuestError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def addresses(resolve=socket.getaddrinfo):
    found = set()
    for family, _, _, _, address in resolve(HOST, 443, family=socket.AF_INET, proto=socket.IPPROTO_TCP):
        if family != socket.AF_INET:
            raise GuestError("lab_guest_host_address_not_ipv4")
        try:
            ip = public_ipv4(address[0])
        except ValueError:
            raise GuestError("lab_guest_host_address_not_public")
        found.add("%s/%d" % (ip, ip.max_prefixlen))
    if not found or len(found) > 32:
        raise GuestError("lab_guest_host_unresolved")
    return sorted(found)


def fetch_command(unit, allowed, canary):
    properties = (
        "DynamicUser=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
        "PrivateIPC=yes", "NoNewPrivileges=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
        "ProtectControlGroups=yes", "ProtectProc=invisible", "RestrictNamespaces=yes", "LockPersonality=yes",
        "RestrictAddressFamilies=AF_INET",
        "TemporaryFileSystem=/run:mode=0755,nosuid,nodev,size=8M",
        "IPAddressDeny=any", "IPAddressAllow=" + " ".join(allowed),
        "RuntimeMaxSec=%ds" % FETCH_TIMEOUT, "TimeoutStopSec=5s", "MemoryMax=512M", "MemorySwapMax=0",
        "TasksMax=32", "CPUQuota=100%", "LimitCORE=0", "LimitFSIZE=0", "KillMode=control-group",
        "InaccessiblePaths=-/var/lib/stynpilot-installer -/etc/stynpilot -%s" % CACHE,
        "Environment=HOME=/tmp LC_ALL=C.UTF-8")
    cmd = ["/usr/bin/systemd-run", "--pipe", "--wait", "--quiet", "--collect", "--service-type=exec", "--unit=" + unit]
    cmd += ["--property=" + p for p in properties]
    return cmd + ["--", "/usr/bin/python3", "-IB", "-c", _ENTRY, str(canary),
                  *(value.removesuffix("/32") for value in allowed)]


def receive(stream, folder):
    """Exactly the three fixed regular files, each within its cap; nothing else is ever written."""
    limits = dict(FILES)
    seen = set()
    try:
        with tarfile.open(fileobj=stream, mode="r|") as archive:
            for member in archive:
                if (not member.isreg() or member.name not in limits or member.name in seen
                        or not 0 < member.size <= limits[member.name]):
                    raise GuestError("lab_guest_fetch_unexpected")
                seen.add(member.name)
                source = archive.extractfile(member)
                fd = os.open(folder / member.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
                with os.fdopen(fd, "wb") as out:
                    shutil.copyfileobj(source, out, 1 << 20)
    except OSError:
        raise GuestError("lab_guest_fetch_archive_io_failed") from None
    except (tarfile.TarError, EOFError):
        raise GuestError("lab_guest_fetch_unexpected") from None
    if seen != set(limits):
        raise GuestError("lab_guest_fetch_incomplete")


def _sha256(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class GuestCache:
    """The one root-held, signature-verified guest image; one asynchronous fetch at a time."""

    def __init__(self, cache=CACHE, *, popen=subprocess.Popen, run=subprocess.run, resolve=socket.getaddrinfo,
                 authorize=fetch_lifecycle.authorize_network,
                 verify=dev_lab_guest.verify_base_image, statvfs=os.statvfs, tools=TOOLS):
        self.cache, self.popen, self.run, self.resolve = Path(cache), popen, run, resolve
        self.verify, self.statvfs, self.tools = verify, statvfs, tools
        self.authorize = authorize
        self.lock = threading.Lock()
        self.job = None
        self.held = False

    # -- what is there ---------------------------------------------------------------------------------
    def record(self):
        try:
            data = json.loads((self.cache / "current" / "cache.json").read_text())
        except (OSError, ValueError):
            return None
        return data if type(data) is dict and type(data.get("sha256")) is str else None

    def image(self):
        """The image path after re-hashing it against the record (root-owned, not writable by others)."""
        record = self.record()
        base = self.cache / "current"
        path = base / IMAGE
        try:
            for p in (self.cache, base, path):
                st = os.lstat(p)
                if st.st_uid != 0 or st.st_mode & 0o022 or os.path.islink(p):
                    raise GuestError("lab_guest_cache_unsafe")
        except OSError:
            raise GuestError("lab_guest_image_missing") from None
        if record is None or _sha256(path) != record["sha256"]:
            raise GuestError("lab_guest_image_changed")
        return path

    def status(self):
        tools = {name: os.path.exists(path) for name, path in self.tools.items()}
        record = self.record()
        try:
            info = self.statvfs(self.cache.parent)
            free = info.f_bavail * info.f_frsize
        except OSError:
            free = None
        memory = dev_lab_policy._available_memory()
        checks = {"tools_installed": all(tools.values()), "image_verified": record is not None,
                  "kvm_access": dev_lab_policy._kvm(), "disk_headroom": type(free) is int and free >= MIN_DISK,
                  "memory_headroom": type(memory) is int and memory >= MIN_MEMORY}
        job = dict(self.job) if self.job else None
        return {"checks": checks, "tools": tools, "launch_ready": all(checks.values()), "scenario": SCENARIO,
                "image": {k: record[k] for k in ("sha256", "size", "verified_at")} if record else None,
                "fetch": job, "held": self.held,
                "next": (None if all(checks.values()) else
                         "open the software review for catalog entry %r" % CATALOG_ENTRY if not checks["tools_installed"]
                         else "run dev-lab.guest-prepare" if not checks["image_verified"] else "free memory or disk")}

    # -- fetching --------------------------------------------------------------------------------------
    def start(self):
        with self.lock:
            if self.job and self.job["state"] == "running":
                return dict(self.job)
            if not all(os.path.exists(self.tools[k]) for k in ("verifier", "keyring")):
                raise GuestError("lab_guest_tools_missing_install_" + CATALOG_ENTRY)
            info = self.statvfs(self.cache.parent)
            if info.f_bavail * info.f_frsize < MIN_DISK:
                raise GuestError("lab_guest_disk_headroom")
            self.cache.mkdir(mode=0o755, exist_ok=True)
            os.chmod(self.cache, 0o755)
            job_id = secrets.token_hex(8)
            try:
                reservation = fetch_lifecycle.reserve(self.cache, "stynpilot-lab-guest-fetch-" + job_id, self.run)
            except OSError:
                self.held = True
                raise GuestError("lab_guest_fetch_held_unit_not_proven_stopped") from None
            self.held = False
            self.job = {"id": job_id, "state": "running", "started": time.time(), "error": None}
            job = self.job
        threading.Thread(target=self._fetch, args=(job, reservation), daemon=True, name="stynpilot-lab-guest-fetch").start()
        return dict(job)

    def _fetch(self, job, reservation):
        unit = "stynpilot-lab-guest-fetch-" + job["id"]
        scratch = self.cache / (".tmp-" + job["id"])
        state, error, proc, canary = "failed", None, None, None
        try:
            scratch.mkdir(mode=0o700)
            canary = fetch_lifecycle.loopback_canary()
            allowed = addresses(self.resolve)
            proc = self.popen(fetch_command(unit, allowed, canary.getsockname()[1]), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, pass_fds=(reservation.fd,))
            if not self.authorize(proc, unit, allowed, self.run):
                raise GuestError("lab_guest_fetch_egress_not_restricted")
            proc.stdin.close()
            fetch_lifecycle.extract_and_check(
                proc, scratch, extract=receive, refusal=GuestError, exit_codes=EXIT,
                archive_invalid="lab_guest_fetch_unexpected", worker_failed="lab_guest_fetch_failed",
                worker_timeout="lab_guest_fetch_timed_out",
            )
            if not fetch_lifecycle.settle(proc, unit, self.run):
                raise GuestError("lab_guest_fetch_unit_not_proven_stopped")
            proc = None
            try:
                self.verify(scratch / IMAGE)                   # gpgv over SHA256SUMS, then the image digest
            except (OSError, ValueError, subprocess.SubprocessError):
                raise GuestError("lab_guest_image_signature_or_digest_invalid") from None
            digest = _sha256(scratch / IMAGE)
            record = {"sha256": digest, "size": (scratch / IMAGE).stat().st_size, "verified_at": int(time.time()),
                      "source": BASE + IMAGE}
            (scratch / "cache.json").write_text(json.dumps(record, sort_keys=True))
            for p in scratch.iterdir():
                os.chmod(p, 0o644)
            os.chmod(scratch, 0o755)
            current, old = self.cache / "current", self.cache / ".old"
            shutil.rmtree(old, ignore_errors=True)
            if current.exists():
                os.rename(current, old)
            os.rename(scratch, current)                       # atomic publication
            shutil.rmtree(old, ignore_errors=True)
            fetch_lifecycle.release(reservation)
            reservation = None
            state = "done"
        except GuestError as failure:
            error = failure.code
        except (OSError, subprocess.SubprocessError):
            error = "lab_guest_fetch_failed"
        finally:
            if canary is not None:
                canary.close()
            if reservation is not None:
                if fetch_lifecycle.settle(proc, unit, self.run):
                    fetch_lifecycle.release(reservation)
                else:
                    reservation.abandon()
                    self.held = True
                    error = "lab_guest_fetch_unit_not_proven_stopped"
                    state = "failed"
            shutil.rmtree(scratch, ignore_errors=True)
            with self.lock:
                job.update(state=state, error=error, ended=time.time())


# ---------------------------------------------------------------------------------------------- guest jobs
SEED_USER_DATA = """#cloud-config
bootcmd:
  - [systemctl, stop, --no-block, systemd-networkd-wait-online.service]
runcmd:
  - |
    set -u
    trap 'systemctl poweroff --no-block' EXIT
    test "$(cat /sys/class/dmi/id/product_name)" = STYNPILOT-DISPOSABLE || exit 1
    test "$(ls /sys/class/net)" = lo || exit 1
    systemctl mask --runtime --now serial-getty@ttyS0.service || exit 1
    mkdir -p /mnt/stynpilot-lab /root/candidate
    mount -o ro,nosuid,nodev,noexec /dev/sr1 /mnt/stynpilot-lab || exit 1
    cd /mnt/stynpilot-lab
    test "$(cat commit)" = {commit} || exit 1
    test "$(sed -n '1p' sha256sums)" = '{digest}  source.tar' || exit 1
    test "$(sed -n '2p' sha256sums)" = '{acl_digest}  acl.deb' || exit 1
    test "$(wc -l < sha256sums)" -eq 2 || exit 1
    sha256sum --strict -c sha256sums >/dev/ttyS0 || exit 1
    /usr/bin/dpkg --install ./acl.deb >/dev/ttyS0 2>&1 || exit 1
    echo "STYNPILOT_GUEST_CANDIDATE {commit}" >/dev/ttyS0
    tar -C /root/candidate -xf source.tar || exit 1
    for tool in setfacl systemd-run python3; do
      command -v "$tool" >/dev/null || {{ echo "STYNPILOT_GUEST_MISSING $tool" >/dev/ttyS0; exit 1; }}
    done
    check_status=0
    /usr/bin/python3 -I /root/candidate/tools/dev/claimed_paths_check.py /root/candidate/src >/root/stynpilot-guest-check.log 2>&1 || check_status=$?
    cat /root/stynpilot-guest-check.log >/dev/ttyS0 || exit 1
    exit "$check_status"
"""


FORGEJO_USER_DATA = """#cloud-config
bootcmd:
  - [systemctl, stop, --no-block, systemd-networkd-wait-online.service]
runcmd:
  - |
    set -u
    trap 'systemctl poweroff --no-block' EXIT
    test "$(cat /sys/class/dmi/id/product_name)" = STYNPILOT-DISPOSABLE || exit 1
    test "$(ls /sys/class/net)" = lo || exit 1
    systemctl mask --runtime --now serial-getty@ttyS0.service || exit 1
    mkdir -p /mnt/stynpilot-lab /srv/drill/candidate
    mount -o ro,nosuid,nodev,noexec /dev/sr1 /mnt/stynpilot-lab || exit 1
    cd /mnt/stynpilot-lab
    test "$(cat commit)" = {commit} || exit 1
    test "$(sed -n '1p' sha256sums)" = '{digest}  source.tar' || exit 1
    test "$(sed -n '2p' sha256sums)" = '{forgejo_digest}  forgejo' || exit 1
    sha256sum --strict -c sha256sums >/dev/ttyS0 || exit 1
    echo "STYNPILOT_GUEST_CANDIDATE {commit} FORGEJO {forgejo_digest}" >/dev/ttyS0
    python3 -c 'import cryptography' 2>/dev/null || /usr/bin/dpkg --install ./*.deb >/dev/ttyS0 2>&1 || exit 1
    for tool in git runuser python3; do
      command -v "$tool" >/dev/null || {{ echo "STYNPILOT_GUEST_MISSING $tool" >/dev/ttyS0; exit 1; }}
    done
    useradd --system --create-home --home-dir /srv/drill/home drill || exit 1
    install -o root -g root -m 0755 forgejo /usr/local/bin/forgejo || exit 1
    tar -C /srv/drill/candidate -xf source.tar || exit 1
    chown -R drill: /srv/drill/candidate || exit 1
    check_status=0
    runuser -u drill -- env -i HOME=/srv/drill/home USER=drill PATH=/usr/bin:/bin LC_ALL=C.UTF-8 \\
      STYNPILOT_FORGEJO_DRILL=1 STYNPILOT_FORGEJO_DRILL_CYCLE={cycle} FORGEJO_BIN=/usr/local/bin/forgejo \\
      PYTHONPATH=/srv/drill/candidate/src \\
      python3 /srv/drill/candidate/tests/test_dev64_forgejo_drill.py -v \\
      >/root/stynpilot-guest-check.log 2>&1 || check_status=$?
    cat /root/stynpilot-guest-check.log >/dev/ttyS0 || exit 1
    grep -q '^Ran 4 tests' /root/stynpilot-guest-check.log || check_status=1
    grep -q 'skipped' /root/stynpilot-guest-check.log && check_status=1
    test "$check_status" -eq 0 && echo "{marker}" >/dev/ttyS0
    exit "$check_status"
"""
DRILL_CYCLE_SECONDS = 150        # Forgejo's mirror cron is set to every minute in the guest: two full cycles + slack


def forgejo_binary(path=FORGEJO_BINARY):
    """The installed Forgejo binary, only if root-owned, not writable by others, a regular file of sane size."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise GuestError("lab_guest_forgejo_binary_unavailable") from None
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022
                or not 0 < st.st_size <= FORGEJO_MAX):
            raise GuestError("lab_guest_forgejo_binary_unavailable")
        with os.fdopen(os.dup(fd), "rb") as stream:
            data = stream.read(FORGEJO_MAX + 1)
    finally:
        os.close(fd)
    if len(data) != st.st_size:
        raise GuestError("lab_guest_forgejo_binary_unavailable")
    return data


def _write_isos(work, folder, iso_tool, run):
    for volume, name in (("cidata", "seed"), ("SPARTIFACT", "payload")):
        run([iso_tool, "-quiet", "-output", str(folder / (name + ".iso")), "-volid", volume, "-joliet", "-rock",
             str(work / name)], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=60, check=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.chmod(folder / (name + ".iso"), 0o644)
    shutil.rmtree(work)
    return folder / "seed.iso", folder / "payload.iso"


def _forgejo_media(source, commit, digest, folder, *, iso_tool, run, fetch_archive, cache_dir, read_forgejo):
    dev_lab_policy.scenario_request(commit, FORGEJO_SCENARIO)
    if type(digest) is not str or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise GuestError("lab_source_digest_required")
    if hashlib.sha256(source).hexdigest() != digest:
        raise GuestError("lab_source_digest_mismatch")
    forgejo = read_forgejo()
    forgejo_digest = hashlib.sha256(forgejo).hexdigest()
    work = folder / "media"
    shutil.rmtree(work, ignore_errors=True)
    (work / "seed").mkdir(parents=True, mode=0o700)
    (work / "payload").mkdir(mode=0o700)
    sums = ["%s  source.tar" % digest, "%s  forgejo" % forgejo_digest]
    try:
        prereq = work / "downloads"
        prereq.mkdir(mode=0o700)
        options = {} if cache_dir is None else {"cache_dir": cache_dir}
        for name in DRILL_PACKAGES:
            data = fetch_archive(name, prereq, max_bytes=8 << 20, **options)
            (work / "payload" / (name + ".deb")).write_bytes(data)
            sums.append("%s  %s.deb" % (hashlib.sha256(data).hexdigest(), name))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise GuestError("lab_guest_drill_prerequisites_unverified") from None
    (work / "payload" / "source.tar").write_bytes(source)
    (work / "payload" / "forgejo").write_bytes(forgejo)
    (work / "payload" / "sha256sums").write_text("\n".join(sums) + "\n")
    (work / "payload" / "commit").write_text(commit + "\n")
    (work / "seed" / "meta-data").write_text("instance-id: stynpilot-%s\nlocal-hostname: stynpilot-guest\n" % commit[:12])
    (work / "seed" / "user-data").write_text(FORGEJO_USER_DATA.format(
        commit=commit, digest=digest, forgejo_digest=forgejo_digest, cycle=DRILL_CYCLE_SECONDS,
        marker=dev_lab_policy.SCENARIOS[FORGEJO_SCENARIO][2]))
    return _write_isos(work, folder, iso_tool, run)


RELEASE_USER_DATA = """#cloud-config
bootcmd:
  - [systemctl, stop, --no-block, systemd-networkd-wait-online.service]
runcmd:
  - |
    set -u
    trap 'systemctl poweroff --no-block' EXIT
    test "$(cat /sys/class/dmi/id/product_name)" = STYNPILOT-DISPOSABLE || exit 1
    test "$(ls /sys/class/net)" = lo || exit 1
    systemctl mask --runtime --now serial-getty@ttyS0.service || exit 1
    mkdir -p /mnt/stynpilot-lab /srv/drill/candidate /srv/drill/media
    mount -o ro,nosuid,nodev,noexec /dev/sr1 /mnt/stynpilot-lab || exit 1
    cd /mnt/stynpilot-lab
    test "$(cat commit)" = {commit} || exit 1
    test "$(sed -n '1p' sha256sums)" = '{digest}  source.tar' || exit 1
    test "$(sed -n '2p' sha256sums)" = '{forgejo_digest}  forgejo' || exit 1
    test "$(sed -n '3p' sha256sums)" = '{package_digest}  stynpilot.deb' || exit 1
    sha256sum --strict -c sha256sums >/dev/ttyS0 || exit 1
    echo "STYNPILOT_GUEST_CANDIDATE {commit} PACKAGE {version} FORGEJO {forgejo_digest}" >/dev/ttyS0
    cp -r deps stynpilot.deb /srv/drill/media/ || exit 1
    # A local, file-only package source made of the verified archives (each listed above in sha256sums, each checked
    # on the host against the signed Ubuntu index). Nothing else is used: no network sources, no other lists.
    echo "deb [trusted=yes] file:/srv/drill/media/deps ./" >/srv/drill/media/lab.list
    LAB="-o Dir::Etc::sourcelist=/srv/drill/media/lab.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0"
    apt-get $LAB -q update >/dev/ttyS0 2>&1 || exit 1
    apt-get $LAB -q -y --no-install-recommends -o Dpkg::Options::=--force-confold install $(cat deps/roots) \\
      >/dev/ttyS0 2>&1 || {{ echo "STYNPILOT_GUEST_DEPENDENCIES_UNSATISFIED" >/dev/ttyS0; exit 1; }}
    for tool in git runuser python3 dpkg-deb systemd-run; do
      command -v "$tool" >/dev/null || {{ echo "STYNPILOT_GUEST_MISSING $tool" >/dev/ttyS0; exit 1; }}
    done
    useradd --system --create-home --home-dir /srv/drill/home drill || exit 1
    useradd --create-home --uid 1500 --shell /bin/bash labowner || exit 1
    install -o root -g root -m 0755 forgejo /usr/local/bin/forgejo || exit 1
    tar -C /srv/drill/candidate -xf source.tar || exit 1
    check_status=0
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 \\
      python3 -I /srv/drill/candidate/tools/dev/release_rollback_drill.py --deb /srv/drill/media/stynpilot.deb \\
      --forgejo /usr/local/bin/forgejo --forgejo-user drill --owner labowner --work /srv/drill/work \\
      >/root/stynpilot-guest-check.log 2>&1 || check_status=$?
    cat /root/stynpilot-guest-check.log >/dev/ttyS0 || exit 1
    test "$check_status" -eq 0 && grep -q '^{marker}$' /root/stynpilot-guest-check.log || check_status=1
    exit "$check_status"
"""


def _first_alternatives(depends):
    names = []
    for group in depends.split(","):
        first = group.split("|")[0].strip().split(" ")[0].split(":")[0]
        if first:
            names.append(first)
    return names


def dependency_closure(roots, run=apt.real_run):
    """Every package the guest may need for ``roots`` (Depends/Pre-Depends, recursively, from the signed indexes),
    minus Essential and required/important packages that every Ubuntu image already has. Bounded."""
    roots = sorted(set(roots))
    if not roots or not all(apt._PKG.fullmatch(n) for n in roots):
        raise GuestError("lab_guest_package_invalid")
    code, out = run(["apt-cache", "depends", "--recurse", "--no-recommends", "--no-suggests", "--no-conflicts",
                     "--no-breaks", "--no-replaces", "--no-enhances", "--", *roots])
    if code != 0:
        raise GuestError("lab_guest_package_dependencies_unresolved")
    names = []
    for line in out.splitlines():
        if not line or line[0] in " \t<":
            continue
        name = line.strip().split(":")[0]
        if apt._PKG.fullmatch(name) and name not in names:
            names.append(name)
    info = apt.package_info(names, run) if names else {}
    if not info:
        raise GuestError("lab_guest_package_dependencies_unresolved")
    # A root that is only a virtual name (provided by another package) has no stanza of its own; whatever the guest
    # still lacks after this is reported by the guest's own offline apt run (STYNPILOT_GUEST_DEPENDENCIES_UNSATISFIED).
    keep = sorted(n for n in names if n in info and not info[n]["essential"]
                  and info[n]["priority"] not in ("required", "important"))
    if len(keep) > MAX_DEPENDENCIES:
        raise GuestError("lab_guest_package_dependencies_too_large")
    return keep


def _package_facts(data, run, folder):
    """(Version, Depends) of the verified package, read with dpkg-deb from a private copy."""
    if not 0 < len(data) <= MAX_PACKAGE:
        raise GuestError("lab_guest_package_invalid")
    path = folder / "candidate.deb"
    path.write_bytes(data)
    try:
        facts = []
        for field in ("Package", "Version", "Depends"):
            done = run(["/usr/bin/dpkg-deb", "-f", str(path), field], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                       timeout=60, check=True, capture_output=True, text=True)
            facts.append(done.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        raise GuestError("lab_guest_package_invalid") from None
    finally:
        path.unlink()
    if facts[0] != "stynpilot" or not apt._VER.fullmatch(facts[1]):
        raise GuestError("lab_guest_package_invalid")
    return facts[1], facts[2]


def _release_media(source, commit, digest, folder, *, package, iso_tool, run, fetch_archive, cache_dir, read_forgejo,
                   closure):
    dev_lab_policy.scenario_request(commit, RELEASE_SCENARIO)
    if type(digest) is not str or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise GuestError("lab_source_digest_required")
    if hashlib.sha256(source).hexdigest() != digest:
        raise GuestError("lab_source_digest_mismatch")
    if type(package) is not tuple or len(package) != 2 or type(package[1]) is not bytes:
        raise GuestError("lab_guest_package_invalid")
    built_version, data = package
    work = folder / "media"
    shutil.rmtree(work, ignore_errors=True)
    (work / "seed").mkdir(parents=True, mode=0o700)
    (work / "payload" / "deps").mkdir(parents=True, mode=0o700)
    version, depends = _package_facts(data, run, work)
    if version != built_version.replace(".dev", "~dev") and version != built_version:
        raise GuestError("lab_guest_package_invalid")
    forgejo = read_forgejo()
    package_digest, forgejo_digest = hashlib.sha256(data).hexdigest(), hashlib.sha256(forgejo).hexdigest()
    sums = ["%s  source.tar" % digest, "%s  forgejo" % forgejo_digest, "%s  stynpilot.deb" % package_digest]
    roots = _first_alternatives(depends)
    total, index = 0, []
    try:
        prereq = work / "downloads"
        prereq.mkdir(mode=0o700)
        options = {} if cache_dir is None else {"cache_dir": cache_dir}
        for name in closure(roots):
            blob = fetch_archive(name, prereq, max_bytes=32 << 20, **options)
            total += len(blob)
            if total > MAX_DEPENDENCY_BYTES:
                raise GuestError("lab_guest_package_dependencies_too_large")
            path = work / "payload" / "deps" / (name + ".deb")
            path.write_bytes(blob)
            blob_digest = hashlib.sha256(blob).hexdigest()
            sums.append("%s  deps/%s.deb" % (blob_digest, name))
            control = run(["/usr/bin/dpkg-deb", "-f", str(path)], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                          timeout=60, check=True, capture_output=True, text=True).stdout.strip()
            if not control.startswith("Package: ") or "\n\n" in control:
                raise GuestError("lab_guest_drill_prerequisites_unverified")
            index.append("%s\nFilename: ./%s.deb\nSize: %d\nSHA256: %s\n" % (control, name, len(blob), blob_digest))
    except GuestError:
        raise
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise GuestError("lab_guest_drill_prerequisites_unverified") from None
    shutil.rmtree(prereq, ignore_errors=True)
    (work / "payload" / "deps" / "Packages").write_text("\n".join(index))
    (work / "payload" / "deps" / "roots").write_text(" ".join(roots) + "\n")
    sums.append("%s  deps/Packages" % hashlib.sha256((work / "payload" / "deps" / "Packages").read_bytes()).hexdigest())
    sums.append("%s  deps/roots" % hashlib.sha256((work / "payload" / "deps" / "roots").read_bytes()).hexdigest())
    (work / "payload" / "source.tar").write_bytes(source)
    (work / "payload" / "forgejo").write_bytes(forgejo)
    (work / "payload" / "stynpilot.deb").write_bytes(data)
    (work / "payload" / "sha256sums").write_text("\n".join(sums) + "\n")
    (work / "payload" / "commit").write_text(commit + "\n")
    (work / "seed" / "meta-data").write_text("instance-id: stynpilot-%s\nlocal-hostname: stynpilot-guest\n" % commit[:12])
    (work / "seed" / "user-data").write_text(RELEASE_USER_DATA.format(
        commit=commit, digest=digest, forgejo_digest=forgejo_digest, package_digest=package_digest, version=version,
        marker=dev_lab_policy.SCENARIOS[RELEASE_SCENARIO][2]))
    return _write_isos(work, folder, iso_tool, run)


AUDIT_USER_DATA = """#cloud-config
bootcmd:
  - [systemctl, stop, --no-block, systemd-networkd-wait-online.service]
runcmd:
  - |
    set -u
    trap 'systemctl poweroff --no-block' EXIT
    test "$(cat /sys/class/dmi/id/product_name)" = STYNPILOT-DISPOSABLE || exit 1
    test "$(ls /sys/class/net)" = lo || exit 1
    systemctl mask --runtime --now serial-getty@ttyS0.service || exit 1
    mkdir -p /mnt/stynpilot-lab /srv/audit/candidate /srv/audit/media
    mount -o ro,nosuid,nodev,noexec /dev/sr1 /mnt/stynpilot-lab || exit 1
    cd /mnt/stynpilot-lab
    test "$(cat commit)" = {commit} || exit 1
    test "$(sed -n '1p' sha256sums)" = '{digest}  source.tar' || exit 1
    sha256sum --strict -c sha256sums >/dev/ttyS0 || exit 1
    echo "STYNPILOT_GUEST_CANDIDATE {commit} AUDIT" >/dev/ttyS0
    echo "STYNPILOT_AUDIT_GUEST vcpus=$(nproc) memory_kb=$(awk '/MemTotal/{{print $2}}' /proc/meminfo) root_kb=$(df -k / | awk 'NR==2{{print $2}}')" >/dev/ttyS0
    if test -s deps/roots; then
      cp -r deps /srv/audit/media/ || exit 1
      echo "deb [trusted=yes] file:/srv/audit/media/deps ./" >/srv/audit/media/lab.list
      LAB="-o Dir::Etc::sourcelist=/srv/audit/media/lab.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0"
      apt-get $LAB -q update >/dev/ttyS0 2>&1 || exit 1
      apt-get $LAB -q -y --no-install-recommends -o Dpkg::Options::=--force-confold install $(cat deps/roots) \\
        >/dev/ttyS0 2>&1 || {{ echo "STYNPILOT_GUEST_DEPENDENCIES_UNSATISFIED" >/dev/ttyS0; exit 1; }}
    fi
    tar -C /srv/audit/candidate -xf source.tar || exit 1
    check_status=0
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 HOME=/root \\
      python3 -I /srv/audit/candidate/tools/dev/audit_guest.py /srv/audit/candidate/audit/plan.json \\
      >/root/stynpilot-guest-check.log 2>&1 || check_status=$?
    cat /root/stynpilot-guest-check.log >/dev/ttyS0 || exit 1
    test "$check_status" -eq 0 && grep -q '^{marker}$' /root/stynpilot-guest-check.log || check_status=1
    exit "$check_status"
"""
_AUDIT_STEP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._:-]{0,63}\Z")


def audit_plan(source):
    """Dev68 SMOKE: the candidate's typed audit plan, read from the verified source archive and validated here before
    anything is staged. {"name"?, "packages"?: [Ubuntu package names], "steps": [{"name", "run", "timeout"?,
    "expect"?: "pass"|"fail"}]}. Steps run only inside the disposable guest (tools/dev/audit_guest.py)."""
    import io
    try:
        with tarfile.open(fileobj=io.BytesIO(source), mode="r:") as archive:
            member = archive.getmember(AUDIT_PLAN)
            if not member.isreg() or not 0 < member.size <= AUDIT_PLAN_MAX:
                raise GuestError("lab_audit_plan_invalid")
            raw = archive.extractfile(member).read(AUDIT_PLAN_MAX + 1)
    except KeyError:
        raise GuestError("lab_audit_plan_missing") from None
    except (tarfile.TarError, OSError, EOFError):
        raise GuestError("lab_audit_plan_invalid") from None
    try:
        plan = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise GuestError("lab_audit_plan_invalid") from None
    packages, steps = (plan.get("packages", []), plan.get("steps")) if type(plan) is dict else (None, None)
    if (type(plan) is not dict or set(plan) - {"name", "packages", "steps"} or type(packages) is not list
            or ("name" in plan and (type(plan["name"]) is not str or not _AUDIT_STEP_NAME.fullmatch(plan["name"])))
            or len(packages) > 64 or not all(type(p) is str and apt._PKG.fullmatch(p) for p in packages)
            or type(steps) is not list or not 1 <= len(steps) <= AUDIT_MAX_STEPS):
        raise GuestError("lab_audit_plan_invalid")
    for step in steps:
        if (type(step) is not dict or set(step) - {"name", "run", "timeout", "expect"}
                or type(step.get("name")) is not str or not _AUDIT_STEP_NAME.fullmatch(step["name"])
                or type(step.get("run")) is not str or not 0 < len(step["run"]) <= 4000
                or ("timeout" in step and (type(step["timeout"]) is not int or not 1 <= step["timeout"] <= 3600))
                or step.get("expect", "pass") not in ("pass", "fail")):
            raise GuestError("lab_audit_plan_invalid")
    return plan


def _audit_media(source, commit, digest, folder, *, iso_tool, run, fetch_archive, cache_dir, closure):
    dev_lab_policy.scenario_request(commit, AUDIT_SCENARIO)
    if type(digest) is not str or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise GuestError("lab_source_digest_required")
    if hashlib.sha256(source).hexdigest() != digest:
        raise GuestError("lab_source_digest_mismatch")
    plan = audit_plan(source)
    work = folder / "media"
    shutil.rmtree(work, ignore_errors=True)
    (work / "seed").mkdir(parents=True, mode=0o700)
    (work / "payload" / "deps").mkdir(parents=True, mode=0o700)
    sums, roots = ["%s  source.tar" % digest], sorted(set(plan.get("packages", [])))
    total, index = 0, []
    if roots:
        try:
            prereq = work / "downloads"
            prereq.mkdir(mode=0o700)
            options = {} if cache_dir is None else {"cache_dir": cache_dir}
            for name in closure(roots):
                blob = fetch_archive(name, prereq, max_bytes=32 << 20, **options)
                total += len(blob)
                if total > MAX_DEPENDENCY_BYTES:
                    raise GuestError("lab_guest_package_dependencies_too_large")
                path = work / "payload" / "deps" / (name + ".deb")
                path.write_bytes(blob)
                blob_digest = hashlib.sha256(blob).hexdigest()
                sums.append("%s  deps/%s.deb" % (blob_digest, name))
                control = run(["/usr/bin/dpkg-deb", "-f", str(path)], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                              timeout=60, check=True, capture_output=True, text=True).stdout.strip()
                if not control.startswith("Package: ") or "\n\n" in control:
                    raise GuestError("lab_guest_drill_prerequisites_unverified")
                index.append("%s\nFilename: ./%s.deb\nSize: %d\nSHA256: %s\n" % (control, name, len(blob), blob_digest))
        except GuestError:
            raise
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            raise GuestError("lab_guest_drill_prerequisites_unverified") from None
        shutil.rmtree(prereq, ignore_errors=True)
    deps = work / "payload" / "deps"
    (deps / "Packages").write_text("\n".join(index))
    (deps / "roots").write_text((" ".join(roots) + "\n") if roots else "")
    for name in ("Packages", "roots"):
        sums.append("%s  deps/%s" % (hashlib.sha256((deps / name).read_bytes()).hexdigest(), name))
    (work / "payload" / "source.tar").write_bytes(source)
    (work / "payload" / "sha256sums").write_text("\n".join(sums) + "\n")
    (work / "payload" / "commit").write_text(commit + "\n")
    (work / "seed" / "meta-data").write_text("instance-id: stynpilot-%s\nlocal-hostname: stynpilot-guest\n" % commit[:12])
    (work / "seed" / "user-data").write_text(AUDIT_USER_DATA.format(
        commit=commit, digest=digest, marker=dev_lab_policy.SCENARIOS[AUDIT_SCENARIO][2]))
    return _write_isos(work, folder, iso_tool, run)


def media(source, commit, digest, folder, *, iso_tool=TOOLS["iso_tool"], run=subprocess.run,
          fetch_archive=apt.fetch_verified_archive, cache_dir=None, scenario=SCENARIO, read_forgejo=forgejo_binary,
          package=None, closure=dependency_closure):
    """Root builds the two read-only ISOs from fixed text and the already digest-verified source archive."""
    if scenario == RELEASE_SCENARIO:
        return _release_media(source, commit, digest, folder, package=package, iso_tool=iso_tool, run=run,
                              fetch_archive=fetch_archive, cache_dir=cache_dir, read_forgejo=read_forgejo,
                              closure=closure)
    if scenario == AUDIT_SCENARIO:
        return _audit_media(source, commit, digest, folder, iso_tool=iso_tool, run=run, fetch_archive=fetch_archive,
                            cache_dir=cache_dir, closure=closure)
    if scenario == PERFORMANCE_SCENARIO:
        from . import lab_performance
        return lab_performance.media(source, commit, digest, folder, iso_tool=iso_tool, run=run,
                                     fetch_archive=fetch_archive, cache_dir=cache_dir)
    if scenario == FORGEJO_SCENARIO:
        return _forgejo_media(source, commit, digest, folder, iso_tool=iso_tool, run=run, fetch_archive=fetch_archive,
                              cache_dir=cache_dir, read_forgejo=read_forgejo)
    dev_lab_policy.scenario_request(commit, SCENARIO)
    if type(digest) is not str or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise GuestError("lab_source_digest_required")
    if hashlib.sha256(source).hexdigest() != digest:
        raise GuestError("lab_source_digest_mismatch")
    work = folder / "media"
    shutil.rmtree(work, ignore_errors=True)
    (work / "seed").mkdir(parents=True, mode=0o700)
    (work / "payload").mkdir(mode=0o700)
    try:
        prereq = work / "downloads"
        prereq.mkdir(mode=0o700)
        options = {} if cache_dir is None else {"cache_dir": cache_dir}
        acl = fetch_archive("acl", prereq, max_bytes=1 << 20, **options)
    except subprocess.TimeoutExpired:
        raise GuestError("lab_guest_acl_download_timeout") from None
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise GuestError("lab_guest_acl_archive_unverified") from None
    (work / "payload" / "source.tar").write_bytes(source)
    (work / "payload" / "acl.deb").write_bytes(acl)
    acl_digest = hashlib.sha256(acl).hexdigest()
    (work / "payload" / "sha256sums").write_text("%s  source.tar\n%s  acl.deb\n" % (digest, acl_digest))
    (work / "payload" / "commit").write_text(commit + "\n")
    (work / "seed" / "meta-data").write_text("instance-id: stynpilot-%s\nlocal-hostname: stynpilot-guest\n" % commit[:12])
    (work / "seed" / "user-data").write_text(SEED_USER_DATA.format(commit=commit, digest=digest, acl_digest=acl_digest))
    for volume, name in (("cidata", "seed"), ("SPARTIFACT", "payload")):
        run([iso_tool, "-quiet", "-output", str(folder / (name + ".iso")), "-volid", volume, "-joliet", "-rock",
             str(work / name)], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=60, check=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.chmod(folder / (name + ".iso"), 0o644)
    shutil.rmtree(work)
    return folder / "seed.iso", folder / "payload.iso"


_GUEST_WORKER = ("import sys;sys.pycache_prefix='/usr/lib/stynpilot/.source-only';"
                 "sys.path.insert(0,'/usr/lib/stynpilot/lib');"
                 "from stynpilot.dev_lab_guest_run import main;raise SystemExit(main(*sys.argv[1:]))")


# Dev67: scenarios whose in-guest workload needs production-sized reserves get a guest sized from runtime policy and the
# measured host (resource_plan.lab_guest_profile); every other scenario keeps the base guest exactly as before.
# Dev68: the claimed-paths confinement qualification is sized too. Its in-guest check admits real confined probes
# through the guest's own resource ledger, which keeps a CPU reserve: a 2-vCPU guest has a CPU budget of zero and
# refuses every probe (host_cpu_budget_full) - a sizing refusal, never evidence about confinement.
SIZED_SCENARIOS = frozenset({PERFORMANCE_SCENARIO, SCENARIO, AUDIT_SCENARIO})
# The least each sized scenario's workload needs (vCPUs, MiB). The policy size shrinks to the host's current headroom
# but never below this; below it the start is refused precisely (resource_plan.GuestTooSmall).
SCENARIO_MINIMUMS = {PERFORMANCE_SCENARIO: (4, 4096), SCENARIO: (4, 4096), AUDIT_SCENARIO: (2, 3072)}
BASE_PROFILE = {"memory_mb": GUEST_MEMORY_MIB, "vcpus": 2}
DISK_GB = 16                                   # the base overlay size (unchanged for every unsized guest)


def _profile(row):
    profile = row.get("guest_profile") if isinstance(row, dict) else None
    if not isinstance(profile, dict):
        return dict(BASE_PROFILE)
    memory, vcpus = profile.get("memory_mb"), profile.get("vcpus")
    if type(memory) is not int or type(vcpus) is not int or not 2048 <= memory <= 65536 or memory % 256 \
            or not 1 <= vcpus <= 64 or set(profile) - {"memory_mb", "vcpus", "disk_gb"}:
        raise GuestError("lab_guest_profile_invalid")
    out = {"memory_mb": memory, "vcpus": vcpus}
    if "disk_gb" in profile:
        disk = profile["disk_gb"]
        if type(disk) is not int or not 8 <= disk <= 1024:
            raise GuestError("lab_guest_profile_invalid")
        if disk != DISK_GB:
            out["disk_gb"] = disk
    return out


def with_weights(properties, row):
    """Dev67: the run's recorded low CPU/IO priority (1..100, systemd normal is 100); a run without one is unchanged."""
    weights = row.get("weights") if isinstance(row, dict) else None
    if weights is None:
        return properties
    if (type(weights) is not dict or set(weights) != {"cpu", "io"}
            or any(type(v) is not int or not 1 <= v <= 100 for v in weights.values())):
        raise GuestError("lab_job_record_invalid")
    return {**properties, "CPUWeight": str(weights["cpu"]), "IOWeight": str(weights["io"])}


def guest_properties(unit, folder, image, seconds, profile=None):
    """The transient unit that runs QEMU for one guest job."""
    state = unit.removesuffix(".service")
    profile = profile or BASE_PROFILE
    return {
        "Slice": "system.slice", "DynamicUser": "yes", "SupplementaryGroups": "kvm",
        "ExitType": "cgroup", "KillMode": "control-group", "SendSIGKILL": "yes", "Delegate": "no",
        "TimeoutStartSec": "20s", "TimeoutStopSec": "10s", "RuntimeMaxSec": str(seconds),
        "CPUQuota": "%d%%" % (100 * profile["vcpus"]), "MemoryMax": "%dM" % (profile["memory_mb"] + 1024),
        "MemorySwapMax": "0", "TasksMax": "64",
        "ProtectHome": "yes", "ProtectSystem": "strict", "ProtectControlGroups": "yes", "ProtectKernelModules": "yes",
        "ProtectKernelTunables": "yes", "PrivateNetwork": "yes", "RestrictAddressFamilies": "AF_UNIX",
        "NoNewPrivileges": "yes", "UMask": "0077", "DevicePolicy": "closed", "DeviceAllow": "/dev/kvm rw",
        "PrivateTmp": "yes", "StateDirectory": state, "InaccessiblePaths": "-/run/stynpilot -/var/lib/stynpilot-installer",
        "BindReadOnlyPaths": " ".join((str(image) + ":/run/stynpilot-lab/base.img",
                                       str(folder / "seed.iso") + ":/run/stynpilot-lab/seed.iso",
                                       str(folder / "payload.iso") + ":/run/stynpilot-lab/payload.iso",
                                       str(folder / "dispatch") + ":/run/stynpilot-lab-dispatch")),
        "StandardOutput": "append:" + str(folder / "result"),
        "StandardError": "journal", "LimitFSIZE": "%dG" % max(20, profile.get("disk_gb", 16) + 4), "LimitCORE": "0",
        "MemoryAccounting": "yes", "IOAccounting": "yes",   # Dev66: totals only (CPU is always accounted)
    }


def guest_command(row, folder, image, seconds, unit):
    profile = _profile(row)
    command = ["/usr/bin/systemd-run", "--quiet", "--collect", "--service-type=exec", "--unit=" + unit]
    command.extend("--property=" + key + "=" + value
                   for key, value in with_weights(guest_properties(unit, folder, image, seconds, profile), row).items())
    command += ["/usr/bin/python3", "-IB", "-c", _GUEST_WORKER, row["commit"], row["scenario"], str(seconds - 60)]
    if profile != BASE_PROFILE:                    # base guests keep the exact previous worker arguments
        command += [str(profile["memory_mb"]), str(profile["vcpus"])]
        if "disk_gb" in profile:                   # Dev68: only a non-default overlay size adds an argument
            command.append(str(profile["disk_gb"]))
    return command


def cleanup_state(unit, base=Path("/var/lib/private")):
    """Remove the finished guest's state directory (its disk overlay) once the unit is proven idle."""
    name = unit.removesuffix(".service")
    for path in (base / name, base.parent / name):
        if path.is_symlink():
            path.unlink()
        elif path.exists():
            shutil.rmtree(path)

