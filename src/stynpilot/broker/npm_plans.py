"""Installer side of npm dependency setup (Dev43; resolves review Dev42 B1-B4).

GREEN, and project code never gets the network:
1. the OWNER-uid helper snapshots ``package.json``/``package-lock.json`` (fd-relative, no links/special files) and
   reports any ``.npmrc``; ``npm_lock`` admits only registry tarballs with one sha512 each;
2. a fetch unit (dynamic user, no project files or credentials, IPv4 restricted to pinned registry addresses,
   private /run and no DNS or proxy) proves confinement before opening a TLS connection and streams the tarballs;
3. root extracts it with byte/entry caps (regular files only, fixed folders), verifies EVERY expected sha512 itself,
   and atomically publishes one immutable plan cache for exactly (workspace, manifest bytes, lock bytes);
4. ``npm-ci-offline`` (no network, no scripts) re-snapshots the files at admission and binds ONLY that plan's cache,
   read-only. A changed lock or manifest has no plan and is refused.
Disk: preflight with a reserve, a byte cap per plan, retention of a few plans; a timed-out or cancelled fetch is
killed and proven stopped before the next one may start.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tarfile
import threading
import time
from pathlib import Path

from .. import npm_fetch_worker, npm_lock
from ..lab_guest_fetch import public_ipv4
from . import fetch_lifecycle

STORE = Path("/var/lib/stynpilot-npm-plans")
TARGET = "/run/stynpilot-npm-cache"
HOST = "registry.npmjs.org"
MAX_BYTES = npm_fetch_worker.MAX_BYTES
MAX_ENTRIES = 200_000
RESERVE = 4 << 30                # never let the disk fall below this
KEEP_PLANS = 6
TIMEOUT = 1200
PLAN_ID = re.compile(r"[0-9a-f]{64}\Z")
_ENTRY = ("import sys;sys.pycache_prefix='/usr/lib/stynpilot/.source-only';sys.path.insert(0,'/usr/lib/stynpilot/lib');"
          "from stynpilot.npm_fetch_worker import main;"
          "raise SystemExit(main(canary=int(sys.argv[1]), addresses=sys.argv[2:]))")
_ALLOWED = re.compile(r"(?:content-v2/sha512/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{124}|index-v5/[0-9a-f]{2}/[0-9a-f]{2}/"
                      r"[0-9a-f]{60})\Z")
EXIT = {3: "npm_fetch_request_invalid", 4: "npm_fetch_egress_not_restricted", 5: "npm_fetch_failed"}


class PlanRefused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def plan_id(workspace, files):
    """One plan per exact (workspace, manifest bytes, lock bytes)."""
    return hashlib.sha256(json.dumps({"workspace": workspace,
                                      "manifest": hashlib.sha256(files["package.json"]).hexdigest(),
                                      "lock": hashlib.sha256(files["package-lock.json"]).hexdigest()},
                                     sort_keys=True).encode()).hexdigest()


def validated(files, npmrc):
    try:
        return npm_lock.integrities(files["package-lock.json"], files["package.json"], has_npmrc=npmrc)
    except npm_lock.LockRefused as error:
        raise PlanRefused(error.code) from None


def registry_addresses(resolve=socket.getaddrinfo):
    found = set()
    for family, _, _, _, address in resolve(HOST, 443, family=socket.AF_INET, proto=socket.IPPROTO_TCP):
        if family != socket.AF_INET:
            raise PlanRefused("npm_registry_address_not_public")
        try:
            ip = public_ipv4(address[0])
        except ValueError:
            raise PlanRefused("npm_registry_address_not_public") from None
        found.add("%s/%d" % (ip, ip.max_prefixlen))
    if not found or len(found) > 32:
        raise PlanRefused("npm_registry_unresolved")
    return sorted(found)


def command(unit, addresses, canary):
    properties = (
        "DynamicUser=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
        "PrivateIPC=yes", "NoNewPrivileges=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
        "ProtectControlGroups=yes", "ProtectProc=invisible", "RestrictNamespaces=yes", "LockPersonality=yes",
        "RestrictAddressFamilies=AF_INET",
        "TemporaryFileSystem=/run:mode=0755,nosuid,nodev,size=8M",
        "IPAddressDeny=any", "IPAddressAllow=" + " ".join(addresses),
        "RuntimeMaxSec=%ds" % TIMEOUT, "TimeoutStopSec=5s", "MemoryMax=512M", "MemorySwapMax=0", "TasksMax=32",
        "CPUQuota=100%", "LimitCORE=0", "LimitFSIZE=0", "KillMode=control-group",
        "InaccessiblePaths=-/var/lib/stynpilot-installer -/etc/stynpilot -%s" % STORE,
        "Environment=HOME=/tmp NO_UPDATE_NOTIFIER=1 LC_ALL=C.UTF-8")
    cmd = ["/usr/bin/systemd-run", "--pipe", "--wait", "--quiet", "--collect", "--service-type=exec", "--unit=" + unit]
    cmd += ["--property=" + p for p in properties]
    return cmd + ["--", "/usr/bin/python3", "-IB", "-c", _ENTRY, str(canary),
                  *(value.removesuffix("/32") for value in addresses)]


class _Capped:
    def __init__(self, stream, limit):
        self.stream, self.left = stream, limit

    def read(self, size=-1):
        data = self.stream.read(65536 if size is None or size < 0 else min(size, 1 << 20))
        self.left -= len(data)
        if self.left < 0:
            raise PlanRefused("npm_plan_too_large")
        return data


def extract(stream, folder, *, limit=MAX_BYTES, entries=MAX_ENTRIES):
    """Only regular files at the two fixed cacache shapes; byte and entry caps; nothing else is ever created."""
    total = count = 0
    try:
        with tarfile.open(fileobj=_Capped(stream, limit + (64 << 20)), mode="r|") as archive:
            for member in archive:
                count += 1
                if count > entries or not member.isreg() or not _ALLOWED.fullmatch(member.name):
                    raise PlanRefused("npm_plan_entry_not_allowed")
                total += member.size
                if total > limit:
                    raise PlanRefused("npm_plan_too_large")
                target = folder / "_cacache" / member.name
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                source = archive.extractfile(member)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
                with os.fdopen(fd, "wb") as out:
                    shutil.copyfileobj(source, out, 1 << 20)
    except OSError:
        raise PlanRefused("npm_plan_archive_io_failed") from None
    except (tarfile.TarError, EOFError):
        raise PlanRefused("npm_plan_archive_invalid") from None
    return total


def verify(folder, integrities):
    """Every expected tarball present with exactly its lockfile sha512 (root recomputes each digest)."""
    for url, digest in integrities.items():
        path = folder / "_cacache" / "content-v2" / "sha512" / digest[:2] / digest[2:4] / digest[4:]
        h = hashlib.sha512()
        try:
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    h.update(chunk)
        except OSError:
            raise PlanRefused("npm_plan_package_missing") from None
        if h.hexdigest() != digest:
            raise PlanRefused("npm_plan_integrity_mismatch")


def _checked_extract(proc, scratch):
    fetch_lifecycle.extract_and_check(
        proc, scratch, extract=extract, refusal=PlanRefused, exit_codes=EXIT,
        archive_invalid="npm_plan_archive_invalid", worker_failed="npm_fetch_failed", worker_timeout="npm_fetch_timed_out",
    )


def _send_pins(proc, unit, allowed, integrities, run, authorize):
    if not authorize(proc, unit, allowed, run):
        raise PlanRefused("npm_fetch_egress_not_restricted")
    proc.stdin.write(json.dumps({"integrities": integrities}).encode())
    proc.stdin.close()


class Plans:
    """At most one fetch at a time; asynchronous, with status and cancel."""
    def __init__(self, store=STORE, *, popen=subprocess.Popen, run=subprocess.run, resolve=socket.getaddrinfo,
                 statvfs=os.statvfs, authorize=fetch_lifecycle.authorize_network):
        self.store, self.popen, self.run, self.resolve, self.statvfs = Path(store), popen, run, resolve, statvfs
        self.authorize = authorize
        self.lock = threading.Lock()
        self.jobs = {}
        self.active = None
        self.held = False                                  # a unit we could not prove stopped blocks new fetches

    def published(self, pid):
        path = self.store / pid
        return path if PLAN_ID.fullmatch(pid) and (path / "plan.json").is_file() else None

    def start(self, workspace, client, files, npmrc):
        integrities = validated(files, npmrc)              # refused before anything is fetched
        pid = plan_id(workspace, files)
        if self.published(pid):
            return {"plan": pid, "state": "ready", "packages": len(integrities)}
        with self.lock:
            if self.active is not None:
                raise PlanRefused("npm_fetch_busy")
            self.store.mkdir(mode=0o711, exist_ok=True)
            os.chmod(self.store, 0o711)
            free = self.statvfs(self.store)
            if free.f_bavail * free.f_frsize < MAX_BYTES * 2 + RESERVE:
                raise PlanRefused("npm_fetch_disk_low")
            job = {"job_id": secrets.token_hex(16), "plan": pid, "workspace": workspace, "client": client,
                   "state": "running", "packages": len(integrities), "unit": "stynpilot-npm-fetch-" + secrets.token_hex(8),
                   "cancel": threading.Event()}
            try:
                reservation = fetch_lifecycle.reserve(self.store, job["unit"], self.run)
            except OSError:
                self.held = True
                raise PlanRefused("npm_fetch_unit_not_proven_stopped") from None
            self.held = False
            self.jobs[job["job_id"]] = job
            self.active = job["job_id"]
        threading.Thread(target=self._fetch, args=(job, integrities, reservation), daemon=True, name="stynpilot-npm-fetch").start()
        return {"job_id": job["job_id"], "plan": pid, "state": "running", "packages": len(integrities)}

    def status(self, job_id, client):
        job = self.jobs.get(job_id)
        if job is None or job["client"] != client:
            raise PlanRefused("npm_fetch_job_unknown")
        return {k: job[k] for k in ("job_id", "plan", "state", "packages") if k in job} | (
            {"error": job["error"]} if "error" in job else {})

    def cancel(self, job_id, client):
        with self.lock:
            job = self.jobs.get(job_id)
            if job is None or job["client"] != client:
                raise PlanRefused("npm_fetch_job_unknown")
            if job["state"] != "running":
                return {"job_id": job_id, "cancel_requested": False}
            job["cancel"].set()
        return {"job_id": job_id, "cancel_requested": True}

    def busy(self):
        """Dev46: True while a dependency fetch is running (a planned restart waits for it)."""
        with self.lock:
            job = self.jobs.get(self.active)
            return job is not None and job["state"] == "running"

    def cancel_active(self):
        with self.lock:
            job = self.jobs.get(self.active)
            if job is None or job["state"] != "running":
                return False
            job["cancel"].set()
            return True

    def _fetch(self, job, integrities, reservation):
        scratch = self.store / (".tmp-" + job["job_id"])
        proc, canary, outcome = None, None, ("failed", "npm_fetch_failed")
        try:
            scratch.mkdir(mode=0o700)
            canary = fetch_lifecycle.loopback_canary()
            allowed = registry_addresses(self.resolve)
            proc = self.popen(command(job["unit"], allowed, canary.getsockname()[1]), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, pass_fds=(reservation.fd,))
            threading.Thread(target=self._watch, args=(job, proc, time.monotonic() + TIMEOUT + 30), daemon=True).start()
            _send_pins(proc, job["unit"], allowed, integrities, self.run, self.authorize)
            _checked_extract(proc, scratch)
            if job["cancel"].is_set():
                raise PlanRefused("npm_fetch_cancelled")
            verify(scratch, integrities)
            if not fetch_lifecycle.settle(proc, job["unit"], self.run):
                raise PlanRefused("npm_fetch_unit_not_proven_stopped")
            proc = None
            (scratch / "plan.json").write_text(json.dumps({"workspace": job["workspace"], "packages": len(integrities),
                                                           "created": time.time()}))
            for root, dirs, files in os.walk(scratch):
                os.chmod(root, 0o755)
            with self.lock:
                if job["cancel"].is_set():
                    raise PlanRefused("npm_fetch_cancelled")
                os.rename(scratch, self.store / job["plan"])
                fetch_lifecycle.release(reservation)
                reservation = None
                outcome = ("ready", None)
                job["state"] = "ready"
            self._retain()
        except PlanRefused as error:
            outcome = ("failed", "npm_fetch_cancelled" if job["cancel"].is_set() else error.code)
        except Exception:                                        # noqa: BLE001
            outcome = ("failed", "npm_fetch_failed")
        finally:
            if canary is not None:
                canary.close()
            if reservation is not None:
                if fetch_lifecycle.settle(proc, job["unit"], self.run):
                    fetch_lifecycle.release(reservation)
                else:
                    reservation.abandon()
                    self.held = True
                    outcome = ("failed", "npm_fetch_unit_not_proven_stopped")
            shutil.rmtree(scratch, ignore_errors=True)
            with self.lock:
                self.active = None
            job["state"] = outcome[0]                            # only now: everything above is finished
            if outcome[1]:
                job["error"] = outcome[1]

    def _watch(self, job, proc, deadline):
        while proc.poll() is None:
            if job["cancel"].is_set() or time.monotonic() > deadline:
                fetch_lifecycle.settle(proc, job["unit"], self.run)
                return
            time.sleep(0.5)

    def _retain(self):
        plans = sorted((p for p in self.store.iterdir() if PLAN_ID.fullmatch(p.name)),
                       key=lambda p: (p / "plan.json").stat().st_mtime)
        for old in plans[:-KEEP_PLANS]:
            shutil.rmtree(old, ignore_errors=True)


def fetch_verified(integrities, scratch, *, popen=subprocess.Popen, run=subprocess.run, resolve=socket.getaddrinfo,
                   store=STORE, authorize=fetch_lifecycle.authorize_network):
    """Synchronous form for the installer's own pinned tools: the same confined fetch unit, extraction caps and
    root-side sha512 verification, into ``scratch``. Raises PlanRefused; the unit is proven stopped either way."""
    unit = "stynpilot-npm-fetch-" + secrets.token_hex(8)
    store = Path(store)
    store.mkdir(mode=0o711, exist_ok=True)
    try:
        reservation = fetch_lifecycle.reserve(store, unit, run)
    except OSError:
        raise PlanRefused("npm_fetch_unit_not_proven_stopped") from None
    proc = None
    try:
        with fetch_lifecycle.loopback_canary() as canary:
            allowed = registry_addresses(resolve)
            proc = popen(command(unit, allowed, canary.getsockname()[1]), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, pass_fds=(reservation.fd,))
            _send_pins(proc, unit, allowed, integrities, run, authorize)
            _checked_extract(proc, scratch)
            verify(scratch, integrities)
    finally:
        if not fetch_lifecycle.settle(proc, unit, run):
            reservation.abandon()
            raise PlanRefused("npm_fetch_unit_not_proven_stopped")
        fetch_lifecycle.release(reservation)
