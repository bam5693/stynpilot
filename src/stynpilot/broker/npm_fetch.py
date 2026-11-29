"""Installer side of automatic npm dependency setup (Dev42, review Dev41 B2).

GREEN, three steps, none of which gives project code the network:
1. root reads the workspace's ``package-lock.json``/``package.json`` (and refuses a project ``.npmrc``) and admits
   only registry tarballs with sha512 integrity (npm_lock);
2. a separate fetch sandbox (dynamic user, no project tree, no credentials, egress ONLY to the registry's current
   addresses plus the local DNS stub, live-proven) runs ``npm cache add`` for exactly those URLs into a root-managed
   cache;
3. the ordinary offline job ``npm-ci-offline`` installs from that cache, read-only, with no scripts and no network.
npm verifies every tarball's sha512 against the lockfile at install, so a bad cache entry can only make it fail.
"""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
import socket
import stat
import subprocess
import threading

from .. import npm_lock

HOST = "registry.npmjs.org"
CACHE_SOURCE = "/var/lib/private/stynpilot-npm-cache"
CACHE_TARGET = "/run/stynpilot-npm-cache"
_ENTRY = ("import sys;sys.pycache_prefix='/usr/lib/stynpilot/.source-only';sys.path.insert(0,'/usr/lib/stynpilot/lib');"
          "from stynpilot.npm_fetch_worker import main;raise SystemExit(main())")
_lock = threading.Lock()


class FetchRefused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _read(folder, name, limit):
    try:
        fd = os.open(os.path.join(folder, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise FetchRefused("npm_lock_missing") from None
    except OSError:
        raise FetchRefused("npm_lock_invalid") from None                # e.g. a symlink (O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise FetchRefused("npm_lock_invalid")
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise FetchRefused("npm_lock_too_large")
    return data


def plan(workspace):
    """The validated tarball list for this workspace (root reads; nothing is executed)."""
    try:
        return npm_lock.tarballs(_read(workspace, "package-lock.json", npm_lock.MAX_LOCK),
                                 _read(workspace, "package.json", 1 << 20),
                                 has_npmrc=os.path.lexists(os.path.join(workspace, ".npmrc")))
    except npm_lock.LockRefused as error:
        raise FetchRefused(error.code) from None


def registry_addresses(resolve=socket.getaddrinfo):
    found = set()
    for family, _, _, _, address in resolve(HOST, 443, proto=socket.IPPROTO_TCP):
        ip = ipaddress.ip_address(address[0])
        if not ip.is_global:
            raise FetchRefused("npm_registry_address_not_public")
        found.add("%s/%d" % (ip, ip.max_prefixlen))
    if not found or len(found) > 32:
        raise FetchRefused("npm_registry_unresolved")
    return sorted(found)


def command(unit, addresses):
    properties = (
        "DynamicUser=yes", "StateDirectory=stynpilot-npm-cache", "UMask=0022", "ProtectSystem=strict",
        "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "NoNewPrivileges=yes", "ProtectKernelTunables=yes",
        "ProtectControlGroups=yes", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "IPAddressDeny=any",
        "IPAddressAllow=127.0.0.53/32 " + " ".join(addresses), "RuntimeMaxSec=1200s", "TimeoutStopSec=5s",
        "MemoryMax=2G", "MemorySwapMax=0", "TasksMax=128", "CPUQuota=200%", "LimitCORE=0",
        "InaccessiblePaths=-/var/lib/stynpilot-installer -/run/stynpilot -/etc/stynpilot",
        "Environment=HOME=/tmp NO_UPDATE_NOTIFIER=1 LC_ALL=C.UTF-8", "KillMode=control-group")
    cmd = ["/usr/bin/systemd-run", "--pipe", "--wait", "--quiet", "--collect", "--service-type=exec", "--unit=" + unit]
    cmd += ["--property=" + p for p in properties]
    return cmd + ["--", "/usr/bin/python3", "-IB", "-c", _ENTRY]


def fetch(urls, *, run=subprocess.run, resolve=socket.getaddrinfo):
    if not _lock.acquire(blocking=False):
        raise FetchRefused("npm_fetch_busy")
    try:
        unit = "stynpilot-npm-fetch-" + secrets.token_hex(8)
        try:
            done = run(command(unit, registry_addresses(resolve)), input=json.dumps({"urls": urls}).encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=1260, check=False)
            out = json.loads(done.stdout.decode().strip().splitlines()[-1])
        except (OSError, subprocess.SubprocessError, ValueError, IndexError, UnicodeError):
            raise FetchRefused("npm_fetch_unverified") from None
        if type(out) is not dict or out.get("ok") is not True:
            error = out.get("error") if type(out) is dict else None
            raise FetchRefused(error if error in ("npm_fetch_request_invalid", "npm_fetch_egress_not_restricted",
                                                  "npm_fetch_failed") else "npm_fetch_unverified")
        return {"fetched": out["fetched"]}
    finally:
        _lock.release()
