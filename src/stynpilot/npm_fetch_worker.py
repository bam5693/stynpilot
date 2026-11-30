"""Fetch-only npm sandbox worker (Dev43). Runs as a dynamic user with no project files, no AF_UNIX, a private /run
holding only the resolver file, and IP egress limited by the installer to the registry's addresses.

stdin: {"urls": [...]} (already validated by npm_lock). It first proves, live, that this computer, the LAN, the
tailnet and host UNIX sockets are unreachable, then fills a size-limited private cache and writes it to stdout as a
tar stream (regular files and folders only). Exit status: 0 ok, 3 request invalid, 4 egress not restricted, 5 fetch
failed. The installer verifies every expected sha512 itself before publishing anything.
"""
from __future__ import annotations

import errno
import json
import os
import socket
import subprocess
import sys
import tarfile

from . import npm_lock

CACHE = "/var/cache/stynpilot-npm/cache"
NPM = "/usr/bin/npm"
PROBES = ((socket.AF_INET, ("127.0.0.1", 9)), (socket.AF_INET, ("10.255.255.1", 9)),
          (socket.AF_INET, ("192.168.255.1", 9)), (socket.AF_INET, ("100.100.100.100", 53)),
          (socket.AF_INET6, ("::1", 9)), (socket.AF_INET6, ("fd00::1", 9)))


def egress_blocked(probes=PROBES):
    try:                                              # no UNIX sockets at all (host services, D-Bus, Docker, ...)
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close()
        return False
    except OSError as error:
        if error.errno not in (errno.EAFNOSUPPORT, errno.EPERM, errno.EACCES):
            return False
    for family, address in probes:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(3)
        try:
            s.connect(address)
            return False
        except OSError as error:
            if error.errno not in (errno.EPERM, errno.EACCES):   # refused/timeout = NOT filtered
                return False
        finally:
            s.close()
    return True


def _tar(folder, out):
    with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as archive:
        for root, dirs, files in os.walk(folder, followlinks=False):
            dirs.sort()
            for name in sorted(files):
                path = os.path.join(root, name)
                if os.path.isfile(path) and not os.path.islink(path):
                    archive.add(path, arcname=os.path.relpath(path, folder), recursive=False)


def main(run=subprocess.run, probe=egress_blocked, out=None):
    try:
        request = json.loads(sys.stdin.buffer.read(4 << 20))
        urls = request["urls"]
        if (type(urls) is not list or not urls or len(urls) > npm_lock.MAX_PACKAGES
                or any(type(u) is not str or not npm_lock.TARBALL.fullmatch(u) for u in urls)):
            raise ValueError
    except (ValueError, KeyError, TypeError, UnicodeError):
        return 3
    if not probe():
        return 4
    try:
        os.mkdir(CACHE, mode=0o700)
    except OSError:
        return 5
    base = [NPM, "cache", "add", "--cache=" + CACHE, "--userconfig=/dev/null",
            "--globalconfig=/nonexistent/stynpilot-npmrc", "--registry=" + npm_lock.REGISTRY, "--ignore-scripts",
            "--no-audit", "--no-fund", "--update-notifier=false", "--logs-dir=/tmp/npm-logs"]
    for start in range(0, len(urls), 100):
        try:
            done = run(base + urls[start:start + 100], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=900)
        except (OSError, subprocess.SubprocessError):
            return 5
        if done.returncode:
            return 5
    _tar(os.path.join(CACHE, "_cacache"), out or sys.stdout.buffer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
