"""Fetch-only npm sandbox worker (Dev42). Runs as a dynamic user with NO project files and egress limited by the
installer to the registry's addresses. stdin: {"urls": [...]} (already validated by npm_lock); stdout: one JSON line.

Before fetching anything it proves, live, that this computer, the LAN and the tailnet are unreachable (each connect
must fail with EPERM from the IP filter, not with "refused"/timeout), so a missing filter fails closed.
"""
from __future__ import annotations

import errno
import json
import socket
import subprocess
import sys

from . import npm_lock

CACHE = "/var/lib/stynpilot-npm-cache"
NPM = "/usr/bin/npm"
PROBES = ((socket.AF_INET, ("127.0.0.1", 9)), (socket.AF_INET, ("10.255.255.1", 9)),
          (socket.AF_INET, ("192.168.255.1", 9)), (socket.AF_INET, ("100.100.100.100", 53)),
          (socket.AF_INET6, ("::1", 9)), (socket.AF_INET6, ("fd00::1", 9)))


def egress_blocked(probes=PROBES):
    for family, address in probes:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(3)
        try:
            s.connect(address)
            return False
        except PermissionError:
            continue                                  # EPERM: the cgroup IP filter refused it
        except OSError as error:
            if error.errno not in (errno.EPERM, errno.EACCES):
                return False
        finally:
            s.close()
    return True


def main(run=subprocess.run, probe=egress_blocked):
    try:
        request = json.loads(sys.stdin.buffer.read(4 << 20))
        urls = request["urls"]
        if (type(urls) is not list or not urls or len(urls) > npm_lock.MAX_PACKAGES
                or any(type(u) is not str or not npm_lock.TARBALL.fullmatch(u) for u in urls)):
            raise ValueError
    except (ValueError, KeyError, TypeError, UnicodeError):
        print(json.dumps({"ok": False, "error": "npm_fetch_request_invalid"}))
        return 0
    if not probe():
        print(json.dumps({"ok": False, "error": "npm_fetch_egress_not_restricted"}))
        return 0
    base = [NPM, "cache", "add", "--cache=" + CACHE, "--userconfig=/dev/null", "--globalconfig=/nonexistent/stynpilot-npmrc",
            "--registry=" + npm_lock.REGISTRY, "--ignore-scripts", "--no-audit", "--no-fund", "--update-notifier=false",
            "--logs-dir=/tmp/npm-logs"]
    for start in range(0, len(urls), 100):
        done = run(base + urls[start:start + 100], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=900)
        if done.returncode:
            print(json.dumps({"ok": False, "error": "npm_fetch_failed", "fetched": start}))
            return 0
    print(json.dumps({"ok": True, "fetched": len(urls)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
