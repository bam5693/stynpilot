"""Fetch-only worker for the installer's KVM lab guest image (Dev43 re-review 3).

Runs in the same confinement as the npm fetch unit (dynamic user, no AF_UNIX, a private /run holding only the
resolver file, IP egress limited by the installer to cloud-images.ubuntu.com's current addresses). It takes no
input: it proves its egress confinement live, downloads exactly the three fixed files of the pinned Ubuntu
release (signed checksum list, its signature, the image) over HTTPS without following redirects, and streams them
to stdout as a tar. The installer verifies the signature and the image digest itself before using anything.
Exit status: 0 ok, 4 egress not restricted, 5 fetch failed.
"""
from __future__ import annotations

import sys
import tarfile
import urllib.request

from .npm_fetch_worker import egress_blocked

BASE = "https://cloud-images.ubuntu.com/releases/resolute/release/"
IMAGE = "ubuntu-26.04-server-cloudimg-amd64.img"
FILES = (("SHA256SUMS", 1 << 20), ("SHA256SUMS.gpg", 64 << 10), (IMAGE, 2 << 30))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None                                   # a redirect is a failure, never another host


class _Capped:
    def __init__(self, stream, size):
        self.stream, self.left = stream, size

    def read(self, n=-1):
        n = self.left if n is None or n < 0 else min(n, self.left)
        data = self.stream.read(n)
        self.left -= len(data)
        return data


def main(out=None, probe=egress_blocked, opener=None):
    if not probe():
        return 4
    opener = opener or urllib.request.build_opener(_NoRedirect)
    out = out or sys.stdout.buffer
    try:
        with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as archive:
            for name, limit in FILES:
                with opener.open(BASE + name, timeout=60) as response:
                    if getattr(response, "status", 200) != 200:
                        return 5
                    size = int(response.headers.get("Content-Length", "-1"))
                    if not 0 < size <= limit:
                        return 5
                    info = tarfile.TarInfo(name)
                    info.size, info.mode = size, 0o644
                    archive.addfile(info, _Capped(response, size))   # a short body fails the tar write
    except (OSError, ValueError, tarfile.TarError):
        return 5
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
