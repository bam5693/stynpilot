"""Stream integrity-pinned npm tarballs without running npm or project code."""
from __future__ import annotations

import json
import re
import sys
import tarfile

from . import npm_lock
from .lab_guest_fetch import network_ready, pinned_opener, _Capped

HOST = "registry.npmjs.org"
MAX_BYTES = 1536 << 20
DIGEST = re.compile(r"[a-f0-9]{128}\Z")


def main(*, addresses=(), canary=None, probe=None, opener=None, out=None):
    reader = sys.stdin.buffer
    if not (network_ready(canary, reader) if probe is None else probe()):
        return 4
    try:
        request = json.loads(reader.read(6 << 20))
        pins = request["integrities"]
        if (type(pins) is not dict or len(pins) > npm_lock.MAX_PACKAGES
                or any(not npm_lock.TARBALL.fullmatch(url) or ".." in url or not DIGEST.fullmatch(digest)
                       for url, digest in pins.items())):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        return 3
    try:
        opener = opener or pinned_opener(addresses, HOST)
        remaining = MAX_BYTES
        seen = set()
        with tarfile.open(fileobj=out or sys.stdout.buffer, mode="w|", format=tarfile.PAX_FORMAT) as archive:
            for url, digest in sorted(pins.items()):
                if digest in seen:
                    continue
                with opener.open(url, timeout=45) as response:
                    size = int(response.headers.get("Content-Length", "-1"))
                    if response.status != 200 or not 0 < size <= remaining:
                        return 5
                    seen.add(digest)
                    remaining -= size
                    name = "content-v2/sha512/%s/%s/%s" % (digest[:2], digest[2:4], digest[4:])
                    entry = tarfile.TarInfo(name)
                    entry.mode, entry.size = 0o644, size
                    archive.addfile(entry, _Capped(response, size))
    except (OSError, ValueError, tarfile.TarError):
        return 5
    return 0
