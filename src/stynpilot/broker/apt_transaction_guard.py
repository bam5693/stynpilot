#!/usr/bin/python3 -I
"""Check APT's locked dpkg transaction against the reviewed package plan."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys

MAX_PROTOCOL = 4 << 20


def check(protocol, plan, state):
    if state != plan["before"]:
        return False
    head, separator, actions = protocol.partition("\n\n")
    if not separator or head.splitlines()[0:1] != ["VERSION 2"]:
        return False
    installs, removals = {}, set()
    for line in actions.splitlines():
        fields = line.split(" ", 4)
        if len(fields) != 5:
            return False
        name, old, direction, new, action = fields
        if old != state.get(name, "-") or direction not in ("<", ">", "="):
            return False
        if action == "**CONFIGURE**":
            if plan["installs"].get(name, [None])[0] != new:
                return False
        elif action == "**REMOVE**":
            if name in removals or name not in plan["removals"] or new != "-":
                return False
            removals.add(name)
        elif name in installs or name not in plan["installs"] or not Path(action).is_absolute():
            return False
        else:
            version, archive, expected_hash = plan["installs"][name]
            path = Path(action)
            if new != version or path != Path(archive) or path.is_symlink():
                return False
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != expected_hash:
                    return False
            installs[name] = new
    return installs == {name: item[0] for name, item in plan["installs"].items()} and removals == set(plan["removals"])


def main(path):
    try:
        plan = json.loads(Path(path).read_text(encoding="utf-8"))
        fd = int(os.environ["APT_HOOK_INFO_FD"])
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            protocol = stream.read(MAX_PROTOCOL + 1)
        with open("/var/lib/dpkg/status", "rb") as status_file:
            if hashlib.file_digest(status_file, "sha256").hexdigest() != plan["status_sha256"]:
                return 1
        queried = subprocess.run(
            ["/usr/bin/dpkg-query", "-W", "-f", "${Package}\t${Version}\t${db:Status-Abbrev}\n"],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, check=True, timeout=15)
        state = {}
        for line in queried.stdout.splitlines():
            name, version, status = line.split("\t")
            if status.startswith("ii"):
                state[name] = version
        if (len(protocol) <= MAX_PROTOCOL and check(protocol, plan, state)
                and all(not os.path.lexists(target) for target in plan.get("absent", []))):
            dispatch = plan.get("dispatch")
            if dispatch is None:
                return 0
            if type(dispatch) is str and re.fullmatch(r"stynpilot-apt-[a-f0-9]{48}", dispatch):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                    peer.settimeout(30)
                    peer.connect("\0" + dispatch)
                    peer.sendall(b"A")
                    if peer.recv(1) == b"Y":
                        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        pass
    print("StyNpilot refused an APT transaction that differs from the reviewed plan.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]) if len(sys.argv) == 2 else 1)
