"""Installer-side (root) process evidence for the owner's local Ollama service (Dev42, review Dev41 S2).

The sandboxed owner service cannot read another process's environment or socket table. Root can, so this answers the
two questions the readiness check needs, for ONE exact PID that must be the owner's ``stynpilot-local-ollama`` process
in that unit's own cgroup, and returns only booleans (never environment values, paths or other processes' data):

- does that process's RUNNING environment hold each required setting exactly once with the exact value?
- is the only TCP listener on port 11435 (IPv4 or IPv6, any address) a 127.0.0.1 socket held by that process?
"""
from __future__ import annotations

import os
from pathlib import Path

from .. import inference_settlement, local_ai_readiness

PORT_HEX = "%04X" % 11435
LOOPBACK_HEX = "0100007F"
MAX_FDS = 4096


def _read(path, limit=1 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise ValueError("too large")
    return data


def _listeners(proc):
    """(local address hex, inode) of every LISTEN socket on our port, in the process's own network namespace."""
    found = []
    for table in ("tcp", "tcp6"):
        for line in _read(proc / "net" / table).decode("ascii").splitlines()[1:]:
            fields = line.split()
            if len(fields) < 10:
                raise ValueError("socket table")
            address, port = fields[1].rsplit(":", 1)
            if port == PORT_HEX and fields[3] == "0A":
                found.append((table, address, fields[9]))
    return found


def _identity(proc, owner_uid, cgroup):
    """Everything that names THIS process, read fresh: start time (field 22 of stat, after the comm field),
    executable, all four uids, cgroup, comm. Equal before and after means the PID was not replaced meanwhile."""
    stat_line = _read(proc / "stat", 4096).decode("ascii")
    fields = stat_line[stat_line.rindex(")") + 2:].split()
    exe = os.readlink(proc / "exe")
    uids = [line.split()[1:] for line in _read(proc / "status").splitlines() if line.startswith(b"Uid:")]
    return {"start": fields[19], "exe": exe, "uids": uids, "cgroup": _read(proc / "cgroup", 4096).strip(),
            "comm": _read(proc / "comm", 128).strip()}


def _sockets(proc):
    """Inodes of the sockets this process holds open right now."""
    fds = sorted(os.listdir(proc / "fd"))
    if len(fds) > MAX_FDS:
        raise ValueError("too many descriptors")
    own = set()
    for fd in fds:
        try:
            target = os.readlink(proc / "fd" / fd)
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            own.add(target[8:-1])
    return own


def evidence(owner_uid, pid, *, main_pid, executable, proc_root=Path("/proc")):
    """``main_pid``/``executable`` come from the owner's systemd user manager (the unit's MainPID and ExecStart path),
    obtained by the installer itself; the PID the owner service named must be that MainPID."""
    if (type(owner_uid) is not int or owner_uid <= 0 or type(pid) is not int or not 1 < pid < 1 << 22
            or pid != main_pid or type(executable) is not str or not os.path.isabs(executable)):
        return {"process_identified": False}
    proc = proc_root / str(pid)
    cgroup = str(inference_settlement.service_cgroup(owner_uid)).removeprefix("/sys/fs/cgroup")
    first = _identity(proc, owner_uid, cgroup)
    if (first["comm"] != b"ollama" or first["exe"] != os.path.realpath(executable) or first["uids"] != [[str(owner_uid).encode()] * 4]
            or first["cgroup"] != ("0::" + cgroup).encode()):
        return {"process_identified": False}
    items = _read(proc / "environ").split(b"\0")
    env = {key.decode().lower(): [i[len(key) + 1:] for i in items if i.startswith(key + b"=")] == [value]
           for key, value in local_ai_readiness.ENV_REQUIRED.items()}
    listeners = _listeners(proc)
    own = _sockets(proc)
    listener = (len(listeners) == 1 and listeners[0][0] == "tcp" and listeners[0][1] == LOOPBACK_HEX
                and listeners[0][2] in own)
    # The same process from first read to last (PID replacement, exec of another binary, uid change all fail), and the
    # listener still owned by it.
    # ... and the listener still owned by it: the socket table AND the process's own descriptors, read again.
    still = (_identity(proc, owner_uid, cgroup) == first and listener and _listeners(proc) == listeners
             and listeners[0][2] in _sockets(proc))
    return {"process_identified": still, "environment": env, "loopback_listener_owned": listener and still}
