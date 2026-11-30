"""Read bounded fetch output and prove exact systemd unit quiescence."""
import ctypes
import ipaddress
import os
from pathlib import Path
import re
import socket
import subprocess
import time

from .. import vault
from ..lab_guest_fetch import NETWORK_READY


class CountingReader:
    def __init__(self, stream):
        self.stream = stream
        self.bytes_read = 0

    def read(self, size=-1):
        data = self.stream.read(size)
        self.bytes_read += len(data)
        return data


def extract_and_check(proc, folder, *, extract, refusal, exit_codes,
                      archive_invalid, worker_failed, worker_timeout,
                      success_wait=60, error_wait=2):
    """Prefer verified child outcome for an empty stream, not for unsafe archives.

    An empty stream can be EOF followed shortly by the systemd-run exit
    status. Do not drain a rejected archive or wait indefinitely. A nonempty
    malformed stream, explicit archive-policy refusal, or local I/O error
    retains its original error. Timeout is never success.
    """
    counted = CountingReader(proc.stdout)
    try:
        extract(counted, folder)
    except refusal as error:
        if error.code != archive_invalid or counted.bytes_read != 0:
            raise
        try:
            status = proc.wait(timeout=error_wait)
        except subprocess.TimeoutExpired:
            raise refusal(archive_invalid) from None
        if status != 0:
            raise refusal(exit_codes.get(status, worker_failed)) from None
        raise
    try:
        status = proc.wait(timeout=success_wait)
    except subprocess.TimeoutExpired:
        raise refusal(worker_timeout) from None
    if status != 0:
        raise refusal(exit_codes.get(status, worker_failed))


_FETCH_UNIT = re.compile(r"stynpilot-(?:npm|lab-guest)-fetch-[a-f0-9]{16}\.service\Z")
RESERVATION = ".active-fetch"


def loopback_canary():
    """Keep an affirmatively reachable listener outside the worker's packet filter."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        listener.settimeout(2)
        with socket.create_connection(listener.getsockname(), 2), listener.accept()[0]:
            pass
        return listener
    except OSError:
        listener.close()
        raise


def packet_filters(location):
    """Read the kernel's cgroup BPF attachments without loading or changing programs."""
    query = ctypes.CDLL("libbpf.so.1").bpf_prog_query
    count_type = ctypes.c_uint32
    query.argtypes = [ctypes.c_int, ctypes.c_int, count_type, ctypes.POINTER(count_type),
                      ctypes.POINTER(count_type), ctypes.POINTER(count_type)]
    query.restype = ctypes.c_int
    fd = os.open(location, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for attach_type in (0, 1):  # Linux UAPI BPF_CGROUP_INET_INGRESS and _EGRESS
            ids = set()
            for flags in (0, 1):    # directly attached, then BPF_F_QUERY_EFFECTIVE
                count, attach_flags = count_type(64), count_type()
                programs = (count_type * count.value)()
                if query(fd, attach_type, flags, ctypes.byref(attach_flags), programs, ctypes.byref(count)) != 0:
                    return False
                found = set(programs[:count.value]) - {0}
                if not found or (flags == 0 and len(found) != 1) or not ids <= found:
                    return False
                ids = found
        return True
    finally:
        os.close(fd)


def authorize_network(proc, unit, allowed, run, *, filters=packet_filters, wait=5):
    """A new blocked worker receives input only after the real unit and kernel policy agree."""
    deadline = time.monotonic() + wait
    name = unit + ".service"
    group = "/system.slice/" + name
    keys = {"Id", "ActiveState", "ControlGroup", "IPAddressAllow", "IPAddressDeny"}
    expected = {ipaddress.ip_network(address) for address in allowed}
    if not _FETCH_UNIT.fullmatch(name):
        return False
    try:
        while proc.poll() is None and time.monotonic() < deadline:
            reply = run(["/usr/bin/systemctl", "show", "--no-pager", "--property=" + ",".join(sorted(keys)), name],
                        capture_output=True, text=True, timeout=2, check=False)
            if reply.returncode == 0:
                rows = reply.stdout.splitlines()
                fields = dict(line.split("=", 1) for line in rows)
                if (len(rows) == len(keys) and fields.keys() == keys
                        and fields["Id"] == name and fields["ControlGroup"] == group
                        and fields["ActiveState"] == "active"
                        and {ipaddress.ip_network(a) for a in fields["IPAddressDeny"].split()}
                        == {ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")}
                        and {ipaddress.ip_network(a) for a in fields["IPAddressAllow"].split()} == expected):
                    if not filters(Path("/sys/fs/cgroup" + group)):
                        return False
                    proc.stdin.write(NETWORK_READY)
                    return True
            time.sleep(0.05)
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError):
        pass
    return False


def reserve(root, unit):
    """Persist the intent before starting a launcher. Surviving reservations fail closed."""
    if not _FETCH_UNIT.fullmatch(unit + ".service"):
        raise ValueError("invalid fetch unit")
    path = root / RESERVATION
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as out:
        out.write(unit + "\n")
        out.flush()
        os.fsync(out.fileno())
    vault._fsync_dir(root)
    return path


def settle(proc, unit, run):
    if proc is not None:
        try:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
        except (OSError, subprocess.SubprocessError):
            return False
    return stop_unit(unit, run)


def release(path):
    path.unlink()
    vault._fsync_dir(path.parent)


def proven_stopped(unit, run, cgroup_root=Path("/sys/fs/cgroup")):
    """Require a fresh manager observation and empty or affirmatively collected fixed cgroup."""
    if not _FETCH_UNIT.fullmatch(unit) or not (cgroup_root / "cgroup.controllers").is_file():
        return False
    keys = {"Id", "LoadState", "ActiveState", "Job", "ControlGroup"}
    try:
        reply = run(["/usr/bin/systemctl", "show", "--no-pager", "--property=" + ",".join(sorted(keys)), unit],
                    capture_output=True, text=True, timeout=5, check=False)
        if reply.returncode != 0:
            return False
        props = {}
        for line in reply.stdout.splitlines():
            key, sep, value = line.partition("=")
            if not sep or key in props:
                return False
            props[key] = value
        if (props.keys() != keys or props["Id"] != unit or props["ActiveState"] not in ("inactive", "failed")
                or props["Job"] not in ("", "0")):
            return False
        relative = "/system.slice/" + unit
        location = cgroup_root / relative.lstrip("/")
        if props["LoadState"] == "not-found" and props["ControlGroup"] == "":
            try:
                location.lstat()
            except FileNotFoundError:
                return True
            return False
        if props["LoadState"] != "loaded" or props["ControlGroup"] != relative:
            return False
        events = dict(line.split() for line in (location / "cgroup.events").read_text().splitlines())
        return events.get("populated") == "0"
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def stop_unit(unit, run):
    unit += ".service"
    if not _FETCH_UNIT.fullmatch(unit):
        return False
    for command, timeout in ((["kill", "--signal=SIGKILL"], 5), (["stop"], 10)):
        try:
            run(["/usr/bin/systemctl", *command, unit], capture_output=True, timeout=timeout, check=False)
        except (OSError, subprocess.SubprocessError):
            pass
    return proven_stopped(unit, run)
