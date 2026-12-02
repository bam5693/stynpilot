"""Fail-closed USB ejection proof from kernel and UDisks evidence.

No root access or forced unmount. Bind commands to a stable by-id alias;
require the same kernel disk sequence, dev_t, physical USB device and
UDisks drive before each action. Reject ambiguous/dependent devices.
"""
from __future__ import annotations

import os
import pwd
import re
import shlex
import stat
import subprocess
from pathlib import Path

SERVICE = "org.freedesktop.UDisks2"
BLOCK = SERVICE + ".Block"
FS = SERVICE + ".Filesystem"
DRIVE = SERVICE + ".Drive"
BUSCTL = "/usr/bin/busctl"
NAME = re.compile(r"sd[a-z]{1,2}\Z")


class UnsafeUSB(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise UnsafeUSB(reason)


def unescape(value):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)


def mount_map(proc):
    result = {}
    for line in (Path(proc) / "self/mountinfo").read_text().splitlines():
        fields = line.split()
        require(len(fields) >= 10 and "-" in fields and re.fullmatch(r"\d+:\d+", fields[2]),
                "mount information incomplete")
        result.setdefault(fields[2], set()).add(unescape(fields[4]))
    return result


def swap_devices(proc):
    found = set()
    lines = (Path(proc) / "swaps").read_text().splitlines()
    require(bool(lines) and lines[0].startswith("Filename"), "swap information incomplete")
    for line in lines[1:]:
        fields = line.split()
        require(len(fields) >= 5, "swap information incomplete")
        info = os.stat(unescape(fields[0]))
        number = info.st_rdev if stat.S_ISBLK(info.st_mode) else info.st_dev
        found.add(f"{os.major(number)}:{os.minor(number)}")
    return found


def usb_parent(block):
    path = (block / "device").resolve(strict=True)
    for parent in (path, *path.parents):
        if all((parent / field).is_file() for field in ("idVendor", "idProduct", "busnum", "devnum")):
            return str(parent)
    return None


def block_id(block):
    value = (block / "dev").read_text().strip()
    require(re.fullmatch(r"\d+:\d+", value), "invalid block identity")
    return value


def stable_alias(name, number):
    major, minor = map(int, number.split(":"))
    expected = os.makedev(major, minor)
    aliases = []
    for path in sorted(Path("/dev/disk/by-id").glob("usb-*")):
        try:
            info = path.stat()
            if stat.S_ISBLK(info.st_mode) and info.st_rdev == expected and path.resolve(strict=True) == Path("/dev", name):
                aliases.append(str(path))
        except OSError:
            continue
    require(bool(aliases), "no stable USB device alias")
    return aliases[0]


def property_value(path, interface, prop):
    result = subprocess.run([BUSCTL, "--system", "--no-pager", "get-property",
                             SERVICE, path, interface, prop],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=8, check=False,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    require(result.returncode == 0 and len(result.stdout) <= 65536, "UDisks evidence unavailable")
    words = shlex.split(result.stdout.decode("utf-8", "strict"))
    require(bool(words), "UDisks response empty")
    kind, values = words[0], words[1:]
    if kind == "b" and values in (["true"], ["false"]):
        return values[0] == "true"
    if kind == "t" and len(values) == 1 and values[0].isdigit():
        return int(values[0])
    if kind in ("s", "o") and len(values) == 1:
        return values[0]
    if kind == "aay":
        require(bool(values), "mount array missing")
        count = int(values[0])
        rest = values[1:]
        paths = []
        for _ in range(count):
            require(bool(rest), "mount array truncated")
            size = int(rest[0])
            require(0 < size <= len(rest) - 1, "mount path truncated")
            raw = bytes(int(x) for x in rest[1:1 + size])
            require(raw.endswith(b"\x00") and b"\x00" not in raw[:-1], "mount path invalid")
            paths.append(os.fsdecode(raw[:-1]))
            rest = rest[1 + size:]
        require(not rest, "mount array trailing data")
        return paths
    raise UnsafeUSB("unrecognized UDisks property")


def approved_mount(path, user):
    return any(path.startswith(prefix) and len(path) > len(prefix)
               for prefix in (f"/media/{user}/", f"/run/media/{user}/"))


def prove(device, *, sys_root="/sys", proc_root="/proc", query=property_value,
          alias=stable_alias, username=None, swaps=swap_devices):
    """Return immutable identity plus current mount map or raise UnsafeUSB.

    UDisks supplies host filesystem mount evidence; kernel mountinfo must
    agree. Any unreadable evidence, holders, shared physical device, swap,
    non-media mount or non-filesystem usage fails closed.
    """
    try:
        require(NAME.fullmatch(device), "invalid disk name")
        root = Path(sys_root) / "block"
        block = root / device
        require((block / "removable").read_text().strip() == "1", "disk not removable")
        parent = usb_parent(block)
        require(parent is not None, "no physical USB identity")
        sequence = (block / "diskseq").read_text().strip()
        require(sequence.isdigit(), "disk sequence unavailable")
        for other in root.iterdir():
            if other.name == device:
                continue
            # Non-device virtual blocks do not represent another USB LUN.
            if (other / "device").exists():
                require(usb_parent(other) != parent, "shared USB device")
        names = [device] + sorted(p.name for p in block.iterdir()
                                  if re.fullmatch(re.escape(device) + r"\d{1,3}", p.name)
                                  and (p / "partition").is_file())
        mounts = mount_map(proc_root)
        active_swap = swaps(proc_root)
        user = username or pwd.getpwuid(os.getuid()).pw_name
        drive = None
        identity = []
        mounted = {}
        for name in names:
            node = block if name == device else block / name
            require(not any((node / "holders").iterdir()), "dependent block device")
            number = block_id(node)
            require(number not in active_swap, "active swap")
            major, minor = map(int, number.split(":"))
            path = "/org/freedesktop/UDisks2/block_devices/" + name
            require(query(path, BLOCK, "DeviceNumber") == os.makedev(major, minor), "UDisks identity mismatch")
            require(query(path, BLOCK, "HintSystem") is False, "system disk")
            current_drive = query(path, BLOCK, "Drive")
            require(isinstance(current_drive, str) and current_drive.startswith("/org/freedesktop/UDisks2/drives/"),
                    "drive identity missing")
            if drive is None:
                drive = current_drive
                require(query(drive, DRIVE, "ConnectionBus") == "usb", "not USB")
                require(query(drive, DRIVE, "Removable") is True, "not removable")
                require(query(drive, DRIVE, "CanPowerOff") is True, "cannot safely power off")
                require(not query(drive, DRIVE, "SiblingId"), "shared UDisks drive")
            require(current_drive == drive, "partition drive mismatch")
            usage = query(path, BLOCK, "IdUsage")
            require(usage in ("", "filesystem"), "unsupported block usage")
            kernel = mounts.get(number, set())
            host = set(query(path, FS, "MountPoints")) if usage == "filesystem" else set()
            require(kernel == host, "mount evidence disagrees")
            require(all(approved_mount(point, user) for point in host), "not a removable-media mount")
            identity.append((name, number, alias(name, number)))
            mounted[name] = tuple(sorted(host))
        return {"identity": (parent, sequence, drive, tuple(identity)), "mounted": mounted,
                "aliases": {name: path for name, _, path in identity}}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        raise UnsafeUSB("USB evidence unavailable") from error
