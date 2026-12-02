"""Dev61: USB device management. ``usb.devices`` (GREEN read) lists what is plugged in, with the removable drives
and where they are mounted; ``usb.eject`` (GREEN) safely unmounts and powers off ONE removable USB drive so it can be
unplugged.

Eject goes through udisks (the same service the desktop's "safely remove" uses): it refuses while a file on the drive
is open, so nothing is cut off mid-write. Only drives the kernel marks removable AND that sit on the USB bus qualify,
and never a drive holding the running system (/, /boot, /home, /usr, /var or swap). No formatting, no partitioning,
no writes to the drive.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from . import usb_eject_safety
from .hardware_inventory import _entries, _read, _text, usb as usb_devices

UDISKSCTL = "/usr/bin/udisksctl"
DISK = re.compile(r"sd[a-z]{1,2}\Z")
PROTECTED_MOUNTS = ("/", "/boot", "/boot/efi", "/home", "/usr", "/var")
CLASSES = {"00": "per-interface", "01": "audio", "02": "communications", "03": "input (keyboard/mouse/controller)",
           "07": "printer", "08": "storage", "09": "hub", "0a": "communications data", "0e": "video", "e0": "wireless",
           "ef": "miscellaneous", "ff": "vendor-specific"}


class USBError(Exception):
    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code, self.detail = code, detail


def _mounts(proc_root="/proc"):
    found = {}
    text = _read(Path(proc_root) / "self/mounts", 262144) or ""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith("/dev/"):
            point = parts[1].replace("\\040", " ")
            found.setdefault(parts[0][5:], []).append(point)
    return found


def _swaps(proc_root="/proc"):
    text = _read(Path(proc_root) / "swaps", 16384) or ""
    return {line.split()[0][5:] for line in text.splitlines()[1:] if line.startswith("/dev/")}


def drives(sys_root="/sys", proc_root="/proc"):
    """Removable USB block devices with their partitions and mount points."""
    mounts, swaps, out = _mounts(proc_root), _swaps(proc_root), []
    for block in _entries(Path(sys_root) / "block", "sd*"):
        if not DISK.fullmatch(block.name):
            continue
        try:
            device_path = os.path.realpath(block / "device")
        except OSError:
            continue
        on_usb = "/usb" in device_path
        removable = _read(block / "removable") == "1"
        sectors = _read(block / "size")
        parts = []
        for part in _entries(block, block.name + "*"):
            if re.fullmatch(re.escape(block.name) + r"[0-9]{1,3}", part.name):
                parts.append({"name": part.name, "mounted_at": mounts.get(part.name, []),
                              "swap": part.name in swaps})
        whole = {"name": block.name, "mounted_at": mounts.get(block.name, []), "swap": block.name in swaps}
        everything = [whole] + parts
        holds_system = any(point in PROTECTED_MOUNTS for item in everything for point in item["mounted_at"]) or any(
            item["swap"] for item in everything)
        out.append({"device": block.name, "usb": on_usb, "removable": removable,
                    "size_gb": round(int(sectors) * 512 / 1e9, 1) if sectors and sectors.isdigit() else None,
                    "model": _text(_read(block / "device/model")), "vendor": _text(_read(block / "device/vendor")),
                    "mounted_at": whole["mounted_at"], "partitions": parts, "holds_system": holds_system,
                    "ejectable": on_usb and removable and not holds_system})
    return out


def devices(sys_root="/sys", proc_root="/proc"):
    listed = []
    for item in usb_devices(sys_root):
        code = (item.get("class") or "").lower()
        listed.append({**item, "kind": CLASSES.get(code, "see interfaces" if code == "00" else code or None)})
    return {"devices": listed, "drives": drives(sys_root, proc_root),
            "note": "usb.eject device=sdX requires additional stable USB identity, mount and UDisks proof; busy or ambiguous devices are refused."}


def eject(device, *, sys_root="/sys", proc_root="/proc", run=None, prove=usb_eject_safety.prove):
    if type(device) is not str or not DISK.fullmatch(device):
        raise USBError("usb_device_invalid")
    match = [d for d in drives(sys_root, proc_root) if d["device"] == device]
    if not match:
        raise USBError("usb_device_not_found")
    drive = match[0]
    if not drive["ejectable"]:
        raise USBError("usb_device_not_ejectable")
    if not os.access(UDISKSCTL, os.X_OK):
        raise USBError("usb_eject_tool_missing")
    runner = run or subprocess.run
    unmounted = []

    def verify():
        try:
            return prove(device, sys_root=sys_root, proc_root=proc_root)
        except usb_eject_safety.UnsafeUSB as error:
            raise USBError("usb_safety_evidence_unavailable", str(error) + "; already unmounted: " + ", ".join(unmounted)) from None

    initial = verify()
    remaining = dict(initial["mounted"])

    def revalidate():
        current = verify()
        if current["identity"] != initial["identity"] or current["mounted"] != remaining:
            raise USBError("usb_device_changed", "Already unmounted: " + ", ".join(unmounted))
        return current

    def call(*argv):
        try:
            done = runner([UDISKSCTL, *argv, "--no-user-interaction"], cwd="/", stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=60, check=False,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        except (OSError, subprocess.SubprocessError):
            raise USBError("usb_eject_failed", "Already unmounted: " + ", ".join(unmounted)) from None
        if done.returncode != 0:
            text = " ".join((done.stderr or b"").decode("utf-8", "replace").split())[-200:]
            busy = "busy" in text.lower() or "target is busy" in text.lower()
            raise USBError("usb_device_busy" if busy else "usb_eject_failed", (text or "") + "; already unmounted: " + ", ".join(unmounted))

    for name, points in initial["mounted"].items():
        if points:
            current = revalidate()
            call("unmount", "-b", current["aliases"][name])
            unmounted.append(name)
            remaining[name] = ()
            revalidate()
    current = revalidate()
    call("power-off", "-b", current["aliases"][device])
    return {"ok": True, "device": device, "unmounted": unmounted, "powered_off": True,
            "note": "Safe to unplug. Plug it back in to use it again."}
