"""Dev46: the owner's own virtual machines (libvirt user session, ``qemu:///session``) within a passkey grant.

Everything runs as the owner, never as root: session VMs cannot reach more than the owner already can. Targets are
domain names; operations: start, shutdown (ACPI), reboot, force-off, snapshot (create a named snapshot),
revert (to a named snapshot), status. Before start/revert the domain definition is checked and refused when it
passes host hardware through (``hostdev``, host USB/PCI, ``<qemu:commandline>``/``<qemu:capabilities>`` raw
options), uses a disk or filesystem source outside the owner's home or /var/lib/libvirt/images, or exposes the
graphical console beyond loopback. ``vm.list`` (GREEN read) lists session domains with state.
The fixed system lab (``dev-lab.*``) is unchanged and separate.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import xml.etree.ElementTree as ET

DOMAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
SNAPSHOT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
OPERATIONS = ("start", "shutdown", "reboot", "force-off", "snapshot", "revert", "status")
VIRSH = "/usr/bin/virsh"
URI = "qemu:///session"
MAX_OUTPUT = 262144


class VMError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def digest(name):
    return hashlib.sha256(("stynpilot-vm-v1:%s:%s" % (URI, name)).encode()).hexdigest()


def _env(uid):
    runtime = "/run/user/%d" % uid
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "XDG_RUNTIME_DIR": runtime, "HOME": os.path.expanduser("~"),
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=%s/bus" % runtime}


def virsh(uid, *argv, run=None, timeout=120):
    try:
        result = (run or subprocess.run)([VIRSH, "-q", "-c", URI, *argv], cwd="/", env=_env(uid),
                                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                         timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise VMError("vm_manager_unavailable") from None
    return result.returncode, (result.stdout or b"")[:MAX_OUTPUT].decode("utf-8", "replace")


def listing(uid, *, run=None):
    code, text = virsh(uid, "list", "--all", "--name", run=run)
    if code != 0:
        raise VMError("vm_manager_unavailable")
    rows = []
    for name in text.split():
        if DOMAIN.fullmatch(name):
            state = virsh(uid, "domstate", name, run=run)[1].strip()[:32]
            rows.append({"name": name, "state": state or "unknown"})
    return rows


def check_definition(xml_text, home):
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return ["vm_definition_unreadable"]
    problems = set()
    allowed = (os.path.realpath(home) + "/", "/var/lib/libvirt/images/")
    for element in root.iter():
        tag = element.tag.split("}")[-1]
        if tag == "hostdev" or (tag in ("commandline", "capabilities") and element.tag.startswith("{")):
            problems.add("vm_host_passthrough")
        if tag == "source" and element.get("file", element.get("dir")):
            path = os.path.realpath(element.get("file") or element.get("dir"))
            if not path.startswith(allowed):
                problems.add("vm_disk_outside_allowed_folders")
        if tag == "source" and element.get("dev"):
            problems.add("vm_host_block_device")
        if tag == "graphics":
            listen = element.get("listen") or ""
            for child in element:
                if child.tag == "listen":
                    listen = child.get("address", listen)
            if listen not in ("", "127.0.0.1", "::1", "localhost") and element.get("type") != "spice-unix":
                problems.add("vm_console_not_loopback")
    return sorted(problems)


def operate(uid, name, operation, snapshot=None, *, home=None, run=None):
    if not DOMAIN.fullmatch(name or "") or operation not in OPERATIONS:
        raise VMError("vm_request_invalid")
    if operation in ("snapshot", "revert") and not SNAPSHOT.fullmatch(snapshot or ""):
        raise VMError("vm_snapshot_name_invalid")
    if operation in ("start", "revert"):
        code, xml_text = virsh(uid, "dumpxml", "--inactive", name, run=run)
        if code != 0:
            raise VMError("vm_not_found")
        problems = check_definition(xml_text, home or os.path.expanduser("~"))
        if problems:
            return {"ok": False, "refused": problems}
    argv = {"start": ["start", name], "shutdown": ["shutdown", name], "reboot": ["reboot", name],
            "force-off": ["destroy", name], "status": ["domstate", "--reason", name],
            "snapshot": ["snapshot-create-as", name, snapshot, "--atomic"],
            "revert": ["snapshot-revert", name, snapshot]}[operation]
    code, text = virsh(uid, *argv, run=run, timeout=600)
    return {"ok": code == 0, "exit_code": code, "state": virsh(uid, "domstate", name, run=run)[1].strip()[:64],
            "detail": text.strip()[-400:] if operation == "status" else None}
