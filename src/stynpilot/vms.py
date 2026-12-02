"""Dev46: the owner's own virtual machines (libvirt user session, ``qemu:///session``) within a passkey grant.

Everything runs as the owner, never as root: session VMs cannot reach more than the owner already can. Targets are
domain names; operations: start, shutdown (ACPI), reboot, force-off, snapshot (create a named snapshot),
revert (to a named snapshot), status; Dev59: create / delete a small DISPOSABLE test machine (name ``sp-...``,
StyNpilot's fixed template, its own disk in the owner's home, no network, no display), and delete only removes
machines StyNpilot created. Before start/revert the domain definition is checked and refused when it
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
OPERATIONS = ("start", "shutdown", "reboot", "force-off", "snapshot", "revert", "status", "create", "delete")
VIRSH = "/usr/bin/virsh"
QEMU_IMG = "/usr/bin/qemu-img"
DAEMONS = ("/usr/sbin/virtqemud", "/usr/sbin/libvirtd")
SESSION_UNIT = "stynpilot-libvirt-session.service"
URI = "qemu:///session"
MAX_OUTPUT = 262144
TEST_PREFIX = "sp-"
MARKER = "https://stynpilot.invalid/vm/test/1"
DISK_MB = 64
MEMORY_MB = 256


class VMError(Exception):
    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code = code
        self.detail = detail


def _clean(text, home):
    """A short, non-identifying diagnostic: the tail of a libvirt message, with the home folder hidden."""
    text = " ".join((text or "").split())[-240:]
    return text.replace(os.path.realpath(home), "~").replace(home, "~") if home else text


def digest(name):
    return hashlib.sha256(("stynpilot-vm-v1:%s:%s" % (URI, name)).encode()).hexdigest()


def _env(uid):
    runtime = "/run/user/%d" % uid
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "XDG_RUNTIME_DIR": runtime, "HOME": os.path.expanduser("~"),
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=%s/bus" % runtime}


SOCKETS = (("virtqemud-sock", "/usr/sbin/virtqemud"), ("libvirt-sock", "/usr/sbin/libvirtd"))


def _live(path):
    """A socket file is only usable when something answers on it: a daemon that died (for example one virsh auto-started
    inside the sandboxed owner service) leaves its socket behind, and connecting to it is refused."""
    import socket
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(2)
    try:
        probe.connect(path)
        return True
    except OSError:
        return False
    finally:
        probe.close()


def _client_socket(uid):
    """The socket the libvirt client will use for qemu:///session: like libvirt's own 'auto' mode, the per-driver
    virtqemud socket if its file exists, otherwise the legacy libvirtd one; None when neither exists."""
    runtime = "/run/user/%d/libvirt/" % uid
    for name, daemon in SOCKETS:
        if os.path.exists(runtime + name):
            return runtime + name, daemon
    return None, None


def _socket_ready(uid):
    path, _ = _client_socket(uid)
    return bool(path) and _live(path)


def _pick_daemon(uid):
    """Start the daemon that serves the socket the client will pick (it replaces a stale socket file itself when it
    binds); with no socket yet, prefer the legacy libvirtd, whose socket the client also finds."""
    _, wanted = _client_socket(uid)
    for path in (wanted, DAEMONS[1], DAEMONS[0]):
        if path and os.access(path, os.X_OK):
            return path
    return None


def prerequisites():
    return {"qemu_img": os.access(QEMU_IMG, os.X_OK), "kvm": os.access("/dev/kvm", os.R_OK | os.W_OK),
            "daemons": [path for path in DAEMONS if os.access(path, os.X_OK)]}


def _unit_state(uid, run):
    try:
        result = (run or subprocess.run)(["/usr/bin/systemctl", "--user", "show", "--property=ActiveState,Result",
                                          SESSION_UNIT], cwd="/", env=_env(uid), stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=False)
        return " ".join((result.stdout or b"").decode("utf-8", "replace").split())[:120]
    except (OSError, subprocess.SubprocessError):
        return ""


def ensure_session(uid, *, run=None, wait=10.0, sleep=None):
    """Dev59: the libvirt session daemon in its own unit of the owner's user manager. ``virsh`` would otherwise try to
    auto-start it inside the sandboxed owner service (read-only home: it cannot create its state there, and it would
    die with the calling process), which live Dev58 reported as vm_manager_unavailable. Running machines belong to
    that daemon, so it is a persistent user unit, never a child of a request."""
    import time
    if _socket_ready(uid):
        return
    daemon = _pick_daemon(uid)
    if daemon is None:
        raise VMError("vm_manager_not_installed")
    runner = run or subprocess.run
    try:
        # KillMode=process: if the unit is ever stopped or restarted, running guests (qemu, same cgroup) survive and
        # the next daemon reconnects to them.
        runner(["/usr/bin/systemd-run", "--user", "--quiet", "--collect", "--unit=" + SESSION_UNIT,
                "--property=Restart=on-failure", "--property=KillMode=process", "--", daemon], cwd="/", env=_env(uid),
               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        raise VMError("vm_manager_unavailable", "could not start the session service") from None
    pause = sleep or time.sleep
    for _ in range(int(wait / 0.25)):
        if _socket_ready(uid):
            return
        pause(0.25)
    raise VMError("vm_manager_unavailable", "%s did not answer on its socket (unit %s: %s)"
                  % (os.path.basename(daemon), SESSION_UNIT, _unit_state(uid, run) or "unknown"))


def virsh(uid, *argv, run=None, timeout=120, detail=False):
    try:
        result = (run or subprocess.run)([VIRSH, "-q", "-c", URI, *argv], cwd="/", env=_env(uid),
                                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                         timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise VMError("vm_manager_unavailable") from None
    out = (result.stdout or b"")[:MAX_OUTPUT].decode("utf-8", "replace")
    if detail:
        return result.returncode, out, _clean((getattr(result, "stderr", None) or b"")[-4096:].decode("utf-8", "replace"),
                                              os.path.expanduser("~"))
    return result.returncode, out


def listing(uid, *, run=None):
    ensure_session(uid, run=run)
    code, text, why = virsh(uid, "list", "--all", "--name", run=run, detail=True)
    if code != 0:
        raise VMError("vm_manager_unavailable", why)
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


def _test_disk(home, name):
    # Inside the owner service's own writable state folder (the service may write nowhere else in the home).
    return os.path.join(home, ".local", "state", "stynpilot", "vms", name + ".qcow2")


def test_definition(name, disk, kvm):
    """StyNpilot's fixed template for a disposable test machine: one small disk in the owner's home, no network
    interface, no graphical console (serial only), no host devices."""
    from xml.sax.saxutils import escape
    return ("<domain type='%s'><name>%s</name>"
            "<metadata><stynpilot:test xmlns:stynpilot='%s'/></metadata>"
            "<memory unit='MiB'>%d</memory><vcpu>1</vcpu>"
            "<os><type arch='x86_64' machine='q35'>hvm</type><boot dev='hd'/></os>"
            "<devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/>"
            "<source file='%s'/><target dev='vda' bus='virtio'/></disk>"
            "<serial type='pty'/><console type='pty'/></devices></domain>"
            % ("kvm" if kvm else "qemu", escape(name), MARKER, MEMORY_MB, escape(disk)))


def _is_test_machine(uid, name, run):
    code, xml_text = virsh(uid, "dumpxml", "--inactive", name, run=run)
    if code != 0:
        raise VMError("vm_not_found")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return False
    return any(child.tag == "{%s}test" % MARKER for meta in root.iter("metadata") for child in meta)


def _create(uid, name, home, run):
    if not name.startswith(TEST_PREFIX):
        raise VMError("vm_test_name_must_start_with_sp")
    if not os.access(QEMU_IMG, os.X_OK):
        raise VMError("vm_disk_tool_missing")
    if virsh(uid, "domstate", name, run=run)[0] == 0:
        raise VMError("vm_already_exists")
    disk = _test_disk(home, name)
    if os.path.lexists(disk):
        raise VMError("vm_test_disk_exists")
    os.makedirs(os.path.dirname(disk), mode=0o700, exist_ok=True)
    runner = run or subprocess.run
    made = runner([QEMU_IMG, "create", "-q", "-f", "qcow2", disk, "%dM" % DISK_MB], cwd="/", env=_env(uid),
                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=False)
    if made.returncode != 0:
        raise VMError("vm_test_disk_failed")
    import tempfile
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    with tempfile.NamedTemporaryFile("w", prefix="stynpilot-vm-", suffix=".xml", delete=False) as handle:
        handle.write(test_definition(name, disk, kvm))
        path = handle.name
    try:
        code, _, why = virsh(uid, "define", path, run=run, detail=True)
    finally:
        os.unlink(path)
    if code != 0:
        os.unlink(disk)
        raise VMError("vm_define_failed", why)
    return {"ok": True, "created": name, "disk_mb": DISK_MB, "memory_mb": MEMORY_MB, "accelerated": kvm}


def _delete(uid, name, home, run):
    if not name.startswith(TEST_PREFIX) or not _is_test_machine(uid, name, run):
        raise VMError("vm_delete_only_stynpilot_test_machines")
    if virsh(uid, "domstate", name, run=run)[1].strip() not in ("shut off", ""):
        virsh(uid, "destroy", name, run=run)
    code, _, why = virsh(uid, "undefine", "--snapshots-metadata", name, run=run, detail=True)
    if code != 0:
        raise VMError("vm_delete_failed", why)
    disk = _test_disk(home, name)
    if os.path.isfile(disk) and not os.path.islink(disk):
        os.unlink(disk)
    return {"ok": True, "deleted": name}


def operate(uid, name, operation, snapshot=None, *, home=None, run=None):
    if not DOMAIN.fullmatch(name or "") or operation not in OPERATIONS:
        raise VMError("vm_request_invalid")
    if operation in ("snapshot", "revert") and not SNAPSHOT.fullmatch(snapshot or ""):
        raise VMError("vm_snapshot_name_invalid")
    ensure_session(uid, run=run)
    home = home or os.path.expanduser("~")
    if operation == "create":
        return _create(uid, name, home, run)
    if operation == "delete":
        return _delete(uid, name, home, run)
    if operation in ("start", "revert"):
        code, xml_text = virsh(uid, "dumpxml", "--inactive", name, run=run)
        if code != 0:
            raise VMError("vm_not_found")
        problems = check_definition(xml_text, home)
        if problems:
            return {"ok": False, "refused": problems}
    argv = {"start": ["start", name], "shutdown": ["shutdown", name], "reboot": ["reboot", name],
            "force-off": ["destroy", name], "status": ["domstate", "--reason", name],
            "snapshot": ["snapshot-create-as", name, snapshot, "--atomic"],
            "revert": ["snapshot-revert", name, snapshot]}[operation]
    code, text, why = virsh(uid, *argv, run=run, timeout=600, detail=True)
    return {"ok": code == 0, "exit_code": code, "state": virsh(uid, "domstate", name, run=run)[1].strip()[:64],
            "detail": text.strip()[-400:] if operation == "status" else (why or None) if code else None}
