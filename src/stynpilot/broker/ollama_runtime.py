"""Dev45: owner-approved, root-held, content-addressed Ollama runtime and managed start for the fixed local service.

Review 80bbdfc B2/S1: the service must never be launched from a path the owner, an AI or another account could change
between approval and execution. So:

1. ``capture`` (GREEN) asks a transient helper running AS THE OWNER (the installer has ProtectHome=yes) to stream
   exactly ``bin/ollama`` and ``lib/ollama/**`` of a named release folder as a gzip tar. Root extracts it with the
   portable-bundle unpacker (regular files, directories and confined relative links only; bounded) into a root-owned
   folder named by its tree digest under ``RUNTIME_ROOT``. Nothing is launched.
2. The owner approves that exact tree digest and executable digest with a passkey (YELLOW). Approval stores the policy
   and starts the service.
3. ``start`` (GREEN within the policy) re-fingerprints the root-held tree, launches ONLY the exact fixed argv for that
   tree through the owner's user manager, then requires the unit's running MainPID executable to be that file.
   A running service that is not this exact runtime is reported, never adopted and never stopped.

Not persistent across boot by itself: a reboot needs one GREEN start (or the owner-service reconciler, when enabled).
Starting is not readiness: callers check ``local-ai.readiness``.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path

from .. import vault
from ..local_ai_readiness import ENV_REQUIRED, UNIT
from ..managed_activity import ActivityError

ACTION = "local_ai_runtime"
POLICY = "local-ai-runtime.json"
NAME = "stynpilot-local-ollama"
RUNTIME_ROOT = Path("/var/lib/stynpilot-runtimes/ollama")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
SOURCE = re.compile(r"/(?:[A-Za-z0-9._+-]+/){0,12}[A-Za-z0-9._+-]+\Z")
MAX_ARCHIVE = 8 << 30
HEADROOM = 2 << 30
KEEP_CANDIDATES = 2
LIMITS = ("MemoryHigh=7G", "MemoryMax=9G", "MemorySwapMax=0", "CPUQuota=400%", "TasksMax=128")
# The user manager's own environment is the owner's, but nothing in it may redirect what the fixed program loads.
UNSET = "LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT OLLAMA_RUNNERS_DIR OLLAMA_LIBRARY_PATH OLLAMA_MODELS_DIR OLLAMA_TMPDIR"
UNSAFE_SOURCES = ("/tmp", "/var/tmp", "/dev", "/proc", "/sys", "/run", "/mnt", "/media")

# Runs as the owner, read-only, no network. Streams only the fixed members; never follows the top-level names.
_STREAM = r"""
import os, stat, sys, tarfile
src = sys.argv[1]
try:
    top = os.lstat(src)
except OSError:
    sys.exit(43)
if not stat.S_ISDIR(top.st_mode): sys.exit(43)
exe = os.path.join(src, "bin", "ollama")
try:
    st = os.lstat(exe)
except OSError:
    sys.exit(44)
if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o100: sys.exit(44)
lib = os.path.join(src, "lib", "ollama")
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|gz", format=tarfile.PAX_FORMAT) as tar:
    def clean(info):
        info.uid = info.gid = 0; info.uname = info.gname = ""; info.mtime = 0
        return info if info.type in (tarfile.REGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE) else None
    tar.add(exe, arcname="bin/ollama", recursive=False, filter=clean)
    if os.path.lexists(lib):
        if not stat.S_ISDIR(os.lstat(lib).st_mode): sys.exit(45)
        tar.add(lib, arcname="lib/ollama", recursive=True, filter=clean)
"""


def _deny(code):
    raise ActivityError(code)


def check_source(path, *, forbidden=()):
    if type(path) is not str or not SOURCE.fullmatch(path) or os.path.normpath(path) != path:
        _deny("local_ai_runtime_path_invalid")
    if any(path == root or path.startswith(root + "/") for root in UNSAFE_SOURCES):
        _deny("local_ai_runtime_path_unsafe")
    for tree in forbidden:
        tree = os.path.normpath(tree)
        if path == tree or path.startswith(tree.rstrip("/") + "/"):
            _deny("local_ai_runtime_path_in_ai_writable_folder")
    return path


def stream_argv(uid, gid, source, unit):
    """The fixed owner helper. ProtectHome=read-only: it can read the owner's release folder, change nothing."""
    return ["/usr/bin/systemd-run", "--pipe", "--wait", "--collect", "--quiet", "--unit", unit,
            "--uid=" + str(uid), "--gid=" + str(gid), "-p", "RuntimeMaxSec=600", "-p", "TimeoutStopSec=5",
            "-p", "ProtectSystem=strict", "-p", "ProtectHome=read-only", "-p", "PrivateNetwork=yes",
            "-p", "PrivateTmp=yes", "-p", "NoNewPrivileges=yes", "-p", "CapabilityBoundingSet=",
            "-p", "RestrictAddressFamilies=AF_UNIX", "-p", "MemoryMax=256M", "-p", "TasksMax=16",
            "--", "/usr/bin/python3", "-IB", "-c", _STREAM, source]


def _usable(root):
    disk = os.statvfs(root)
    return min(MAX_ARCHIVE, disk.f_bavail * disk.f_frsize - HEADROOM)


def _ensure_root(root):
    for folder in (root.parent, root, root / ".staging"):
        folder.mkdir(mode=0o755 if folder.name != ".staging" else 0o700, exist_ok=True)
        info = os.lstat(folder)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022 or not os.path.isdir(folder) or os.path.islink(folder):
            _deny("local_ai_runtime_store_unsafe")


def capture(uid, gid, source, *, root=RUNTIME_ROOT, forbidden=(), popen=None, keep=()):
    """Copy an owner's Ollama release folder into the root-held store. Returns its digests and size; launches nothing."""
    from . import software_bundles
    from .software_profiles import ProfileError
    check_source(source, forbidden=forbidden)
    _ensure_root(root)
    token = secrets.token_hex(8)
    archive = root / ".staging" / (token + ".tgz")
    tree = root / ".staging" / (token + ".tree")
    try:
        usable = _usable(root)
        if usable <= 0:
            _deny("local_ai_runtime_disk_low")
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as out:
            proc = (popen or subprocess.Popen)(stream_argv(uid, gid, source, "stynpilot-runtime-capture-" + token), cwd="/", env=env,
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            written = 0
            try:
                for block in iter(lambda: proc.stdout.read(1 << 20), b""):
                    written += len(block)
                    if written > usable:
                        proc.kill()
                        _deny("local_ai_runtime_too_large")
                    out.write(block)
                code = proc.wait(timeout=630)
            finally:
                if proc.poll() is None:
                    proc.kill()
            out.flush()
            os.fsync(out.fileno())
        if code != 0:
            _deny({43: "local_ai_runtime_source_not_a_folder", 44: "local_ai_runtime_executable_missing",
                   45: "local_ai_runtime_library_unsafe"}.get(code, "local_ai_runtime_capture_failed"))
        try:
            digest = software_bundles.unpack(archive, tree, "bin/ollama", usable_bytes=usable)
        except ProfileError as error:
            _deny("local_ai_runtime_" + error.code.removeprefix("software_"))
        os.chmod(tree, 0o755)
        files, size = 0, 0
        for parent, _, names in os.walk(tree, followlinks=False):
            for name in names:
                info = os.lstat(os.path.join(parent, name))
                if os.path.isfile(os.path.join(parent, name)) and not os.path.islink(os.path.join(parent, name)):
                    files, size = files + 1, size + info.st_size
        with open(tree / "bin" / "ollama", "rb") as exe:
            executable = hashlib.file_digest(exe, "sha256").hexdigest()
        final = root / digest
        if final.exists():
            shutil.rmtree(tree)
        else:
            os.rename(tree, final)
        _prune(root, keep=set(keep) | {digest})
        return {"tree_sha256": digest, "executable_sha256": executable, "files": files, "bytes": size}
    except (OSError, subprocess.SubprocessError):
        _deny("local_ai_runtime_capture_failed")
    finally:
        for leftover in (archive, tree):
            if leftover.is_dir() and not leftover.is_symlink():
                shutil.rmtree(leftover, ignore_errors=True)
            elif os.path.lexists(leftover):
                os.unlink(leftover)


def _prune(root, *, keep):
    """Unapproved candidates are disposable copies; keep the newest few and every protected digest."""
    candidates = sorted((p for p in root.iterdir() if SHA256.fullmatch(p.name) and p.name not in keep),
                        key=lambda p: p.stat().st_mtime, reverse=True)
    for stale in candidates[KEEP_CANDIDATES:]:
        shutil.rmtree(stale, ignore_errors=True)


def verify_tree(digest, *, root=RUNTIME_ROOT, executable=None):
    """Return the exact executable path of an intact root-held runtime, else refuse."""
    from . import software_bundles
    from .software_profiles import ProfileError
    if type(digest) is not str or not SHA256.fullmatch(digest):
        _deny("local_ai_runtime_invalid")
    tree = root / digest
    try:
        if software_bundles.fingerprint(tree) != digest:
            _deny("local_ai_runtime_bytes_changed")
        exe = tree / "bin" / "ollama"
        if executable is not None:
            with open(exe, "rb") as handle:
                if hashlib.file_digest(handle, "sha256").hexdigest() != executable:
                    _deny("local_ai_runtime_bytes_changed")
    except ProfileError:
        _deny("local_ai_runtime_bytes_changed")
    except OSError:
        _deny("local_ai_runtime_missing")
    return str(exe)


def read_policy(state):
    path = Path(state) / POLICY
    if not os.path.lexists(path):
        return None
    try:
        data = json.loads(vault._read_private(path, 4096))
    except (OSError, ValueError, vault.VaultError):
        _deny("local_ai_runtime_policy_unreadable")
    if (type(data) is not dict or set(data) != {"request_id", "tree_sha256", "executable_sha256", "granted_at"}
            or not all(SHA256.fullmatch(str(data[k])) for k in ("request_id", "tree_sha256", "executable_sha256"))
            or type(data["granted_at"]) is not int):
        _deny("local_ai_runtime_policy_unreadable")   # includes the 80bbdfc path-based format: re-approve
    return data


def write_policy(state, request_id, tree, executable, *, clock=time.time):
    vault._write_atomic(Path(state), POLICY, json.dumps(
        {"request_id": request_id, "tree_sha256": tree, "executable_sha256": executable, "granted_at": int(clock())},
        sort_keys=True).encode("ascii"))


def remove_policy(state):
    try:
        os.unlink(Path(state) / POLICY)
    except FileNotFoundError:
        return False
    vault._fsync_dir(Path(state))
    return True


def start_argv(executable, limits=None):
    """``limits`` (Dev67, resource_plan.local_ai_limits) sizes the unit; None keeps the reviewed fixed LIMITS."""
    if limits is None:
        properties = LIMITS
    else:
        from .. import resource_plan
        properties = resource_plan.local_ai_properties(limits)
    argv = ["/usr/bin/systemd-run", "--user", "--unit=" + UNIT, "--description=StyNpilot local Ollama",
            "--property=KillMode=control-group", "--property=TimeoutStopSec=30",
            "--property=UnsetEnvironment=" + UNSET]
    argv += ["--property=" + limit for limit in properties]
    argv += ["--setenv=%s=%s" % (key.decode(), value.decode()) for key, value in sorted(ENV_REQUIRED.items())]
    return argv + ["--", executable, "serve"]


_SIZED = re.compile(r"--property=MemoryHigh=([1-9][0-9]{0,6})([MG])\0--property=MemoryMax=([1-9][0-9]{0,6})([MG])\0"
                    r"--property=MemorySwapMax=0\0--property=CPUQuota=([1-9][0-9]{0,3})00%\0"
                    r"--property=TasksMax=([1-9][0-9]{0,3})\Z")


def sized_limits(argv, *, ceilings=None):
    """The policy-sized limits inside a launch argv, or None unless every one parses exactly and stays inside the
    hardware ceilings (memory <= RAM - 2 GiB, high <= max, cores <= CPUs, swap off, tasks <= 128)."""
    props = [a for a in argv if re.match(r"--property=(MemoryHigh|MemoryMax|MemorySwapMax|CPUQuota|TasksMax)=", a)]
    found = _SIZED.fullmatch("\0".join(props)) if len(props) == 5 else None
    if found is None:
        return None
    raw_high, unit_high, raw_memory, unit_memory, raw_cores, raw_tasks = found.groups()
    high = int(raw_high) * (1024 if unit_high == "G" else 1)
    memory = int(raw_memory) * (1024 if unit_memory == "G" else 1)
    cores, tasks = int(raw_cores), int(raw_tasks)
    if ceilings is None:
        from .. import resource_plan
        ceilings = resource_plan.local_ai_ceilings()
    if not (high <= memory and memory << 20 <= ceilings["memory"] and high << 20 <= ceilings["high"]
            and cores <= ceilings["cpu"] and tasks <= ceilings["tasks"]):
        return None
    return {"memory_max_mb": memory, "memory_high_mb": high, "cpu_cores": cores, "tasks_max": tasks}


def launch_allowed(argv, *, root=RUNTIME_ROOT, ceilings=None):
    """Exactly one fixed argv shape per root-held runtime; nothing else may be launched through the owner helper.
    Dev67: the five limit values may be policy-sized, each bounded by the hardware ceilings; the rest is exact."""
    if type(argv) is not list or len(argv) < 3 or argv[-1] != "serve" or any(type(a) is not str for a in argv):
        return False
    exe = argv[-2]
    match = re.fullmatch(re.escape(str(root)) + r"/([0-9a-f]{64})/bin/ollama", exe)
    if match is None:
        return False
    # Review 6506a3e: no shortcut for the reviewed fixed argv; its five values are checked against the current
    # hardware ceilings like any other (unknown facts fall back to exactly the reviewed 7G/9G/4-core ceilings).
    limits = sized_limits(argv, ceilings=ceilings)
    return limits is not None and argv == start_argv(exe, limits)


def unit_state(show):
    fields = dict(line.split("=", 1) for line in show.splitlines() if "=" in line)
    load, active = fields.get("LoadState"), fields.get("ActiveState")
    if load not in ("loaded", "not-found") or active not in (
            "active", "inactive", "failed", "activating", "deactivating", "reloading"):
        _deny("local_ai_runtime_state_unverified")
    return {"load": load, "active": active}


SHOW = ["show", "--no-pager", "--property=LoadState,ActiveState", UNIT]


def start(policy, *, systemctl, launch, identity, claim_held, paused, root=RUNTIME_ROOT,
          sleep=time.sleep, wait=10.0, limits=None):
    """Start the fixed unit from the approved root-held runtime and prove what actually runs.

    ``systemctl(argv)``/``launch(argv)`` run as the owner; ``identity()`` returns the running unit's MainPID
    executable path as root sees it (or None).
    """
    if policy is None:
        _deny("local_ai_runtime_not_approved")
    if paused:
        _deny("delegated_automation_paused")
    exe = verify_tree(policy["tree_sha256"], root=root, executable=policy["executable_sha256"])
    state = unit_state(systemctl(SHOW))
    if state["active"] in ("active", "activating", "reloading"):
        running = identity()
        if running != exe:
            _deny("local_ai_runtime_unmanaged_instance_running")
        return {"started": False, "already_running": True, "managed": True, **state}
    if claim_held:
        _deny("managed_activity_busy")
    if state["active"] == "deactivating":
        _deny("local_ai_runtime_stopping")
    if state["load"] == "loaded" and state["active"] == "failed":
        systemctl(["reset-failed", UNIT])
    argv = start_argv(exe, limits)
    if not launch_allowed(argv, root=root):
        _deny("local_ai_runtime_invalid")
    launch(argv)
    waited = 0.0
    while True:
        after = unit_state(systemctl(SHOW))
        running = identity() if after["active"] == "active" else None
        if running == exe:
            return {"started": True, "already_running": False, "managed": True, **after,
                    "next": "Check local-ai.readiness; the model loads on the first request."}
        if running is not None or after["active"] in ("failed", "inactive") or waited >= wait:
            break
        sleep(0.25)
        waited += 0.25
    if after["active"] in ("active", "activating"):
        systemctl(["stop", UNIT])                      # our own launch did not prove its identity
    _deny("local_ai_runtime_identity_unverified" if after["active"] in ("active", "activating")
          else "local_ai_runtime_start_failed")


def describe(digest, *, root=RUNTIME_ROOT):
    """File count and bytes of a root-held runtime, for the owner's approval page."""
    files = size = 0
    for parent, _, names in os.walk(root / digest, followlinks=False):
        for name in names:
            path = os.path.join(parent, name)
            if not os.path.islink(path):
                files, size = files + 1, size + os.lstat(path).st_size
    return {"files": files, "bytes": size}


def running_executable(show, *, proc=Path("/proc")):
    """Root-side: the MainPID's executable from ``systemctl --user show --property=MainPID UNIT`` output."""
    fields = dict(line.split("=", 1) for line in show.splitlines() if "=" in line)
    pid = fields.get("MainPID", "")
    if not re.fullmatch(r"[1-9][0-9]{0,9}", pid) or pid == "1":
        return None
    try:
        return os.readlink(proc / pid / "exe")
    except OSError:
        return None
