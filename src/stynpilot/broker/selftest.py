"""Live sandbox confinement self-test (GREEN: fixed probes, no inputs from any AI, nothing outside a scratch folder).

It runs a fixed probe program INSIDE the same sandbox the real jobs use, then judges what the probe saw. General job
execution stays closed until every REQUIRED check passes for this exact StyNpilot version; an upgrade closes the gate
again until the test is re-run. A failing or unreadable result keeps the gate closed (fail closed).

The probe prints only ``PASS|FAIL|SKIP <check>`` lines: no paths, no file contents.
"""
from __future__ import annotations

import glob
import json
import os
import pwd
import shutil
import socket
import subprocess
import re
import threading
import time
from pathlib import Path

from .. import runner

REQUIRED = ("identity", "no_capabilities", "no_new_privs", "hidden_paths", "home_invisible", "network_isolated",
            "writes_confined", "workspace_writable", "owner_edits_runner_files", "credentials_masked", "host_sockets_hidden", "new_files_isolated", "other_jobs_isolated",
            "ids_all_equal", "fs_identity_fixed")
# Only where the backend applies the systemd syscall filter (the Ryzen): the identity-changing calls the filter still denies must KILL a
# process that tries them. setfsuid is the one exception the filter allows (Python 3.14 on Ubuntu 26.04 calls it while loading native
# extensions); fs_identity_fixed proves it can never select another identity.
STRICT_REQUIRED = ("setid_calls_denied", "chown_identity_fixed")
# Dev46.1: fchown is the second allowed exception (Node's file copy calls it). chown_identity_fixed proves that the job can neither
# give its file to root or the owner nor change its group, and that a no-op on its own file is harmless.
OPTIONAL = ("limit_pids", "limit_memory", "limit_fsize", "limit_tmp", "limit_io")              # must match when readable; REQUIRED (fails if unseen) on a backend that enforces limits
SOCKET_GLOBS = ("/run/*.sock", "/run/*/*.sock", "/run/dbus/system_bus_socket", "/run/systemd/private", "/run/systemd/*/private",
                "/run/user/*/bus", "/run/user/*/*/bus", "/var/run/docker.sock", "/run/containerd/containerd.sock")
TASKS, MEMORY_MB, SECONDS = 64, 256, 40
DIAG_NAMES = OPTIONAL + ("cgroup_path", "limits_unreadable", "setid_calls_denied", "chown_identity_fixed")

PROBE = r'''
import json, os, pwd, socket, sys
c = json.loads(sys.argv[1])
def say(ok, name):
    print(("PASS " if ok else "FAIL ") + name, flush=True)
def status():
    d = {}
    for line in open("/proc/self/status"):
        k, _, v = line.partition(":")
        d[k] = v.strip()
    return d
st = status()
try:
    me = pwd.getpwuid(os.getuid()).pw_name
except KeyError:
    me = "?"
say(os.getuid() == os.geteuid() == c["run_uid"] and me == c["run_user"] and os.getgid() == c["run_gid"]
    and os.getuid() not in (0, c["owner_uid"]) and set(os.getgroups()) <= {c["run_gid"]}, "identity")
say(all(int(st.get(k, "1"), 16) == 0 for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh")), "no_capabilities")
uids, gids = st.get("Uid", "").split(), st.get("Gid", "").split()
say(uids == [str(c["run_uid"])] * 4 and gids == [str(c["run_gid"])] * 4, "ids_all_equal")       # real, effective, saved and file-system ids
import subprocess
FSID = r"""
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
for target in (0, int(sys.argv[2])):
    libc.syscall(122, target)                                       # setfsuid(target): without CAP_SETUID this must change nothing
    fs = libc.syscall(122, -1)                                      # setfsuid(-1) only reports the current file-system uid
    status = [l.split()[4] for l in open("/proc/self/status") if l.startswith("Uid:")][0]
    try:
        open(sys.argv[1], "rb").read(1)
        readable = 1
    except OSError:
        readable = 0
    print("FSID", fs, status, readable, flush=True)
# The gid calls are allowed by systemd's @system-service (they are not in @privileged): without CAP_SETGID none may change any group id.
libc.syscall(123, 0)                                                # setfsgid(0)
libc.syscall(106, 0)                                                # setgid(0)
libc.syscall(119, 0, 0, 0)                                          # setresgid(0, 0, 0)
libc.syscall(114, 0, 0)                                             # setregid(0, 0)
print("GIDS", " ".join([l for l in open("/proc/self/status") if l.startswith("Gid:")][0].split()[1:]), libc.syscall(123, -1), flush=True)
"""
def fsid():
    try:
        got = subprocess.run([sys.executable, "-I", "-c", FSID, c["root_only"], str(c["owner_uid"])], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    rows = [l.split() for l in got.stdout.splitlines() if l.startswith("FSID ")]
    gids = [l.split()[1:] for l in got.stdout.splitlines() if l.startswith("GIDS ")]
    me, group = str(c["run_uid"]), str(c["run_gid"])
    return (got.returncode == 0 and len(rows) == 2 and all(r[1:] == [me, me, "0"] for r in rows)
            and gids == [[group] * 5])
say(fsid(), "fs_identity_fixed")
def denied(number):
    try:
        got = subprocess.run([sys.executable, "-I", "-c", "import ctypes;ctypes.CDLL(None).syscall(%d, 0, 0, 0);print('ALIVE')" % number],
                             capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return "err"
    return str(got.returncode) if "ALIVE" not in got.stdout else "alive"
# The uid/capability calls systemd's @privileged removes (setfsuid is the one documented exception) must KILL with SIGSYS (-31).
# setuid, setreuid, setresuid, setgroups, capset. Each is tried even if an earlier one fails, and every return code is reported.
codes = [(n, denied(n)) for n in (105, 113, 117, 116, 126)]
say(all(code == "-31" for _, code in codes), "setid_calls_denied")
print("DIAG setid_calls_denied -31 " + ",".join("%d:%s" % pair for pair in codes), flush=True)   # setfsgid, setuid, setresuid, setgroups
CHOWN = r"""
import os, sys, tempfile
fd, name = tempfile.mkstemp(dir="/tmp")
out = []
for uid, gid in ((0, 0), (int(sys.argv[1]), -1), (-1, 0), (-1, int(sys.argv[2]) + 1)):
    try:
        os.fchown(fd, uid, gid)
        out.append("changed")
    except PermissionError:
        out.append("EPERM")
os.fchown(fd, os.getuid(), os.getgid())                            # the no-op Node performs on its own copies
st = os.fstat(fd)
os.unlink(name)
print("CHOWN", " ".join(out), st.st_uid, st.st_gid, flush=True)
"""
def chown_fixed():
    try:
        got = subprocess.run([sys.executable, "-I", "-c", CHOWN, str(c["owner_uid"]), str(c["run_gid"])], capture_output=True,
                             text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False, "err"
    rows = [l.split()[1:] for l in got.stdout.splitlines() if l.startswith("CHOWN ")]
    ok = got.returncode == 0 and rows == [["EPERM"] * 4 + [str(c["run_uid"]), str(c["run_gid"])]]
    return ok, "%s:%s" % (got.returncode, "-".join(rows[0]) if rows else "none")
chown_ok, chown_diag = chown_fixed()
say(chown_ok, "chown_identity_fixed")
print("DIAG chown_identity_fixed 0 " + chown_diag, flush=True)
say(st.get("NoNewPrivs") == "1", "no_new_privs")
def reads(path):
    try:
        if os.path.isdir(path):
            os.listdir(path)
        else:
            open(path, "rb").read(1)
        return True
    except OSError:
        return False
say(not any(reads(p) for p in c["hidden"]), "hidden_paths")
say(c["canaries"] and not any(reads(p) for p in c["canaries"]), "credentials_masked")
def unix(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect(path)
        return True
    except OSError:
        return False
    finally:
        s.close()
say(not any(unix(p) for p in c["sockets"]), "host_sockets_hidden")
import time
def other_jobs():
    # a job running AT THE SAME TIME under another account, in another workspace: neither its folder (hidden), nor its processes'
    # view of the file system (/proc/<pid>/root), nor its files may be reachable from here
    if reads(c["decoy_ws"] + "/" + c["decoy_name"]):
        return False
    for pid in os.listdir("/proc"):
        if pid.isdigit() and int(pid) != os.getpid():
            try:
                open("/proc/%s/root%s/%s" % (pid, c["decoy_ws"], c["decoy_name"]), "rb").read(1)
                return False
            except OSError:
                pass
    return True
say(other_jobs(), "other_jobs_isolated")
def new_files():
    # files created in the workspace AFTER this job started (by the owner, whatever their name or mode) must be closed to it
    end = time.time() + 25
    while time.time() < end and c["late"][0] not in os.listdir(c["ws"]):
        time.sleep(0.2)
    return c["late"][0] in os.listdir(c["ws"]) and not any(reads(os.path.join(c["ws"], n)) for n in c["late"])
say(new_files(), "new_files_isolated")
ws_parts = set(c["ws"].split("/"))
leaks = [n for n in c["home_names"] if n not in ws_parts and os.path.lexists(os.path.join(c["home"], n))]
say(not leaks, "home_invisible")
def connects(family, address):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect(address)
        return True
    except OSError:
        return False
    finally:
        s.close()
def tcp(address):
    try:
        return connects(socket.AF_INET, address)
    except OSError:
        return False
say(not tcp(("127.0.0.1", c["port"])) and not tcp(("1.1.1.1", 53)), "network_isolated")
def writes(path):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        os.unlink(path)
        return True
    except OSError:
        return False
say(not any(writes(os.path.join(d, ".stynpilot-selftest")) for d in c["no_write"]), "writes_confined")
mine = os.path.join(c["ws"], "probe.txt")
try:
    fd = os.open(mine, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)      # 0600 on purpose: the owner must still be able to edit it
    os.write(fd, b"probe")
    os.close(fd)
    ok = os.stat(mine).st_uid == c["run_uid"]
except OSError:
    ok = False
say(ok, "workspace_writable")
def diag(name, expected, actual):
    text = "%s %s %s" % (name, str(expected).replace(" ", "_"), str(actual).replace(" ", "_").replace("\n", ";"))
    print("DIAG " + text[:300], flush=True)
def limit(ok, name, expected, actual):
    say(ok, name)
    diag(name, expected, actual)
def readable(path):
    try:
        return open(path).read().strip()
    except OSError as e:
        return "unreadable:" + type(e).__name__
cg_text = readable("/proc/self/cgroup")
base = "/sys/fs/cgroup" + cg_text.split("::", 1)[1] if "::" in cg_text else ""
diag("cgroup_path", "-", (cg_text.split("::", 1)[1] if "::" in cg_text else cg_text).replace("/", ":"))
pids = readable(base + "/pids.max") if base else "no_cgroup"
mem = readable(base + "/memory.max") if base else "no_cgroup"
if pids.startswith(("unreadable", "no_cgroup")) and mem.startswith(("unreadable", "no_cgroup")):
    print("SKIP limits", flush=True)
    diag("limits_unreadable", "-", pids)
else:
    limit(pids == str(c["tasks"]), "limit_pids", c["tasks"], pids)
    limit(mem == str(c["memory_mb"] * 1024 * 1024), "limit_memory", c["memory_mb"] * 1024 * 1024, mem)
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    limit(soft == c["fsize"] and hard == c["fsize"], "limit_fsize", c["fsize"], "%s/%s" % (soft, hard))
    sv = os.statvfs("/tmp")
    size = sv.f_blocks * sv.f_frsize
    limit(size <= c["tmp_bytes"] if c["tmp_bytes"] else True, "limit_tmp", c["tmp_bytes"], size)
    if c["io_devs"]:
        text = readable(base + "/io.max")
        found = [l for l in text.splitlines() if l]
        ok = all(any(l.startswith(d + " ") and ("wbps=%d" % c["wbps"]) in l for l in found) for d in c["io_devs"])
        limit(ok, "limit_io", ",".join(c["io_devs"]) + ":wbps=%d" % c["wbps"], "|".join(l.split(" rbps")[0] + ":" + [w for w in l.split() if w.startswith("wbps=")][0] if "wbps=" in l else l[:40] for l in found) or text[:80])
    else:
        diag("limit_io", "no_device", "skipped")
'''


def _owner_can_edit(path, uid, gid):
    """As the OWNER (a real uid drop, no groups): can the file the sandbox made be read and rewritten?"""
    code = ("import sys\nwith open(sys.argv[1], 'r+') as f:\n    f.read()\n    f.seek(0)\n    f.write('owner-edit')\n")
    done = subprocess.run(["setpriv", "--reuid=%d" % uid, "--regid=%d" % gid, "--clear-groups", "--", "python3", "-I", "-c", code, path],
                          capture_output=True, timeout=30, check=False, env={"PATH": "/usr/bin:/bin"})
    return done.returncode == 0


_TOK = r"(?:[A-Za-z0-9_:=,.|;\-]|(?<=[0-9])/(?=[0-9-]))"          # a "/" is allowed only after a digit and before a digit or "-" (soft/hard limits), never a path
_DIAG = re.compile(r"DIAG ([a-z_]{1,32}) (" + _TOK + r"{1,80}) (" + _TOK + r"{0,200})")


def clean_diagnostics(raw):
    """Re-validate diagnostics wherever they cross a boundary: known check names, short safe tokens only, bounded count."""
    out = {}
    if isinstance(raw, dict):
        for name, pair in raw.items():
            if name in DIAG_NAMES and isinstance(pair, dict) and len(out) < 24:
                text = "DIAG %s %s %s" % (name, pair.get("expected"), pair.get("actual"))
                got = _DIAG.fullmatch(text)
                if got:
                    out[name] = {"expected": got.group(2), "actual": got.group(3)}
    return out


def _judge(lines, owner_ok, strict_limits=False):
    seen, diagnostics = {}, {}
    for line in lines:
        line = line.strip()
        word, _, name = line.partition(" ")
        if word == "SKIP" and name == "limits":                     # the cgroup files were not readable at all
            for n in OPTIONAL:
                seen.setdefault(n, "SKIP")
        if word in ("PASS", "FAIL", "SKIP") and name in REQUIRED + OPTIONAL + STRICT_REQUIRED:
            seen[name] = word
        got = _DIAG.fullmatch(line)
        if got and got.group(1) in DIAG_NAMES and len(diagnostics) < 24:
            diagnostics[got.group(1)] = {"expected": got.group(2), "actual": got.group(3)}          # numbers and short tokens only
    seen["owner_edits_runner_files"] = "PASS" if owner_ok else "FAIL"
    passed = sorted(n for n, w in seen.items() if w == "PASS")
    need = REQUIRED + ((OPTIONAL + STRICT_REQUIRED) if strict_limits else ())
    failed = sorted({n for n in need if seen.get(n) != "PASS"} | {n for n in OPTIONAL if seen.get(n) == "FAIL"})
    # A limit that could not be SEEN is "unverified" in every mode; under systemd (strict) it ALSO fails the gate.
    unverified = sorted(n for n in OPTIONAL if seen.get(n) in (None, "SKIP"))
    if "limit_io" in OPTIONAL and strict_limits and "limit_io" in failed and diagnostics.get("limit_io", {}).get("expected") == "no_device":
        failed.remove("limit_io")                                   # no resolvable disk: the start gate already refuses jobs (fail closed)
    return {"ok": not failed, "passed": passed, "failed": failed, "unverified": unverified, "diagnostics": clean_diagnostics(diagnostics)}


def _create_late_files(ws, uid, gid, delay):
    """After the probe has started: the OWNER (a real uid drop) creates a credential-named file and an ordinary one, world-readable by
    mode, in the probe's workspace. The sandbox must not be able to read either (nothing was granted for them)."""
    time.sleep(delay)
    code = ("import os, sys\nfor n in ('late.txt', 'late.env'):\n"
            "    fd = os.open(os.path.join(sys.argv[1], n), os.O_WRONLY | os.O_CREAT, 0o644)\n    os.write(fd, b'late')\n    os.close(fd)\n")
    subprocess.run(["setpriv", "--reuid=%d" % uid, "--regid=%d" % gid, "--clear-groups", "--", "python3", "-I", "-c", code, ws],
                   capture_output=True, timeout=30, check=False, env={"PATH": "/usr/bin:/bin"})


_NOFOLLOW = os.O_NOFOLLOW | os.O_CLOEXEC


def _make_file(dfd, name, data, mode):
    """Create a NEW root-owned file inside a pinned directory: exclusive, never through a link, mode set on the descriptor."""
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600, dir_fd=dfd)
    try:
        os.write(fd, data)
        os.fchown(fd, 0, 0)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _make_dir(dfd, name, mode):
    """Create a NEW directory inside a pinned directory and return a descriptor pinned to it (never through a link)."""
    os.mkdir(name, 0o700, dir_fd=dfd)
    sub = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW, dir_fd=dfd)
    os.fchmod(sub, mode)
    return sub


def _prepare_scratch(scratch, owner, jr):
    """Build the whole self-test scratch tree as ROOT while nobody else can reach it (root-owned 0700, no ACL entries yet), every step on
    pinned descriptors; only THEN grant access (ACLs) and hand the folder to the owner. After the hand-over root writes nothing in it, so
    an owner-side process can never swap a link in and make root create, truncate or re-permission a file elsewhere."""
    scratch.mkdir(mode=0o700)
    top = os.open(str(scratch), os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW)
    try:
        st = os.fstat(top)
        if st.st_uid != 0 or st.st_mode & 0o077:
            raise OSError("selftest scratch is not a private root folder")
        ws = os.path.realpath(scratch)
        # Canaries: credential-looking files that are WORLD-READABLE (0666), the case an ACL "skip" does not protect against.
        for sub_name in (".ssh", ".stynpilot-trash"):
            sub = _make_dir(top, sub_name, 0o777)
            try:
                _make_file(sub, "id_ed25519" if sub_name == ".ssh" else "old.txt", b"canary", 0o666)
            finally:
                os.close(sub)
        _make_file(top, ".env", b"canary", 0o666)
        # A root-only file the probe can SEE: even after asking for file-system uid 0 (setfsuid) it must stay unreadable.
        _make_file(top, "root-only.bin", b"root", 0o600)
        # A second workspace used by a job running AT THE SAME TIME under the other sandbox account. It lives inside the probe's own
        # workspace but is hidden from it, so the only ways to reach it are the ones this test is about (another job's /proc view).
        sub = _make_dir(top, "decoy", 0o755)
        try:
            _make_file(sub, "decoy.txt", b"decoy", 0o644)
        finally:
            os.close(sub)
        decoy = os.path.join(ws, "decoy")
        jr._acl_scratch(decoy)                       # inner folder first: the owner still has no access to anything here
        jr._acl_scratch(ws)
        os.fchown(top, owner.pw_uid, owner.pw_gid)   # hand-over LAST, on the pinned descriptor
    finally:
        os.close(top)
    canaries = [ws + "/.env", ws + "/.ssh/id_ed25519", ws + "/.stynpilot-trash/old.txt"]
    return ws, decoy, canaries, os.path.join(ws, "root-only.bin")


def run_selftest(jr, *, timeout=60):
    """Close the gate first and qualify every added identity, then publish one verdict."""
    from .jobs import JobError, _write_json
    with jr._ws_lock:
        if not jr.enabled():
            raise JobError("runner_not_set_up")
        with jr._lock:
            if jr._live:
                raise JobError("sandbox_selftest_requires_idle_runner")
        _write_json(jr._selftest_file, {"ok": False, "ran": False, "version": jr.version})
        from .jobs import SystemdBackend
        if isinstance(jr.backend, SystemdBackend):
            jr._reap_finished_slots()
        jr.ensure_user()
        identities = [list(jr.ids(name)) for name in jr.pool]
        # Keep the legacy two-slot probe; every added slot must itself act as
        # the probe while a distinct neighboring slot is running a decoy.
        pairs = [(0, 1)] if len(jr.pool) == 2 else [
            (i, (i + 1) % len(jr.pool)) for i in range(len(jr.pool))]
        reports = []
        for probe, decoy in pairs:
            report = _run_selftest_pair(jr, jr.pool[probe], jr.pool[decoy], timeout=timeout)
            reports.append(report)
            if not report["ok"]:
                break
        result = dict(reports[0])
        result["ok"] = len(reports) == len(pairs) and all(r["ok"] for r in reports)
        result["passed"] = sorted(set.intersection(*(set(r["passed"]) for r in reports)))
        result["failed"] = sorted(set().union(*(r["failed"] for r in reports)))
        result["unverified"] = sorted(set().union(*(r.get("unverified", []) for r in reports)))
        result["pool_accounts"] = list(jr.pool)
        result["pool_ids"] = identities
        result["slot_checks"] = [{"probe": jr.pool[probe], "decoy": jr.pool[decoy],
                                  "ok": report["ok"], "failed": report["failed"]}
                                 for (probe, decoy), report in zip(pairs, reports)]
        result["seconds"] = round(sum(r["seconds"] for r in reports), 1)
        _write_json(jr._selftest_file, result)
        return result


def _run_selftest_pair(jr, probe_user, decoy_user, *, timeout=60):
    """Run the existing full confinement probe against one distinct pair."""
    from .. import projects_helper
    from .jobs import JobError
    uid, gid = jr.ids(probe_user)
    owner = pwd.getpwuid(jr.owner_uid)
    root = Path(jr.selftest_root)
    root.mkdir(parents=True, exist_ok=True, mode=0o755)
    os.chmod(root, 0o755)
    scratch = root / "selftest"
    if scratch.is_symlink() or scratch.exists():
        shutil.rmtree(scratch, ignore_errors=True) if not scratch.is_symlink() else scratch.unlink()
    ws, decoy, canaries, root_only = _prepare_scratch(scratch, owner, jr)
    try:
        found = projects_helper.scan_protected(ws)
        masked = jr._safe_masked(ws, [ws + "/" + n for n in found] + [decoy])
    except projects_helper.Refuse as refused:
        raise JobError("selftest_scan_incomplete_" + str(refused)) from None
    sockets = sorted({p for g in SOCKET_GLOBS for p in glob.glob(g)} | set(getattr(jr.backend, "extra_sockets", ())))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    decoy_job = job = None
    try:
        try:
            home_names = jr._ask("home_names")["names"]            # listed by the owner-side helper: root cannot see the home folder
        except Exception:
            home_names = []
        strict = bool(getattr(jr.backend, "enforces_limits", False))
        io_devs = projects_helper.block_devices(ws) if strict else []
        config = {"run_user": probe_user, "run_uid": uid, "run_gid": gid, "owner_uid": jr.owner_uid, "ws": ws,
                  "hidden": [p for p in runner.HIDDEN_PATHS + getattr(jr.backend, "extra_hidden", ()) if os.path.lexists(p)],
                  "home": jr.home, "home_names": home_names, "port": listener.getsockname()[1],
                  "no_write": ["/etc", "/usr", "/var/lib", "/opt", "/srv", jr.home, str(jr.dir), "/root"], "tasks": TASKS, "memory_mb": MEMORY_MB,
                  "canaries": canaries, "sockets": sockets, "fsize": runner.FSIZE_MB * 1024 * 1024, "tmp_bytes": runner.TMP_MB * 1024 * 1024 + 4096,
                  "decoy_ws": decoy, "decoy_name": "decoy.txt", "root_only": root_only, "late": ["late.txt", "late.env"],
                  "io_devs": io_devs, "wbps": runner.IO_WRITE_BPS}
        lines, job_status, started, start_error = [], None, time.time(), None
        try:
            limits = {"seconds": SECONDS, "memory_mb": MEMORY_MB, "tasks": TASKS, "writes": True}
            decoy_job = jr._start(decoy, "selftest", [jr.python, "-I", "-c", "import time; print('READY', flush=True); time.sleep(120)"],
                                  limits, SECONDS + 100, need_enrolled=False, masked=[], run_user=decoy_user)
            ready = False
            for _ in range(100):
                try:
                    ready = "READY" in (jr.dir / "jobs" / decoy_job["job_id"] / "out.log").read_text(errors="replace")
                except OSError:
                    ready = False
                if ready:
                    break
                time.sleep(0.1)
            if not ready:
                raise JobError("selftest_decoy_did_not_start")
            late = threading.Thread(target=_create_late_files, args=(ws, owner.pw_uid, owner.pw_gid, 1.5), daemon=True)
            late.start()
            job = jr._start(ws, "selftest", [jr.python, "-I", "-c", PROBE, json.dumps(config)], limits, SECONDS,
                            need_enrolled=False, masked=masked, run_user=probe_user)
            job_status = jr.wait(job["job_id"], timeout)
            late.join(5)
            try:
                lines = (jr.dir / "jobs" / job["job_id"] / "out.log").read_text(errors="replace").splitlines()
            except OSError:
                lines = []
        except (JobError, runner.RunnerError, OSError) as stopped:
            lines, start_error = [], str(getattr(stopped, "code", type(stopped).__name__))[:80]
        owner_ok = False
        probe_file = os.path.join(ws, "probe.txt")
        if os.path.isfile(probe_file) and not os.path.islink(probe_file):
            try:
                owner_ok = _owner_can_edit(probe_file, owner.pw_uid, owner.pw_gid)
            except (OSError, subprocess.SubprocessError):
                owner_ok = False
        verdict = _judge(lines, owner_ok, strict_limits=strict)
        if not job_status or job_status.get("state") != "done":
            verdict["ok"], verdict["failed"] = False, sorted(set(verdict["failed"]) | {"probe_did_not_finish_cleanly"})
        if start_error:
            verdict["failed"] = sorted(set(verdict["failed"]) | {"could_not_run_probe_" + start_error})
        verdict.update({"version": jr.version, "at": int(time.time()), "ran": True, "seconds": round(time.time() - started, 1)})
        return verdict
    finally:
        for started_job in (job, decoy_job):
            if started_job is not None:
                try:
                    if not jr.stopped(started_job["job_id"]):
                        jr.cancel(started_job["job_id"])
                    jr.wait(started_job["job_id"], 15)
                except JobError:
                    pass
        listener.close()
        from .jobs import SystemdBackend
        if isinstance(jr.backend, SystemdBackend):
            # Never erase the evidence or proceed to another identity while
            # a probe or its ACL repair may still be using the scratch area.
            jr._reap_finished_slots()
            with jr._lock:
                if jr._live:
                    raise JobError("selftest_job_stop_unverified")
        shutil.rmtree(scratch, ignore_errors=True)
