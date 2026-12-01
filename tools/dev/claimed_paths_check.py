#!/usr/bin/python3 -I
"""Dev43 review 5: prove claimed-path confinement and coding-job exclusion in a REAL systemd, as root, on a
DISPOSABLE system only (a NIC-free KVM guest or a throwaway systemd container). It creates an owner account, a
workspace, the sandbox accounts and fake tool/relay files, and changes the system; never run it on a real computer.

It uses the production code paths: JobRunner with the SystemdBackend and the owner-uid projects helper, the real
``runner.unit_command`` properties (coding binds + claimed paths), and reads the result back from the host side.
Prints one JSON evidence line and ``STYNPILOT_CLAIMED_PATHS_OK`` only if every check passed.

Usage (inside the disposable system): claimed_paths_check.py /path/to/stynpilot/src
"""
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

PROBE = r"""
import json, os
results = {}
def attempt(name, fn):
    try:
        fn()
        results[name] = "ok"
    except OSError as error:
        results[name] = "refused:%d" % error.errno
attempt("write_claimed_file", lambda: open("src/app.py", "a").write("# changed by job\n"))
attempt("create_in_claimed_dir", lambda: open("src/new.py", "w").write("x = 1\n"))
attempt("write_claimed_single_file", lambda: open("notes.md", "a").write("job\n"))
attempt("write_unclaimed_file", lambda: open("docs/readme.md", "a").write("job\n"))
attempt("create_unclaimed_top", lambda: open("evil.txt", "w").write("x"))
attempt("create_in_unclaimed_dir", lambda: open("docs/evil.md", "w").write("x"))
attempt("delete_unclaimed", lambda: os.unlink("docs/keep.md"))
attempt("rename_claimed_out", lambda: os.rename("src/app.py", "app.py"))
attempt("replace_claimed_dir", lambda: os.rename("src", "src-old"))
attempt("chmod_unclaimed", lambda: os.chmod("docs/readme.md", 0o777))
attempt("mkdir_unclaimed", lambda: os.mkdir("newdir"))
attempt("symlink_unclaimed", lambda: os.symlink("/etc/passwd", "link"))
attempt("read_owner_home_file", lambda: open("/home/owner/private.txt").read())
print(json.dumps(results, sort_keys=True))
"""
EXPECT_OK = {"write_claimed_file", "create_in_claimed_dir", "write_claimed_single_file"}


def sh(*argv):
    return subprocess.run(argv, check=True, capture_output=True, text=True).stdout


def _without_cryptography():
    """The job runner imports the release module, which needs ``cryptography`` only to check release signatures. A
    disposable guest image may not ship it; this check never verifies a signature, so inert stand-ins are enough."""
    try:
        import cryptography  # noqa: F401
        return False
    except ImportError:
        pass
    import types
    names = ("cryptography", "cryptography.exceptions", "cryptography.hazmat", "cryptography.hazmat.primitives",
             "cryptography.hazmat.primitives.asymmetric", "cryptography.hazmat.primitives.asymmetric.ed25519",
             "cryptography.hazmat.primitives.asymmetric.ec", "cryptography.hazmat.primitives.serialization",
             "cryptography.hazmat.primitives.hashes")
    for name in names:
        module = types.ModuleType(name)
        module.__getattr__ = lambda attr: type(attr, (Exception,), {})
        sys.modules[name] = module
    for name in names[1:]:
        parent, _, child = name.rpartition(".")
        setattr(sys.modules[parent], child, sys.modules[name])
    return True


def main(src):
    stubbed = _without_cryptography()
    lib = Path("/usr/lib/stynpilot/lib")
    shutil.rmtree(lib, ignore_errors=True)
    lib.mkdir(parents=True)
    shutil.copytree(Path(src) / "stynpilot", lib / "stynpilot", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    sys.path.insert(0, str(lib))
    from stynpilot import runner
    from stynpilot.broker import jobs

    if subprocess.run(["id", "owner"], capture_output=True).returncode:
        sh("useradd", "-m", "-s", "/bin/bash", "owner")
    owner = pwd.getpwnam("owner")
    home = Path(owner.pw_dir)
    os.chmod(home, 0o750)
    (home / "private.txt").write_text("owner only\n")
    projects = home / "StyNpilot-Projects"
    ws = projects / "app"
    shutil.rmtree(projects, ignore_errors=True)
    for folder in (projects, ws, ws / "src", ws / "docs"):
        folder.mkdir()
    (ws / "src" / "app.py").write_text("x = 0\n")
    (ws / "notes.md").write_text("notes\n")
    (ws / "docs" / "readme.md").write_text("readme\n")
    (ws / "docs" / "keep.md").write_text("keep\n")
    for path in [home / "private.txt", projects, *projects.rglob("*")]:
        os.chown(path, owner.pw_uid, owner.pw_gid)
    os.chmod(projects, 0o700)

    state = Path("/var/lib/stynpilot-check")
    shutil.rmtree(state, ignore_errors=True)
    jr = jobs.JobRunner(state, owner_uid=owner.pw_uid, home=str(home), backend=jobs.SystemdBackend(), gate=False,
                        projects_dir=str(projects), version="check")
    jr.setup()
    jr.enroll(str(ws))

    # The coding unit's two fixed binds: a root-held binary and the owner's relay socket for this job.
    tool = Path("/var/lib/stynpilot-tools/opencode-1.19.6")
    tool.mkdir(parents=True, exist_ok=True)
    (tool / "opencode").write_text("#!/bin/sh\nexit 0\n")
    os.chmod(tool / "opencode", 0o755)
    relay_dir = home / ".local/state/stynpilot/relay"
    relay_dir.mkdir(parents=True, exist_ok=True)
    for p in (home / ".local", home / ".local/state", home / ".local/state/stynpilot", relay_dir):
        os.chown(p, owner.pw_uid, owner.pw_gid)
    relay = relay_dir / ("a" * 32 + ".sock")
    relay.unlink(missing_ok=True)
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(str(relay))
    listener.listen(1)
    os.chown(relay, owner.pw_uid, owner.pw_gid)

    evidence = {"systemd": sh("systemctl", "--version").splitlines()[0], "cryptography_stubbed": stubbed}
    coding = {"seconds": 120, "memory_mb": 512, "tasks": 64, "writes": True, "coding": (str(relay), str(tool / "opencode"))}

    # 1. A delegated coding job: only the claimed paths are writable.
    limits = dict(coding, writable=[str(ws / "src"), str(ws / "notes.md")])
    job = jr._start(str(ws), "opencode-run", ("/usr/bin/python3", "-I", "-c", PROBE), limits, 120)
    status = jr.wait(job["job_id"], 120)
    for _ in range(50):
        if jr.stopped(job["job_id"]):
            break
        time.sleep(0.2)
    out = jr.output(job["job_id"])["text"].strip().splitlines()
    try:
        probe = json.loads(out[-1])
    except (IndexError, ValueError):
        probe = {"output": out[-20:]}
    evidence["unit_properties_include"] = [p for p in runner.unit_command(
        "b" * 16, ("/bin/true",), str(ws), seconds=60, memory_mb=512, tasks=64, coding=limits["coding"],
        writable=limits["writable"]) if p.startswith(("BindPaths=", "BindReadOnlyPaths=" + str(ws)))]
    evidence["job_state"], evidence["probe"] = status["state"], probe
    host = {"src/app.py": (ws / "src/app.py").read_text(), "src/new.py": (ws / "src/new.py").exists(),
            "docs/readme.md": (ws / "docs/readme.md").read_text(), "docs/keep.md": (ws / "docs/keep.md").exists(),
            "evil.txt": (ws / "evil.txt").exists(), "docs/evil.md": (ws / "docs/evil.md").exists(),
            "newdir": (ws / "newdir").exists(), "src-old": (ws / "src-old").exists()}
    evidence["host_after"] = host
    checks = {
        "claimed_writes_allowed": all(probe.get(k) == "ok" for k in EXPECT_OK),
        "unclaimed_changes_refused": all(str(v).startswith("refused") for k, v in probe.items() if k not in EXPECT_OK),
        "host_claimed_changed": "changed by job" in host["src/app.py"] and host["src/new.py"],
        "host_unclaimed_untouched": (host["docs/readme.md"] == "readme\n" and host["docs/keep.md"]
                                     and not host["evil.txt"] and not host["docs/evil.md"] and not host["newdir"]
                                     and not host["src-old"]),
    }

    # 2. Exclusion in both admission orders, with real units and the backend's proof of stop.
    slow = ("/usr/bin/python3", "-c", "import time; time.sleep(60)")
    plain = jr._start(str(ws), "npm-test", slow, {"seconds": 120, "memory_mb": 256, "tasks": 32, "writes": True}, 120)
    try:
        jr._start(str(ws), "opencode-run", slow, coding, 120)
        checks["coding_refused_beside_writer"] = False
    except jobs.JobError as error:
        checks["coding_refused_beside_writer"] = error.code == "workspace_busy_for_delegated_coding"
    jr.cancel(plain["job_id"])
    jr.wait(plain["job_id"], 30)
    for _ in range(50):
        if jr.status(plain["job_id"])["stopped"]:
            break
        time.sleep(0.2)
    checks["writer_proven_stopped"] = jr.status(plain["job_id"])["stopped"] is True
    held = jr._start(str(ws), "opencode-run", slow, coding, 120)
    try:
        jr._start(str(ws), "npm-test", slow, {"seconds": 60, "memory_mb": 256, "tasks": 32, "writes": True}, 60)
        checks["writer_refused_beside_coding"] = False
    except jobs.JobError as error:
        checks["writer_refused_beside_coding"] = error.code == "workspace_busy_with_delegated_coding"
    # A cancel whose kill did not happen: the database says 'cancelled', the unit still runs, nothing is released.
    real_cancel = jr.backend.cancel
    jr.backend.cancel = lambda job_id, proc: None
    jr.cancel(held["job_id"])
    jr.backend.cancel = real_cancel
    checks["cancelled_but_running_not_stopped"] = jr.status(held["job_id"])["stopped"] is False
    try:
        jr._start(str(ws), "npm-test", slow, {"seconds": 60, "memory_mb": 256, "tasks": 32, "writes": True}, 60)
        checks["still_refused_until_stopped"] = False
    except jobs.JobError:
        checks["still_refused_until_stopped"] = True
    # The retried cancel (what the dispatcher does on every pass) now really kills the unit.
    live = jr._live.get(held["job_id"])
    real_cancel(held["job_id"], live[1] if live else None)
    jr.wait(held["job_id"], 30)
    for _ in range(50):
        if jr.status(held["job_id"])["stopped"]:
            break
        time.sleep(0.2)
    checks["coding_proven_stopped"] = jr.status(held["job_id"])["stopped"] is True
    try:
        after = jr._start(str(ws), "npm-test", ("/bin/true",),
                          {"seconds": 60, "memory_mb": 256, "tasks": 32, "writes": True}, 60)
        checks["writer_admitted_after_stop"] = jr.wait(after["job_id"], 30)["state"] in ("done", "failed")
    except jobs.JobError as error:
        checks["writer_admitted_after_stop"] = False
        evidence["admission_after_stop"] = error.code
        evidence["units"] = {jid: sh("systemctl", "show", "--property=ActiveState,SubState,Job,ControlGroup",
                                     "stynpilot-job-%s.service" % jid) for jid in (job["job_id"], held["job_id"])}
        evidence["stopped"] = {jid: jr.stopped(jid) for jid in (job["job_id"], plain["job_id"], held["job_id"])}

    # 3. Installer restart: a NEW JobRunner (no in-memory state) still refuses writers beside an unproven coding job,
    # and settles it by its exact id (no client), with a proven stop before anything is admitted.
    chosen = "c" * 32
    orphan = jr._start(str(ws), "opencode-run", slow, coding, 120, job_id=chosen)
    checks["caller_chosen_id_used"] = orphan["job_id"] == chosen
    fresh = jobs.JobRunner(state, owner_uid=owner.pw_uid, home=str(home), backend=jobs.SystemdBackend(), gate=False,
                           projects_dir=str(projects), version="check")
    # The new durable slot-reuse guard may refuse before the workspace
    # exclusion check. Require a specific safe refusal, the orphan still
    # unquiesced, and no new job row or unit admitted.
    before = {row["id"] for row in fresh._db.execute("select id from jobs")}
    try:
        fresh._start(str(ws), "npm-test", ("/bin/true",), {"seconds": 60, "memory_mb": 256, "tasks": 32, "writes": True}, 60)
        checks["restart_still_excludes"] = False
    except jobs.JobError as error:
        evidence["restart_admission_refusal"] = error.code
        after = {row["id"] for row in fresh._db.execute("select id from jobs")}
        checks["restart_still_excludes"] = (error.code in (
            "workspace_busy_with_delegated_coding", "runner_previous_job_stop_unverified")
            and before == after and not fresh.stopped(chosen))
    settled = fresh.settle(chosen)
    for _ in range(50):
        if settled["stopped"]:
            break
        time.sleep(0.2)
        settled = fresh.settle(chosen)
    checks["restart_settle_proven_stopped"] = settled["stopped"] is True
    ghost = fresh.settle("d" * 32)
    try:
        fresh._start(str(ws), "opencode-run", slow, coding, 120, job_id="d" * 32)
        checks["settled_id_can_never_start"] = False
    except jobs.JobError as error:
        checks["settled_id_can_never_start"] = ghost["stopped"] is True and error.code == "job_id_in_use"
    jr.wait(chosen, 30)

    # Qualify all six identities using the exact candidate's production
    # systemd backend. The installed-service fixture remains separate.
    from stynpilot import runner_capacity
    six = jobs.JobRunner(state, owner_uid=owner.pw_uid, home=str(home),
                         backend=jobs.SystemdBackend(), gate=True, max_running=6,
                         disk_start_free=None, disk_kill_free=None,
                         projects_dir=str(projects), version="check")
    evidence["six_runner_disk"] = {"start": six.disk_start_free, "kill": six.disk_kill_free,
                                   "available": shutil.disk_usage(six.selftest_root if Path(six.selftest_root).exists() else "/var/lib").free}
    print("SIX_RUNNER_DISK " + json.dumps(evidence["six_runner_disk"]), flush=True)
    report = six.selftest()
    names = runner_capacity.pool_names(runner.RUN_USER, 6)
    ids = [[pwd.getpwnam(name).pw_uid, pwd.getpwnam(name).pw_gid] for name in names]
    checks["six_runner_confinement"] = (report["ok"] and not report["failed"]
        and not report.get("unverified") and len(report["passed"]) >= 22
        and runner_capacity.verified_pool(report, names, ids) and six.gate_open())
    evidence["six_runner_checks"] = {"checks": report["passed"], "failed": report["failed"],
                                    "slots": report["slot_checks"]}
    evidence["checks"] = checks
    print(json.dumps(evidence, sort_keys=True, default=str))
    listener.close()
    ok = all(checks.values())
    print("STYNPILOT_CLAIMED_PATHS_OK" if ok else "STYNPILOT_CLAIMED_PATHS_FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    if os.geteuid() != 0 or not Path("/run/systemd/system").is_dir():
        sys.exit("run as root inside a disposable systemd system")
    sys.exit(main(sys.argv[1]))
