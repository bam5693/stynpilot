"""Dev43: npm dependency setup — owner-helper snapshots -> strict lock policy -> confined fetch -> root-verified
plan cache -> offline install bound to the exact files (review Dev42 B1-B4)."""
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from stynpilot import npm_lock, npm_fetch_worker, runner
from stynpilot.broker import npm_plans

GOOD = {"lockfileVersion": 3, "packages": {
    "": {"name": "t", "dependencies": {"left-pad": "1.3.0", "@types/node": "1.0.0"}},
    "node_modules/left-pad": {"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                              "integrity": "sha512-" + "A" * 86 + "=="},
    "node_modules/@types/node": {"version": "1.0.0",
                                 "resolved": "https://registry.npmjs.org/@types/node/-/node-1.0.0.tgz",
                                 "integrity": "sha512-" + "B" * 86 + "=="},
    "node_modules/x/node_modules/bundled": {"inBundle": True, "version": "1.0.0"}}}
MANIFEST = json.dumps({"name": "t", "version": "1.0.0"}).encode()


def lock(**change):
    data = json.loads(json.dumps(GOOD))
    for path, entry in change.items():
        data["packages"]["node_modules/" + path] = entry
    return json.dumps(data).encode()


class LockPolicyTests(unittest.TestCase):
    def test_only_registry_tarballs_with_sha512(self):
        self.assertEqual(npm_lock.tarballs(lock(), MANIFEST, has_npmrc=False),
                         ["https://registry.npmjs.org/@types/node/-/node-1.0.0.tgz",
                          "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"])

    def test_everything_else_is_refused(self):
        sha = "sha512-" + "C" * 86 + "=="
        cases = {
            "git": {"resolved": "git+ssh://git@github.com/a/b.git#abc", "integrity": sha},
            "file": {"resolved": "file:../evil", "integrity": sha},
            "link": {"link": True, "resolved": "../evil"},
            "other-host": {"resolved": "https://evil.example/left-pad/-/left-pad-1.0.0.tgz", "integrity": sha},
            "approval-page": {"resolved": "https://deckplayhq.tail4bc147.ts.net:8443/x/-/x-1.0.0.tgz", "integrity": sha},
            "http": {"resolved": "http://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": sha},
            "lookalike": {"resolved": "https://registry.npmjs.org.evil.example/a/-/a-1.0.0.tgz", "integrity": sha},
            "query": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz?leak=secret", "integrity": sha},
            "encoded": {"resolved": "https://registry.npmjs.org/a/-/a%2F..-1.0.0.tgz", "integrity": sha},
            "other-file": {"resolved": "https://registry.npmjs.org/a/-/b-1.0.0.tgz", "integrity": sha},
            "no-integrity": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
            "sha1": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "sha1-" + "A" * 27 + "="},
            "two-hashes": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": sha + " " + sha},
        }
        for name, entry in cases.items():
            with self.subTest(name=name), self.assertRaises(npm_lock.LockRefused):
                npm_lock.tarballs(lock(**{name: entry}), MANIFEST, has_npmrc=False)
        with self.assertRaisesRegex(npm_lock.LockRefused, "npm_project_config_not_allowed"):
            npm_lock.tarballs(lock(), MANIFEST, has_npmrc=True)
        with self.assertRaisesRegex(npm_lock.LockRefused, "npm_workspaces_not_allowed"):
            npm_lock.tarballs(lock(), json.dumps({"workspaces": ["packages/*"]}).encode(), has_npmrc=False)
        for bad in (b"{", json.dumps({"lockfileVersion": 1, "dependencies": {}}).encode()):
            with self.assertRaises(npm_lock.LockRefused):
                npm_lock.tarballs(bad, MANIFEST, has_npmrc=False)

    def test_one_url_never_carries_two_digests(self):
        dup = json.loads(lock())
        dup["packages"]["node_modules/y/node_modules/left-pad"] = dict(dup["packages"]["node_modules/left-pad"],
                                                                       integrity="sha512-" + "Z" * 86 + "==")
        with self.assertRaisesRegex(npm_lock.LockRefused, "npm_integrity_conflict"):
            npm_lock.integrities(json.dumps(dup).encode(), MANIFEST, has_npmrc=False)


def cache_tar(blobs, extra=()):
    """A tar stream shaped like the fetch worker's output: content-v2 files named by their sha512."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for data in blobs:
            digest = hashlib.sha512(data).hexdigest()
            info = tarfile.TarInfo("content-v2/sha512/%s/%s/%s" % (digest[:2], digest[2:4], digest[4:]))
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for info, data in extra:
            archive.addfile(info, io.BytesIO(data) if data is not None else None)
    return out.getvalue()


class ExtractVerifyTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder, True)

    def test_only_cacache_regular_files_with_caps(self):
        npm_plans.extract(io.BytesIO(cache_tar([b"pkg"])), self.folder)
        for name, kind in (("../../etc/passwd", tarfile.REGTYPE), ("content-v2/sha512/aa/bb/" + "c" * 124, tarfile.SYMTYPE),
                           ("index-v5/aa/bb/../../x", tarfile.REGTYPE), ("_logs/x", tarfile.REGTYPE),
                           ("content-v2/sha512/aa/bb/" + "c" * 124, tarfile.LNKTYPE)):
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = "/etc/shadow" if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ""
            folder = Path(tempfile.mkdtemp())
            self.addCleanup(shutil.rmtree, folder, True)
            with self.subTest(name=name, kind=kind), self.assertRaises(npm_plans.PlanRefused):
                npm_plans.extract(io.BytesIO(cache_tar([], [(info, b"" if kind == tarfile.REGTYPE else None)])), folder)
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        with self.assertRaisesRegex(npm_plans.PlanRefused, "too_large"):
            npm_plans.extract(io.BytesIO(cache_tar([b"x" * 4096])), folder, limit=1024)
        with self.assertRaises(npm_plans.PlanRefused):
            npm_plans.extract(io.BytesIO(cache_tar([b"a", b"b", b"c"])), Path(tempfile.mkdtemp()), entries=2)

    def test_every_expected_sha512_is_recomputed(self):
        data = b"the real tarball"
        npm_plans.extract(io.BytesIO(cache_tar([data])), self.folder)
        good = {"u": hashlib.sha512(data).hexdigest()}
        npm_plans.verify(self.folder, good)
        with self.assertRaisesRegex(npm_plans.PlanRefused, "missing"):
            npm_plans.verify(self.folder, {"u": hashlib.sha512(b"other").hexdigest()})
        path = next((self.folder / "_cacache" / "content-v2").rglob("*"))
        while path.is_dir():
            path = next(path.iterdir())
        path.write_bytes(b"tampered")                               # name says one digest, bytes say another
        with self.assertRaisesRegex(npm_plans.PlanRefused, "integrity_mismatch"):
            npm_plans.verify(self.folder, good)


class FetchUnitTests(unittest.TestCase):
    def test_only_ipv4_private_run_and_pinned_registry_egress(self):
        cmd = npm_plans.command("u", ["104.16.1.34/32"], 31000)
        props = [a.split("=", 1)[1] for a in cmd if a.startswith("--property=")]
        self.assertIn("RestrictAddressFamilies=AF_INET", props)
        self.assertIn("TemporaryFileSystem=/run:mode=0755,nosuid,nodev,size=8M", props)
        self.assertIn("IPAddressDeny=any", props)
        self.assertIn("IPAddressAllow=104.16.1.34/32", props)
        self.assertIn("LimitFSIZE=0", props)
        self.assertIn("ProtectHome=yes", props)
        self.assertFalse(any(p.startswith(("BindPaths", "BindReadOnlyPaths", "LoadCredential", "StateDirectory"))
                             for p in props))

    def test_registry_must_resolve_to_public_addresses(self):
        import socket
        fake = lambda addrs: (lambda host, port, **kw: [(socket.AF_INET, 1, 6, "", (a, port)) for a in addrs])
        self.assertEqual(npm_plans.registry_addresses(fake(["104.16.1.34"])), ["104.16.1.34/32"])
        for bad in (["127.0.0.1"], ["10.0.0.5"], ["100.101.102.103"], []):
            with self.assertRaises(npm_plans.PlanRefused):
                npm_plans.registry_addresses(fake(bad))

    def test_worker_fetches_nothing_unless_its_confinement_is_proven(self):
        opener = SimpleNamespace(open=lambda *a, **k: self.fail("unapproved network call"))
        for request, probe, code in (({"integrities": {"https://registry.npmjs.org/a/-/a-1.0.0.tgz": "a" * 128}}, False, 4),
                                     ({"integrities": {"https://evil.example/a/-/a-1.0.0.tgz": "a" * 128}}, True, 3),
                                     ({}, True, 3)):
            with patch("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(request).encode()))):
                self.assertEqual(npm_fetch_worker.main(opener=opener, probe=lambda: probe), code)


class FakeProc:
    def __init__(self, data, code=0, hang=False):
        self.stdin, self.stdout, self.code, self.hang, self.killed = io.BytesIO(), io.BytesIO(data), code, hang, False
        self.stdin.close = lambda: None

    def poll(self):
        return None if self.hang and not self.killed else self.code

    def wait(self, timeout=None):
        return self.code

    def kill(self):
        self.killed = True


class PlansTests(unittest.TestCase):
    def setUp(self):
        # Synthetic worker/manager tests must also run in the no-network release sandbox.
        canary = SimpleNamespace(getsockname=lambda: ("127.0.0.1", 32123), close=lambda: None)
        p = patch.object(npm_plans.fetch_lifecycle, "loopback_canary", return_value=canary)
        p.start()
        self.addCleanup(p.stop)
        self.store = Path(tempfile.mkdtemp()) / "plans"
        self.addCleanup(shutil.rmtree, self.store.parent, True)
        self.blob = b"left-pad tarball bytes"
        digest = hashlib.sha512(self.blob).hexdigest()
        import base64
        entry = {"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                 "integrity": "sha512-" + base64.b64encode(bytes.fromhex(digest)).decode()}
        self.files = {"package.json": MANIFEST,
                      "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
                          "": {}, "node_modules/left-pad": entry}}).encode()}
        self.stops = []

    def plans(self, proc, free=1 << 40, stopped=True):
        def run(argv, **kw):
            self.stops.append(argv[1:3])
            state = "inactive" if stopped else "active"
            unit = argv[-1]
            return SimpleNamespace(stdout=f"Id={unit}\nLoadState=not-found\nActiveState={state}\nJob=\nControlGroup=\n",
                                   returncode=0)
        import socket
        return npm_plans.Plans(self.store, popen=lambda *a, **k: proc, run=run,
                               resolve=lambda h, p, **kw: [(socket.AF_INET, 1, 6, "", ("104.16.1.34", p))],
                               authorize=lambda *args: True,
                               statvfs=lambda p: SimpleNamespace(f_bavail=free, f_frsize=1))

    def wait(self, plans, job_id, client="assistant"):
        for _ in range(500):
            state = plans.status(job_id, client)
            if state["state"] != "running":
                return state
            time.sleep(0.01)
        self.fail("still running")

    def test_publishes_one_verified_immutable_plan_per_exact_files(self):
        plans = self.plans(FakeProc(cache_tar([self.blob])))
        started = plans.start("app", "assistant", self.files, False)
        self.assertEqual(self.wait(plans, started["job_id"])["state"], "ready")
        published = plans.published(started["plan"])
        self.assertIsNotNone(published)
        self.assertEqual(oct(self.store.stat().st_mode & 0o777), "0o711")
        self.assertEqual(plans.start("app", "assistant", self.files, False)["state"], "ready")   # no refetch
        other = dict(self.files, **{"package.json": json.dumps({"name": "changed"}).encode()})
        self.assertNotEqual(npm_plans.plan_id("app", other), started["plan"])
        self.assertNotEqual(npm_plans.plan_id("other-workspace", self.files), started["plan"])  # no cross-workspace
        with self.assertRaises(npm_plans.PlanRefused):
            plans.status(started["job_id"], "someone-else")

    def test_a_wrong_or_missing_package_publishes_nothing(self):
        for data in (cache_tar([b"different bytes"]), cache_tar([])):
            plans = self.plans(FakeProc(data))
            job = plans.start("app", "assistant", self.files, False)
            self.assertEqual(self.wait(plans, job["job_id"])["state"], "failed")
            self.assertIsNone(plans.published(job["plan"]))
            self.assertEqual([p.name for p in self.store.iterdir()], [".fetch-lease"])      # scratch removed

    def test_refusals_before_fetch_disk_busy_and_unproven_stop(self):
        with self.assertRaisesRegex(npm_plans.PlanRefused, "npm_project_config_not_allowed"):
            self.plans(FakeProc(b"")).start("app", "assistant", self.files, True)
        with self.assertRaisesRegex(npm_plans.PlanRefused, "disk_low"):
            self.plans(FakeProc(b""), free=1 << 20).start("app", "assistant", self.files, False)
        hung = FakeProc(b"", hang=True)
        plans = self.plans(hung, stopped=False)
        job = plans.start("app", "assistant", self.files, False)
        with self.assertRaisesRegex(npm_plans.PlanRefused, "busy|not_proven_stopped"):
            plans.start("app2", "assistant", self.files, False)
        plans.cancel(job["job_id"], "assistant")
        state = self.wait(plans, job["job_id"])
        self.assertEqual((state["state"], state["error"]), ("failed", "npm_fetch_unit_not_proven_stopped"))
        self.assertTrue(hung.killed)
        with self.assertRaisesRegex(npm_plans.PlanRefused, "not_proven_stopped"):
            plans.start("app", "assistant", dict(self.files, **{"package.json": b"{}"}), False)

    def test_cancel_kills_and_proves_the_unit_stopped(self):
        hung = FakeProc(b"", hang=True)
        plans = self.plans(hung)
        job = plans.start("app", "assistant", self.files, False)
        plans.cancel(job["job_id"], "assistant")
        state = self.wait(plans, job["job_id"])
        self.assertEqual(state["state"], "failed")
        self.assertTrue(hung.killed)
        self.assertTrue(any(s[0] == "show" for s in self.stops))
        self.assertFalse(plans.held)

    def test_retention_keeps_the_newest_plans(self):
        self.store.mkdir()
        for i in range(npm_plans.KEEP_PLANS + 3):
            folder = self.store / ("%064x" % i)
            folder.mkdir()
            (folder / "plan.json").write_text("{}")
            os.utime(folder / "plan.json", (i, i))
        self.plans(FakeProc(b""))._retain()
        self.assertEqual(len(list(self.store.iterdir())), npm_plans.KEEP_PLANS)
        self.assertFalse((self.store / ("%064x" % 0)).exists())


class OfflineInstallUnitTests(unittest.TestCase):
    def test_offline_job_binds_only_one_plan_and_stays_offline(self):
        recipe = runner.RECIPES["npm-ci-offline"]
        self.assertIn("--offline", recipe.argv)
        self.assertIn("--ignore-scripts", recipe.argv)
        plan = "/var/lib/stynpilot-npm-plans/" + "a" * 64
        cmd = runner.unit_command("a" * 32, list(recipe.argv), "/home/o/StyNpilot-Projects/app", seconds=60,
                                  memory_mb=512, tasks=32, npm_cache=plan)
        props = [cmd[i + 1] for i, v in enumerate(cmd) if v == "-p"]
        self.assertIn("PrivateNetwork=yes", props)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", props)
        self.assertIn("BindReadOnlyPaths=%s:/run/stynpilot-npm-cache" % plan, props)
        for bad in ("/var/lib/stynpilot-npm-plans", "/var/lib/stynpilot-npm-plans/../stynpilot-installer", "/etc"):
            with self.assertRaises(runner.RunnerError):
                runner.unit_command("a" * 32, list(recipe.argv), "/home/o/StyNpilot-Projects/app", seconds=60,
                                    memory_mb=512, tasks=32, npm_cache=bad)

    def test_admission_resnapshots_and_needs_the_exact_plan(self):
        from stynpilot.broker import jobs
        published = []
        me = SimpleNamespace(require_ready=lambda: None, _workspace_ok=lambda w: w,
                             backend=SimpleNamespace(enforces_limits=True),
                             dependency_files=lambda real: (current[0], False),
                             _start=lambda real, rid, argv, limits, seconds: published.append(limits) or {"job_id": "x"})
        current = [{"package.json": MANIFEST, "package-lock.json": lock()}]
        good = npm_plans.plan_id("app", current[0])
        with patch.object(npm_plans.Plans, "published",
                          lambda self, pid: Path("/var/lib/stynpilot-npm-plans") / pid if pid == good else None):
            jobs.JobRunner.run(me, "/home/o/StyNpilot-Projects/app", "npm-ci-offline", [])
            self.assertEqual(published[-1]["npm_cache"], "/var/lib/stynpilot-npm-plans/" + good)
            current[0] = {"package.json": MANIFEST, "package-lock.json": lock(extra={
                "resolved": "https://registry.npmjs.org/extra/-/extra-1.0.0.tgz", "integrity": "sha512-" + "E" * 86 + "=="})}
            with self.assertRaisesRegex(jobs.JobError, "npm_plan_missing"):
                jobs.JobRunner.run(me, "/home/o/StyNpilot-Projects/app", "npm-ci-offline", [])
            me.dependency_files = lambda real: (current[0], True)
            with self.assertRaisesRegex(jobs.JobError, "npm_project_config_not_allowed"):
                jobs.JobRunner.run(me, "/home/o/StyNpilot-Projects/app", "npm-ci-offline", [])
        me.backend.enforces_limits = False
        with self.assertRaisesRegex(jobs.JobError, "systemd_sandbox"):
            jobs.JobRunner.run(me, "/home/o/StyNpilot-Projects/app", "npm-ci-offline", [])


def _registry_reachable():
    try:
        return subprocess.run(["npm", "view", "left-pad@1.3.0", "version"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(shutil.which("npm") and _registry_reachable(), "needs npm and the public registry")
class EndToEndTests(unittest.TestCase):
    def test_worker_stream_root_verified_plan_then_offline_install(self):
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work, True)
        (work / "package.json").write_text(json.dumps({"name": "t", "version": "1.0.0", "private": True,
                                                       "dependencies": {"left-pad": "1.3.0", "is-number": "7.0.0"}}))
        subprocess.run(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"],
                       cwd=work, check=True, capture_output=True, timeout=120)
        files = {n: (work / n).read_bytes() for n in ("package.json", "package-lock.json")}
        integrities = npm_plans.validated(files, False)
        stream = io.BytesIO()
        addresses = [address.removesuffix("/32") for address in npm_plans.registry_addresses()]
        with patch("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps({"integrities": integrities}).encode()))):
            self.assertEqual(npm_fetch_worker.main(probe=lambda: True, out=stream, addresses=addresses), 0)
        plan = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, plan, True)
        stream.seek(0)
        npm_plans.extract(stream, plan)
        npm_plans.verify(plan, integrities)
        subprocess.run(["chmod", "-R", "a-w", str(plan)], check=True)
        self.addCleanup(subprocess.run, ["chmod", "-R", "u+w", str(plan)])
        argv = [a.replace("/run/stynpilot-npm-cache", str(plan)).replace("/tmp/npm-logs", str(work / ".logs"))
                for a in runner.RECIPES["npm-ci-offline"].argv]
        argv[0] = shutil.which("npm")
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}              # no network needed
        done = subprocess.run(argv, cwd=work, capture_output=True, text=True, timeout=120, env=env)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(sorted(os.listdir(work / "node_modules")), [".package-lock.json", "is-number", "left-pad"])


if __name__ == "__main__":
    unittest.main()
