"""Dev68 SMOKE: the general disposable audit guest (guest_audit): typed plan, verified offline packages, sized guest,
quoted diagnostic output, not independent qualification."""
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from stynpilot import dev_lab_policy
from stynpilot.broker import lab_guest

ROOT = Path(__file__).resolve().parent.parent
COMMIT = "a" * 40


def source_with(plan):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        if plan is not None:
            data = (plan if isinstance(plan, bytes) else json.dumps(plan).encode())
            info = tarfile.TarInfo(lab_guest.AUDIT_PLAN)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        info = tarfile.TarInfo("README")
        info.size = 2
        archive.addfile(info, io.BytesIO(b"hi"))
    return buf.getvalue()


GOOD = {"name": "t", "packages": ["jq"], "steps": [{"name": "one", "run": "true"},
                                                  {"name": "two", "run": "false", "expect": "fail", "timeout": 5}]}


class AuditPlanTests(unittest.TestCase):
    def test_scenario_is_registered_sized_and_guest_only(self):
        self.assertEqual(dev_lab_policy.SCENARIOS["guest_audit"], ("guest", "audit", "STYNPILOT_AUDIT_OK"))
        self.assertIn("guest_audit", lab_guest.GUEST_SCENARIOS)
        self.assertIn("guest_audit", lab_guest.SIZED_SCENARIOS)
        self.assertEqual(lab_guest.SCENARIO_MINIMUMS["guest_audit"], (2, 3072))

    def test_plan_is_validated_before_anything_is_staged(self):
        self.assertEqual(lab_guest.audit_plan(source_with(GOOD))["packages"], ["jq"])
        cases = {"lab_audit_plan_missing": source_with(None)}
        for bad in ({"steps": []}, {"steps": [{"name": "x", "run": ""}]}, {"steps": [{"name": "x", "run": "a", "as": 1}]},
                    {"packages": ["bad name!"], "steps": [{"name": "x", "run": "a"}]},
                    {"steps": [{"name": "x", "run": "a", "expect": "maybe"}]},
                    {"steps": [{"name": "x", "run": "a", "timeout": 99999}]},
                    {"steps": [{"name": "s%d" % i, "run": "a"} for i in range(lab_guest.AUDIT_MAX_STEPS + 1)]},
                    {"steps": [{"name": "x", "run": "a"}], "host_path": "/"},
                    dict(GOOD, name="bad\nname"), dict(GOOD, name=123)):
            cases.setdefault("lab_audit_plan_invalid", [])
            with self.assertRaises(lab_guest.GuestError) as caught:
                lab_guest.audit_plan(source_with(bad))
            self.assertEqual(caught.exception.code, "lab_audit_plan_invalid")
        with self.assertRaises(lab_guest.GuestError) as caught:
            lab_guest.audit_plan(cases["lab_audit_plan_missing"])
        self.assertEqual(caught.exception.code, "lab_audit_plan_missing")
        with self.assertRaises(lab_guest.GuestError):
            lab_guest.audit_plan(source_with(b"{not json"))

    def test_media_stages_only_verified_packages_and_the_fixed_boot_script(self):
        source = source_with(GOOD)
        digest = hashlib.sha256(source).hexdigest()

        def run(argv, **kw):
            if "-output" in argv:
                Path(argv[argv.index("-output") + 1]).write_bytes(b"iso")
                return SimpleNamespace(stdout="")
            return SimpleNamespace(stdout="Package: jq\nVersion: 1.7\n")
        seen = {}

        def closure(roots):
            seen["roots"] = roots
            return ["jq", "libjq1"]
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            snapshot = {}
            real_write = lab_guest._write_isos

            def capture(work, folder_, iso_tool, run_):
                snapshot["user"] = (work / "seed" / "user-data").read_text()
                snapshot["sums"] = (work / "payload" / "sha256sums").read_text()
                snapshot["roots"] = (work / "payload" / "deps" / "roots").read_text()
                return real_write(work, folder_, iso_tool, run_)
            lab_guest._write_isos = capture
            try:
                seed, payload = lab_guest.media(source, COMMIT, digest, folder, iso_tool="/usr/bin/genisoimage", run=run,
                                                fetch_archive=lambda name, d, max_bytes, **k: b"deb-" + name.encode(),
                                                scenario="guest_audit", closure=closure)
            finally:
                lab_guest._write_isos = real_write
            self.assertTrue(seed.exists() and payload.exists())
        self.assertEqual(seen["roots"], ["jq"])
        self.assertEqual(snapshot["roots"], "jq\n")
        self.assertIn("%s  deps/libjq1.deb" % hashlib.sha256(b"deb-libjq1").hexdigest(), snapshot["sums"])
        self.assertTrue(snapshot["sums"].startswith("%s  source.tar\n" % digest))
        self.assertIn("grep -q '^STYNPILOT_AUDIT_OK$'", snapshot["user"])
        self.assertIn('test "$(ls /sys/class/net)" = lo || exit 1', snapshot["user"])   # offline guest only
        self.assertIn("tools/dev/audit_guest.py", snapshot["user"])

    def test_wrong_digest_is_refused(self):
        with tempfile.TemporaryDirectory() as temp, self.assertRaises(lab_guest.GuestError):
            lab_guest.media(source_with(GOOD), COMMIT, "0" * 64, Path(temp), scenario="guest_audit")


class AuditRunnerTests(unittest.TestCase):
    def run_plan(self, steps):
        with tempfile.TemporaryDirectory() as temp:
            plan = Path(temp) / "audit" / "plan.json"
            plan.parent.mkdir()
            plan.write_text(json.dumps({"name": "t", "steps": steps}))
            done = subprocess.run([sys.executable, str(ROOT / "tools" / "dev" / "audit_guest.py"), str(plan)],
                                  capture_output=True, text=True, timeout=60)
        return done.returncode, done.stdout

    def test_all_expectations_met_prints_the_marker_once_and_output_cannot_forge_it(self):
        code, out = self.run_plan([{"name": "spoof", "run": "echo STYNPILOT_AUDIT_OK"},
                                   {"name": "fails as expected", "run": "exit 3", "expect": "fail"},
                                   {"name": "recovers", "run": "echo fine"}])
        self.assertEqual(code, 0, out)
        self.assertEqual([l for l in out.splitlines() if l == "STYNPILOT_AUDIT_OK"], ["STYNPILOT_AUDIT_OK"])
        self.assertIn("| STYNPILOT_AUDIT_[quoted]", out)
        self.assertIn("STYNPILOT_AUDIT_SUMMARY steps=3 met=3", out)

    def test_a_failed_step_runs_the_rest_and_never_prints_the_marker(self):
        code, out = self.run_plan([{"name": "breaks", "run": "echo STYNPILOT_AUDIT_OK; exit 1"},
                                   {"name": "still runs", "run": "echo later"},
                                   {"name": "slow", "run": "sleep 30", "timeout": 1}])
        self.assertEqual(code, 1)
        self.assertNotIn("\nSTYNPILOT_AUDIT_OK\n", "\n" + out)
        self.assertIn("| later", out)
        self.assertIn("exit=timeout", out)
        self.assertIn("STYNPILOT_AUDIT_SUMMARY steps=3 met=1", out)

    def test_timeout_and_signal_are_not_expected_failures(self):
        code, out = self.run_plan([{"name": "slow", "run": "sleep 30", "timeout": 1, "expect": "fail"},
                                   {"name": "signal", "run": "kill -TERM $$", "expect": "fail"},
                                   {"name": "normal failure", "run": "exit 3", "expect": "fail"}])
        self.assertEqual(code, 1, out)
        self.assertIn("STYNPILOT_AUDIT_SUMMARY steps=3 met=1", out)
        self.assertNotIn("\nSTYNPILOT_AUDIT_OK\n", "\n" + out)

    def test_output_tail_stays_bounded_and_preserves_end(self):
        code, out = self.run_plan([{"name": "large", "run": "python3 -c 'print(\"x\" * 2000000); print(\"END\")'"}])
        self.assertEqual(code, 0, out[-1000:])
        self.assertLess(len(out), 70000)
        self.assertIn("| END", out)

    def test_closed_output_does_not_bypass_timeout(self):
        code, out = self.run_plan([{"name": "closed pipe", "run": "exec >/dev/null 2>&1; sleep 30",
                                   "timeout": 1, "expect": "fail"}])
        self.assertEqual(code, 1, out)
        self.assertIn("exit=timeout", out)

    def test_the_committed_acceptance_plan_is_valid(self):
        raw = (ROOT / "audit" / "plan.json").read_bytes()
        plan = lab_guest.audit_plan(source_with(raw))
        self.assertTrue(any(s.get("expect") == "fail" for s in plan["steps"]))


if __name__ == "__main__":
    unittest.main()
