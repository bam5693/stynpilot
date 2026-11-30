"""Dev46.1: Node's fs.copyFile/fs.cp were killed with SIGSYS in job sandboxes (libuv calls fchown after a copy).

fchown is re-allowed like setfsuid; without capabilities the kernel refuses every owner/group change, and the self-test
check chown_identity_fixed proves it where the syscall filter applies.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from stynpilot import runner
from stynpilot.broker import selftest


class SyscallExceptionTests(unittest.TestCase):
    """Dev46.1: Node's fs.copyFile/fs.cp were killed (SIGSYS) by the @chown part of ~@privileged."""

    def test_only_fchown_and_setfsuid_are_re_allowed(self):
        self.assertEqual(runner.ALLOWED_EXTRA_SYSCALLS, ("setfsuid", "fchown"))
        cmd = runner.unit_command("a" * 16, ("/usr/bin/node", "x"), "/home/o/StyNpilot-Projects/site", seconds=60,
                                  memory_mb=256, tasks=64)
        props = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-p"]
        self.assertIn("SystemCallFilter=~@privileged @resources", props)
        self.assertIn("SystemCallFilter=setfsuid fchown", props)
        for still_denied in ("chown", "lchown", "fchownat"):
            self.assertFalse(any(still_denied in p.split() for p in props if p.startswith("SystemCallFilter=") and "~" not in p))
        self.assertIn("CapabilityBoundingSet=", props)
        self.assertIn("NoNewPrivileges=yes", props)
        self.assertIn("SupplementaryGroups=", props)

    def test_the_self_test_requires_proof_that_fchown_changes_nothing(self):
        self.assertIn("chown_identity_fixed", selftest.STRICT_REQUIRED)
        lines = ["PASS " + n for n in selftest.REQUIRED + selftest.OPTIONAL] + ["PASS setid_calls_denied"]
        self.assertFalse(selftest._judge(lines, True, strict_limits=True)["ok"])          # unseen: fails
        self.assertFalse(selftest._judge(lines + ["FAIL chown_identity_fixed"], True, strict_limits=True)["ok"])
        self.assertTrue(selftest._judge(lines + ["PASS chown_identity_fixed"], True, strict_limits=True)["ok"])

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("setpriv"), "needs root to drop to an unprivileged id")
    def test_the_probe_passes_for_an_unprivileged_id_and_fails_for_root(self):
        start = selftest.PROBE.index('CHOWN = r"""')
        body = selftest.PROBE[start:selftest.PROBE.index('chown_ok, chown_diag')]
        uid = gid = 65534
        script = ("import json, subprocess, sys\nc = json.loads(sys.argv[1])\n" + body +
                  "print(json.dumps(chown_fixed()))\n")
        conf = json.dumps({"owner_uid": 1000, "run_uid": uid, "run_gid": gid})
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        os.chmod(tmp, 0o777)
        env = {"PATH": "/usr/bin:/bin", "TMPDIR": tmp}
        done = subprocess.run(["setpriv", "--reuid=%d" % uid, "--regid=%d" % gid, "--clear-groups", "--",
                               shutil.which("python3"), "-I", "-c", script, conf], capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(json.loads(done.stdout.strip().splitlines()[-1]), [True, "0:EPERM-EPERM-EPERM-EPERM-%d-%d" % (uid, gid)],
                         done.stderr)
        as_root = subprocess.run([shutil.which("python3"), "-I", "-c", script, json.dumps({"owner_uid": 1000, "run_uid": 0, "run_gid": 0})],
                                 capture_output=True, text=True, timeout=60)
        self.assertFalse(json.loads(as_root.stdout.strip().splitlines()[-1])[0])     # root CAN change owners: not "fixed"


if __name__ == "__main__":
    unittest.main()
