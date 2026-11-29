"""Dev42: root-side evidence for the exact running Ollama process (fake /proc tree; booleans only)."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stynpilot import local_ai_readiness as ready
from stynpilot.broker import ollama_evidence

UID, PID = 1000, 4242
CGROUP = "/user.slice/user-1000.slice/user@1000.service/app.slice/stynpilot-local-ollama.service"
HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.proc = self.root / str(PID)
        (self.proc / "net").mkdir(parents=True)
        (self.proc / "fd").mkdir()
        (self.proc / "comm").write_bytes(b"ollama\n")
        (self.proc / "status").write_bytes(("Name:\tollama\nUid:\t%d\t%d\t%d\t%d\n" % ((UID,) * 4)).encode())
        (self.proc / "cgroup").write_bytes(("0::" + CGROUP + "\n").encode())
        self.environ(dict((k.decode(), v.decode()) for k, v in ready.ENV_REQUIRED.items()))
        self.tables(("tcp", "0100007F", "777"))
        os.symlink("socket:[777]", self.proc / "fd" / "3")
        os.symlink("/dev/null", self.proc / "fd" / "0")

    def environ(self, env, extra=()):
        (self.proc / "environ").write_bytes(b"\0".join([("%s=%s" % kv).encode() for kv in env.items()] + list(extra)))

    def tables(self, *rows):
        for table in ("tcp", "tcp6"):
            lines = [HEAD] + ["   0: %s:%s 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 %s 1\n"
                              % (addr, ollama_evidence.PORT_HEX, inode) for t, addr, inode in rows if t == table]
            (self.proc / "net" / table).write_text("".join(lines))

    def ask(self):
        with patch.object(ollama_evidence.inference_settlement, "service_cgroup",
                          return_value=Path("/sys/fs/cgroup" + CGROUP)):
            return ollama_evidence.evidence(UID, PID, proc_root=self.root)

    def test_exact_running_process_passes(self):
        out = self.ask()
        self.assertTrue(out["process_identified"] and out["loopback_listener_owned"])
        self.assertTrue(all(out["environment"].values()))
        self.assertNotIn("11435", repr(out))                        # no values returned

    def test_running_environment_differs_from_configuration(self):
        env = dict((k.decode(), v.decode()) for k, v in ready.ENV_REQUIRED.items())
        env["OLLAMA_NO_CLOUD"] = "0"                                 # unit changed, but the process still runs old
        self.environ(env)
        self.assertFalse(self.ask()["environment"]["ollama_no_cloud"])
        self.environ(dict(env, OLLAMA_NO_CLOUD="1"), extra=[b"OLLAMA_NO_CLOUD=0"])   # duplicate
        self.assertFalse(self.ask()["environment"]["ollama_no_cloud"])

    def test_another_process_or_address_on_the_port(self):
        for rows in ((("tcp", "0100007F", "999"),),                 # someone else's socket
                     (("tcp", "00000000", "777"),),                  # 0.0.0.0
                     (("tcp", "0100007F", "777"), ("tcp6", "00000000000000000000000000000000", "778")),
                     ()):
            with self.subTest(rows=rows):
                self.tables(*rows)
                self.assertFalse(self.ask()["loopback_listener_owned"])

    def test_wrong_identity_returns_nothing_else(self):
        for name, data in (("comm", b"python3\n"), ("cgroup", b"0::/system.slice/x.service\n"),
                           ("status", b"Uid:\t0\t0\t0\t0\n")):
            with self.subTest(name=name):
                original = (self.proc / name).read_bytes()
                (self.proc / name).write_bytes(data)
                self.assertEqual(self.ask(), {"process_identified": False})
                (self.proc / name).write_bytes(original)
        with self.assertRaises(ValueError):
            ollama_evidence.evidence(UID, 1, proc_root=self.root)


class ReadinessWithInstallerEvidenceTests(unittest.TestCase):
    def test_installer_evidence_replaces_the_degraded_sandbox_view(self):
        try:
            import test_local_ai_readiness as base
        except ImportError:
            from tests import test_local_ai_readiness as base
        case = base.SandboxedOwnerServiceTests("test_ready_and_private_environment")
        case.setUp()
        try:
            good = {"process_identified": True, "loopback_listener_owned": True,
                    "environment": {k.decode().lower(): True for k in ready.ENV_REQUIRED}}
            report = ready.inspect(run=case.run_cmd, read=case.read, uid=1000, inventory=lambda: __import__('json').dumps(case.inventory).encode(),
                                   evidence=lambda pid: good)
            self.assertTrue(report["resource_checks_passed"], report)
            self.assertEqual((report["environment_source"], report["listener_source"]), ("installer", "installer"))
            for bad in ({**good, "loopback_listener_owned": False}, {**good, "process_identified": False},
                        {**good, "environment": {**good["environment"], "ollama_no_cloud": False}}, None):
                report = ready.inspect(run=case.run_cmd, read=case.read, uid=1000, inventory=lambda: __import__('json').dumps(case.inventory).encode(),
                                       evidence=lambda pid, bad=bad: bad)
                self.assertFalse(report["resource_checks_passed"], bad)
        finally:
            case.doCleanups()
