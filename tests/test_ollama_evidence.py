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
        self.exe = self.root / "usr-local-bin-ollama"
        self.exe.write_bytes(b"\x7fELF")
        os.symlink(self.exe, self.proc / "exe")
        self.start("12345")
        (self.proc / "status").write_bytes(("Name:\tollama\nUid:\t%d\t%d\t%d\t%d\n" % ((UID,) * 4)).encode())
        (self.proc / "cgroup").write_bytes(("0::" + CGROUP + "\n").encode())
        self.environ(dict((k.decode(), v.decode()) for k, v in ready.ENV_REQUIRED.items()))
        self.tables(("tcp", "0100007F", "777"))
        os.symlink("socket:[777]", self.proc / "fd" / "3")
        os.symlink("/dev/null", self.proc / "fd" / "0")

    def start(self, value):
        (self.proc / "stat").write_text("%d (ollama) S 1 %d %d 0 -1 0 0 0 0 0 0 0 0 0 20 0 9 0 %s 0 0\n"
                                        % (PID, PID, PID, value))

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
            return ollama_evidence.evidence(UID, PID, main_pid=self.main_pid, executable=str(self.exe),
                                            proc_root=self.root)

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
        self.assertEqual(ollama_evidence.evidence(UID, 1, main_pid=1, executable=str(self.exe), proc_root=self.root),
                         {"process_identified": False})

    main_pid = PID

    def test_not_the_units_main_process_or_another_executable(self):
        self.main_pid = PID + 1                                    # owner service named a different PID
        self.assertEqual(self.ask(), {"process_identified": False})
        self.main_pid = PID
        other = self.root / "fake-ollama"
        other.write_bytes(b"\x7fELF")
        os.unlink(self.proc / "exe")
        os.symlink(other, self.proc / "exe")                       # same comm "ollama", different binary
        self.assertEqual(self.ask(), {"process_identified": False})

    def test_replacement_during_the_read_fails(self):
        original = ollama_evidence._listeners
        calls = {"n": 0}

        def replaced_midway(proc):
            calls["n"] += 1
            if calls["n"] == 1:
                self.start("99999")                                # a new process now holds this PID
            return original(proc)
        with patch.object(ollama_evidence, "_listeners", replaced_midway):
            out = self.ask()
        self.assertFalse(out["process_identified"])
        self.assertFalse(out["loopback_listener_owned"])

    def test_listener_reassigned_during_the_read_fails(self):
        original = ollama_evidence._listeners
        calls = {"n": 0}

        def moved(proc):
            calls["n"] += 1
            if calls["n"] == 2:
                self.tables(("tcp", "0100007F", "999"))
            return original(proc)
        with patch.object(ollama_evidence, "_listeners", moved):
            self.assertFalse(self.ask()["process_identified"])

    def test_socket_ownership_lost_while_the_listener_table_stays_the_same(self):
        original = ollama_evidence._sockets
        calls = {"n": 0}

        def handed_over(proc):
            calls["n"] += 1
            if calls["n"] == 2:                                    # Ollama closed it; another process holds inode 777
                os.unlink(self.proc / "fd" / "3")
            return original(proc)
        with patch.object(ollama_evidence, "_sockets", handed_over):
            out = self.ask()
        self.assertEqual(calls["n"], 2)                            # descriptors really re-read at the end
        self.assertFalse(out["process_identified"])
        self.assertFalse(out["loopback_listener_owned"])

    def test_unreadable_proc_fails_closed(self):
        (self.proc / "environ").unlink()
        with self.assertRaises(OSError):
            self.ask()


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
