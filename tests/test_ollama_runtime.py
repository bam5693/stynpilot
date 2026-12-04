"""Dev45 (review 80bbdfc B2/S1): root-held, content-addressed Ollama runtime; exact launch and running identity."""
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot.broker import ollama_runtime as rt
from stynpilot.managed_activity import ActivityError

UID = os.getuid()
REAL_POPEN = subprocess.Popen


def local_popen(argv, **kw):
    """Run the fixed helper's own Python code locally instead of through systemd-run (same stream, same checks)."""
    assert argv[0] == "/usr/bin/systemd-run" and "ProtectHome=read-only" in argv
    code, source = argv[-2], argv[-1]
    return REAL_POPEN([sys.executable, "-IB", "-c", code, source], **kw)


def release(folder, exe=b"\x7fELF fake ollama", lib=True):
    (folder / "bin").mkdir(parents=True, exist_ok=True)
    (folder / "bin" / "ollama").write_bytes(exe)
    os.chmod(folder / "bin" / "ollama", 0o755)
    if lib:
        (folder / "lib" / "ollama").mkdir(parents=True, exist_ok=True)
        (folder / "lib" / "ollama" / "libggml-cpu.so.1").write_bytes(b"lib")
        os.symlink("libggml-cpu.so.1", folder / "lib" / "ollama" / "libggml-cpu.so")
    (folder / "README").write_text("not copied")
    return str(folder)


class Manager:
    def __init__(self, active="inactive", load="not-found"):
        self.active, self.load, self.calls, self.launched, self.exe = active, load, [], [], None
        self.start_exe = "same"

    def systemctl(self, argv):
        self.calls.append(argv)
        if argv[0] == "reset-failed":
            self.load, self.active = "not-found", "inactive"
        if argv[0] == "stop":
            self.active = "inactive"
        return "LoadState=%s\nActiveState=%s\n" % (self.load, self.active)

    def launch(self, argv):
        self.launched.append(argv)
        self.load, self.active = "loaded", "active"
        self.exe = argv[-2] if self.start_exe == "same" else self.start_exe

    def identity(self):
        return self.exe if self.active == "active" else None


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(os.path.realpath(tmp.name))
        self.root = self.tmp / "store" / "ollama"
        self.src = release(self.tmp / "home" / "ollama")
        # Synthetic tiny archives must not depend on the authority tmpfs capacity.
        capacity = patch.object(rt, "_usable", return_value=16 * 1024 * 1024)
        capacity.start()
        self.addCleanup(capacity.stop)
        patcher = patch.object(rt.subprocess, "Popen", side_effect=local_popen)
        patcher.start()
        self.addCleanup(patcher.stop)

    def capture(self, source=None, **kw):
        return rt.capture(UID, os.getgid(), source or self.src, root=self.root, **kw)

    def test_capture_copies_only_the_release_members_into_an_immutable_root_held_tree(self):
        got = self.capture()
        tree = self.root / got["tree_sha256"]
        self.assertTrue((tree / "bin" / "ollama").is_file())
        self.assertTrue((tree / "lib" / "ollama" / "libggml-cpu.so").is_symlink())
        self.assertFalse((tree / "README").exists())
        self.assertEqual(got["files"], 2)
        self.assertEqual(os.stat(tree / "bin" / "ollama").st_mode & 0o777, 0o555)
        self.assertEqual(os.stat(tree).st_mode & 0o777, 0o755)
        self.assertEqual(rt.verify_tree(got["tree_sha256"], root=self.root, executable=got["executable_sha256"]),
                         str(tree / "bin" / "ollama"))
        self.assertEqual(self.capture()["tree_sha256"], got["tree_sha256"])      # same bytes, same copy
        self.assertEqual(sorted(p.name for p in (self.root / ".staging").iterdir()), [])

    def test_later_changes_to_the_source_cannot_change_what_was_approved(self):
        got = self.capture()
        Path(self.src, "bin", "ollama").write_bytes(b"replaced after approval")
        os.chmod(Path(self.src).parent, 0o775)                                   # group-writable ancestors: irrelevant
        self.assertTrue(rt.verify_tree(got["tree_sha256"], root=self.root, executable=got["executable_sha256"]))
        stored = self.root / got["tree_sha256"] / "bin" / "ollama"
        os.chmod(stored, 0o755)
        stored.write_bytes(b"tampered store")
        with self.assertRaises(ActivityError) as caught:
            rt.verify_tree(got["tree_sha256"], root=self.root, executable=got["executable_sha256"])
        self.assertEqual(caught.exception.code, "local_ai_runtime_bytes_changed")

    def test_capture_refuses_low_disk_before_streaming(self):
        with patch.object(rt, "_usable", return_value=0), patch.object(rt.subprocess, "Popen") as launch:
            with self.assertRaises(ActivityError) as caught:
                self.capture()
            self.assertEqual(caught.exception.code, "local_ai_runtime_disk_low")
            launch.assert_not_called()

    def test_capture_refusals(self):
        with self.assertRaises(ActivityError) as caught:
            self.capture(forbidden=[str(self.tmp / "home")])
        self.assertEqual(caught.exception.code, "local_ai_runtime_path_in_ai_writable_folder")
        for bad, code in (("/tmp/ollama", "local_ai_runtime_path_unsafe"), ("relative", "local_ai_runtime_path_invalid"),
                          (self.src + "/../x", "local_ai_runtime_path_invalid")):
            with self.assertRaises(ActivityError) as caught:
                rt.capture(UID, os.getgid(), bad, root=self.root)
            self.assertEqual(caught.exception.code, code, bad)
        empty = self.tmp / "empty"
        empty.mkdir()
        with self.assertRaises(ActivityError) as caught:
            self.capture(str(empty))
        self.assertEqual(caught.exception.code, "local_ai_runtime_executable_missing")
        escaping = Path(release(self.tmp / "escape", lib=False))
        (escaping / "lib" / "ollama").mkdir(parents=True)
        os.symlink("/etc/passwd", escaping / "lib" / "ollama" / "evil.so")
        with self.assertRaises(ActivityError) as caught:
            self.capture(str(escaping))
        self.assertEqual(caught.exception.code, "local_ai_runtime_bundle_link_unsafe")
        linked = self.tmp / "linked"
        os.symlink(self.src, linked)
        with self.assertRaises(ActivityError):
            self.capture(str(linked))                                            # the top folder is never followed

    def policy(self):
        got = self.capture()
        return {"request_id": "a" * 64, "tree_sha256": got["tree_sha256"],
                "executable_sha256": got["executable_sha256"], "granted_at": 1}

    def start(self, m, policy, **kw):
        return rt.start(policy, systemctl=m.systemctl, launch=m.launch, identity=m.identity,
                        claim_held=kw.pop("claim_held", False), paused=kw.pop("paused", False), root=self.root,
                        sleep=lambda s: None, **kw)

    def test_exact_launch_and_proven_running_identity(self):
        policy, m = self.policy(), Manager()
        for kw, code in (({"paused": True}, "delegated_automation_paused"), ({"claim_held": True}, "managed_activity_busy")):
            with self.assertRaises(ActivityError) as caught:
                self.start(m, policy, **kw)
            self.assertEqual(caught.exception.code, code)
        with self.assertRaises(ActivityError):
            self.start(m, None)
        self.assertEqual(m.launched, [])
        done = self.start(m, policy)
        self.assertTrue(done["started"] and done["managed"])
        argv = m.launched[0]
        exe = str(self.root / policy["tree_sha256"] / "bin" / "ollama")
        self.assertEqual(argv, rt.start_argv(exe))
        self.assertIn("--property=UnsetEnvironment=" + rt.UNSET, argv)
        self.assertEqual(argv[-3:], ["--", exe, "serve"])
        self.assertTrue(self.start(m, policy)["already_running"])               # same exact runtime: managed
        self.assertEqual(len(m.launched), 1)

    def test_launch_allowlist_is_the_whole_argv(self):
        exe = str(self.root / ("b" * 64) / "bin" / "ollama")
        good = rt.start_argv(exe)
        self.assertTrue(rt.launch_allowed(good, root=self.root))
        for bad in (good[:-1] + ["run", "x"], good + ["--host"], good[:3] + good[4:],
                    rt.start_argv(str(self.tmp / "home/ollama/bin/ollama")),
                    rt.start_argv(str(self.root / ("b" * 64) / "bin" / "ollama2")),
                    [a.replace("MemoryMax=9G", "MemoryMax=90G") for a in good], "string"):
            self.assertFalse(rt.launch_allowed(bad, root=self.root), bad)

    def test_unmanaged_running_instance_changed_bytes_and_identity_failure(self):
        policy = self.policy()
        other = Manager(active="active", load="loaded")
        other.exe = "/home/owner/ollama/bin/ollama"
        with self.assertRaises(ActivityError) as caught:
            self.start(other, policy)
        self.assertEqual(caught.exception.code, "local_ai_runtime_unmanaged_instance_running")
        self.assertEqual(other.launched, [])
        self.assertNotIn(["stop", rt.UNIT], other.calls)                         # never stopped by us
        wrong = Manager()
        wrong.start_exe = "/usr/bin/something-else"
        with self.assertRaises(ActivityError) as caught:
            self.start(wrong, policy)
        self.assertEqual(caught.exception.code, "local_ai_runtime_identity_unverified")
        self.assertIn(["stop", rt.UNIT], wrong.calls)                            # our own unproven launch only
        stored = self.root / policy["tree_sha256"] / "bin" / "ollama"
        os.chmod(stored, 0o755)
        stored.write_bytes(b"x")
        fresh = Manager()
        with self.assertRaises(ActivityError) as caught:
            self.start(fresh, policy)
        self.assertEqual(caught.exception.code, "local_ai_runtime_bytes_changed")
        self.assertEqual(fresh.launched, [])

    def test_policy_record_strict_and_old_format_needs_reapproval(self):
        state = self.tmp / "state"
        state.mkdir(mode=0o700)
        rt.write_policy(state, "b" * 64, "c" * 64, "d" * 64, clock=lambda: 5)
        self.assertEqual(rt.read_policy(state)["tree_sha256"], "c" * 64)
        (state / rt.POLICY).write_text('{"request_id": "%s", "executable": "/x/ollama", "sha256": "%s", "granted_at": 1}'
                                       % ("a" * 64, "b" * 64))
        os.chmod(state / rt.POLICY, 0o600)
        with self.assertRaises(ActivityError):
            rt.read_policy(state)
        self.assertTrue(rt.remove_policy(state))
        self.assertFalse(rt.remove_policy(state))

    def test_running_executable_is_read_from_proc(self):
        self.assertIsNone(rt.running_executable("MainPID=0\n"))
        self.assertIsNone(rt.running_executable("MainPID=1\n"))
        self.assertEqual(rt.running_executable("MainPID=%d\n" % os.getpid()), os.readlink("/proc/self/exe"))


@unittest.skipIf(UID == 0, "the managed runtime needs an unprivileged owner account")
class ExecutorRuntimeTests(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        from stynpilot.broker.service import BrokerService
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(temp.cleanup)
        self.root = Path(os.path.realpath(temp.name))
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.executor = Executor(state_dir=self.state, owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock(), owner_uid=UID)
        self.executor.runtime_root = self.root / "store" / "ollama"
        # Dev67: the reservation ledger needs measured facts (the job sandbox hides /proc/meminfo); 32 GB Ryzen.
        self.executor.resource_facts = lambda: {"cpus": 24, "memory_total_mb": 31800, "root_free_mb": 800000}
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.service = BrokerService(socket_path=self.state / "socket", executor=self.executor, allowed_uid=1)
        self.src = release(self.root / "home" / "ollama")
        capacity = patch.object(rt, "_usable", return_value=16 * 1024 * 1024)
        capacity.start()
        self.addCleanup(capacity.stop)
        self.manager = Manager()

        def owner_systemctl(uid, argv, launch=False, **kw):
            self.assertEqual(uid, UID)
            if launch:
                return self.manager.launch(argv)
            if "--property=MainPID" in argv:
                return "MainPID=%s\n" % ("4242" if self.manager.active == "active" else "0")
            return self.manager.systemctl(argv)
        for target, fn in (("stynpilot.local_ai_containment.owner_systemctl", owner_systemctl),
                           ("stynpilot.broker.ollama_runtime.subprocess.Popen", local_popen)):
            patcher = patch(target, side_effect=fn)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch("stynpilot.broker.ollama_runtime.running_executable",
                        side_effect=lambda show: self.manager.exe if "4242" in show else None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def runner(self, call, args=None):
        return self.service.handle({"op": "runner", "call": call, "args": args or {}})

    def payload(self, captured=None, **extra):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fields = ({k: captured[k] for k in ("tree_sha256", "executable_sha256", "files", "bytes")} if captured else
                  {"tree_sha256": "", "executable_sha256": "", "files": 0, "bytes": 0})
        return {"kind": "runner", "action": "local_ai_runtime", "name": "stynpilot-local-ollama", "owner": "owner",
                "device": "dtdev_SYNTHETIC900", "client": "assistant", "mode": "grant" if captured else "revoke",
                **fields, "expires_at": expires, **extra}

    def run_approved(self, payload, passkey=True):
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        if not answer["ok"]:
            return answer
        request = {"op": "runner_admin", "payload": payload, "challenge": answer["challenge"]["challenge"], "proof": "t"}
        proof = ("proof-" + os.urandom(6).hex(), {"kid": "fixture"} if passkey else None)
        with patch.object(self.executor, "_prove", return_value=proof), patch.object(self.executor, "_used_passkey"):
            return {**self.service.handle(request), "summary": answer["challenge"]["summary"]}

    def test_capture_approve_start_restart_and_revoke(self):
        self.assertEqual(self.runner("local_ai_runtime_start")["error"], "local_ai_runtime_not_approved")
        captured = self.runner("local_ai_runtime_capture", {"source": self.src})["result"]
        good = self.payload(captured)
        for bad in (self.payload(captured, files=captured["files"] + 1), self.payload(captured, tree_sha256="0" * 64),
                    self.payload(captured, extra=1), self.payload(captured, mode="revoke")):
            self.assertFalse(self.run_approved(bad)["ok"], bad)
        self.assertEqual(self.run_approved(good, passkey=False)["error"], "local_ai_runtime_requires_passkey")
        approved = self.run_approved(good)
        self.assertTrue(approved["result"]["ok"], approved)
        self.assertTrue(approved["result"]["start"]["started"], approved)
        self.assertIn(captured["tree_sha256"], " ".join(approved["summary"]))
        status = self.runner("local_ai_runtime_status")["result"]
        self.assertEqual((status["approved"], status["runtime_intact"], status["running_is_approved_runtime"]),
                         (True, True, True))
        self.manager.active, self.manager.load = "inactive", "not-found"            # settlement or reboot
        self.assertTrue(self.runner("local_ai_runtime_start")["result"]["started"])
        from stynpilot import managed_activity
        self.manager.active, self.manager.load = "inactive", "not-found"
        managed_activity.claim(self.state, "inference", "c" * 32)
        self.assertEqual(self.runner("local_ai_runtime_start")["error"], "managed_activity_busy")
        managed_activity.finish(self.state, "inference", "c" * 32)
        revoke = self.run_approved(self.payload())
        self.assertTrue(revoke["result"]["removed"], revoke)
        self.assertIn("keeps running", revoke["result"]["note"])
        self.assertEqual(self.runner("local_ai_runtime_start")["error"], "local_ai_runtime_not_approved")
        self.assertEqual(len(self.manager.launched), 2)


if __name__ == "__main__":
    unittest.main()
