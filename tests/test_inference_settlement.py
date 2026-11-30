import os
import tempfile
import unittest
from pathlib import Path
from stynpilot import inference_settlement as s
from stynpilot.managed_activity import ActivityError


class SettlementTests(unittest.TestCase):
    def setUp(self):
        self.uid=1000
        self.group=s.service_cgroup(self.uid)
        self.cg=str(self.group).removeprefix("/sys/fs/cgroup")
        self.active=True
        self.calls=[]
        self.populated=False
        self.port=b""
        self.override=None
    def command(self,uid,op):
        self.assertEqual(uid,self.uid)
        self.calls.append(op)
        if op=="stop":
            self.active=False
            return ""
        state="active" if self.active else "inactive"
        pid="123" if self.active else "0"
        group=self.cg if self.active else ""
        return f"LoadState=loaded\nActiveState={state}\nMainPID={pid}\nControlGroup={self.override if self.override is not None else group}\n"
    def empty(self,group):
        self.assertEqual(group,self.group)
        return not self.populated
    def settle(self):
        return s.stop_and_verify(self.uid,command=self.command,scan=lambda:self.port,empty=self.empty)
    def test_fixed_stop_and_two_checks(self):
        self.settle()
        self.assertEqual(self.calls,["show","stop","show","show"])
    def test_already_inactive(self):
        self.active=False
        self.settle()
        self.assertNotIn("stop",self.calls)
    def test_remaining_descendants_or_listener(self):
        for populated,port in ((True,b""),(False,b"other listener")):
            self.active=True
            self.populated,self.port=populated,port
            with self.assertRaises(ActivityError):
                self.settle()
    def test_unexpected_cgroup_refused_before_stop(self):
        self.override="/other.service"
        with self.assertRaises(ActivityError):
            self.settle()
        self.assertNotIn("stop",self.calls)
    def test_restart_during_verification(self):
        def scan():
            self.active=True
            return b""
        with self.assertRaises(ActivityError):
            s.stop_and_verify(self.uid,command=self.command,scan=scan,empty=self.empty)
    def test_invalid_uid_and_failed_stop(self):
        with self.assertRaises(ActivityError):
            s.stop_and_verify(0,command=self.command)
        def command(uid,op):
            if op=="stop":raise OSError("not stopped")
            return self.command(uid,op)
        with self.assertRaises(ActivityError):
            s.stop_and_verify(self.uid,command=command,scan=lambda:b"",empty=self.empty)
    def test_cgroup_population_includes_descendants(self):
        with tempfile.TemporaryDirectory() as tmp:
            group=Path(tmp)/"unit"
            self.assertTrue(s.empty_group(group))
            group.mkdir()
            self.assertFalse(s.empty_group(group))
            (group/"cgroup.events").write_text("populated 1\nfrozen 0\n")
            self.assertFalse(s.empty_group(group))
            (group/"cgroup.events").write_text("populated 0\nfrozen 0\n")
            self.assertTrue(s.empty_group(group))

    def idle_fixture(self):
        data = {
            "cgroup.procs": b"123\n",
            "cgroup.stat": b"nr_descendants 0\nnr_dying_descendants 0\n",
            "memory.current": b"123456",
            "memory.stat": b"anon 50000000\nfile 70000\nshmem 0\nfile_mapped 4096\nslab 1000\n",
            "memory.swap.current": b"0",
        }
        def read(path, limit):
            return data[path.name]
        listener = b'LISTEN 0 4096 127.0.0.1:11435 0.0.0.0:* users:(("ollama",pid=123,fd=3))'
        def verify():
            now = iter((0, 11, 22))
            return s.verify_idle(self.uid, command=self.command, scan=lambda:listener, read=read,
                                 clock=lambda:next(now), sleep=lambda _:None)
        return data, verify

    def test_normal_finish_requires_actual_idle_evidence(self):
        data, verify = self.idle_fixture()
        self.assertEqual(verify()["outcome"], "idle")
        anon2g = b"anon 2147483648\nfile 0\nshmem 0\nfile_mapped 0\n"
        mapped2g = b"anon 0\nfile 2147483648\nshmem 0\nfile_mapped 2147483648\n"
        for name, value, reason in (("cgroup.procs", b"123\n124", "model_worker_present"),
                                    ("cgroup.stat", b"nr_descendants 1\nnr_dying_descendants 0", "descendant_cgroup_present"),
                                    ("memory.stat", anon2g, "resident_memory_high"),
                                    ("memory.stat", mapped2g, "resident_memory_high"),
                                    ("memory.stat", b"anon 1\n", "evidence_unreadable"),
                                    ("memory.swap.current", b"1", "swap_in_use")):
            old = data[name]
            data[name] = value
            with self.assertRaises(s.IdleUnverified) as caught:
                verify()
            self.assertEqual(caught.exception.code, "inference_quiescence_unverified")
            self.assertEqual(caught.exception.evidence["reason"], reason, name)
            data[name] = old
        self.assertNotIn("stop",self.calls)

    def test_reclaimable_page_cache_is_not_activity(self):
        """Live Dev44: idle service with ~2 GiB memory.current from the model file's page cache, runner gone."""
        data, verify = self.idle_fixture()
        data["memory.current"] = b"2190000000"
        data["memory.stat"] = b"anon 61000000\nfile 2120000000\nshmem 0\nfile_mapped 3000000\n"
        evidence = verify()
        self.assertEqual(evidence["outcome"], "idle")
        self.assertEqual(evidence["memory_current"], 2190000000)
        self.assertEqual(evidence["memory_resident"], 64000000)
        self.assertIsNone(evidence["reason"])

    def test_unload_in_progress_waits_then_settles_and_samples_are_bounded(self):
        data, _ = self.idle_fixture()
        data["cgroup.procs"] = b"123\n130"                     # the model runner is still exiting
        listener = b'LISTEN 0 4096 127.0.0.1:11435 0.0.0.0:* users:(("ollama",pid=123,fd=3))'
        ticks = {"t": 0.0}
        def sleep(seconds):
            ticks["t"] += seconds
            if ticks["t"] >= 2:
                data["cgroup.procs"] = b"123\n"
        evidence = s.verify_idle(self.uid, command=self.command, scan=lambda: listener,
                                 read=lambda path, limit: data[path.name], clock=lambda: ticks["t"], sleep=sleep,
                                 deadline=s.PROBE_DEADLINE)
        self.assertEqual(evidence["outcome"], "idle")
        data["cgroup.procs"] = b"123\n130"
        ticks["t"] = 0.0
        with self.assertRaises(s.IdleUnverified) as caught:
            s.verify_idle(self.uid, command=self.command, scan=lambda: listener,
                          read=lambda path, limit: data[path.name], clock=lambda: ticks["t"],
                          sleep=lambda x: ticks.__setitem__("t", ticks["t"] + x), deadline=3)
        self.assertEqual(caught.exception.evidence["reason"], "model_worker_present")
        self.assertEqual(caught.exception.evidence["processes"], 2)
        self.assertLessEqual(caught.exception.evidence["samples"], 14)

    def test_evidence_record_is_bounded_typed_and_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(s.last_evidence(tmp))
            s.record_evidence(tmp, "a"*32, {"reason": "resident_memory_high", "samples": 3, "memory_resident": 5,
                                            "raw": "secret text", "active_state": "x"*80}, at=7)
            got = s.last_evidence(tmp)
            self.assertEqual(got, {"job_id": "a"*32, "at": 7, "reason": "resident_memory_high", "samples": 3,
                                   "memory_resident": 5})
            self.assertEqual(os.stat(Path(tmp)/s.EVIDENCE).st_mode & 0o777, 0o600)
            s.record_evidence(tmp, "a"*32, {"reason": "made up"}, at=8)
            self.assertEqual(s.last_evidence(tmp)["reason"], "evidence_unreadable")
            (Path(tmp)/s.EVIDENCE).write_text("{not json")
            self.assertEqual(s.last_evidence(tmp), {"damaged": True})
            with self.assertRaises(ActivityError):
                s.record_evidence(tmp, "../x", {})

    def test_fixed_unprivileged_helper_contract(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        with patch("stynpilot.inference_settlement.pwd.getpwuid",return_value=SimpleNamespace(pw_uid=1000,pw_gid=1000)), \
             patch("stynpilot.inference_settlement.subprocess.run",return_value=SimpleNamespace(stdout=b"ok")) as run:
            self.assertEqual(s.owner_command(1000,"stop"),"ok")
            argv=run.call_args.args[0]
            self.assertEqual(argv[0],"/usr/bin/systemd-run")
            self.assertIn("--uid=1000",argv)
            self.assertIn("--gid=1000",argv)
            self.assertIn("CapabilityBoundingSet=",argv)
            self.assertIn("NoNewPrivileges=yes",argv)
            self.assertIn("RestrictAddressFamilies=AF_UNIX",argv)
            self.assertIn("RuntimeMaxSec=30",argv)
            self.assertEqual(argv[argv.index("--")+1:],["/usr/bin/systemctl","--user","stop",s.UNIT])
            self.assertEqual(run.call_args.kwargs["env"],{"PATH":"/usr/bin:/bin","LC_ALL":"C"})
            with self.assertRaises(ActivityError):
                s.owner_command(1000,"restart")
            run.assert_called_once()

    def test_missing_cgroup_is_not_permission_denial(self):
        from unittest.mock import patch
        def missing(path,limit):
            raise FileNotFoundError()
        with patch("stynpilot.inference_settlement.os.lstat",side_effect=PermissionError()):
            self.assertFalse(s.empty_group(self.group,read=missing))


class ClaimBindingTests(unittest.TestCase):
    def test_binding_is_exact_typed_and_boot_scoped(self):
        boots = {"now": "11111111-2222-3333-4444-555555555555"}
        current = lambda: boots["now"]
        with tempfile.TemporaryDirectory() as tmp:
            job, coding = "a" * 32, "c" * 32
            self.assertIsNone(s.binding(tmp, job))                                 # legacy: unbound
            s.bind(tmp, job, current=current)
            record = s.binding(tmp, job)
            self.assertEqual((record["kind"], record["coding_job_id"]), ("text", None))
            self.assertEqual(os.stat(Path(tmp) / s.BINDING).st_mode & 0o777, 0o600)
            self.assertIsNone(s.binding(tmp, "b" * 32))                           # another claim's record
            self.assertFalse(s.previous_boot(record, current=current))
            boots["now"] = "99999999-2222-3333-4444-555555555555"
            self.assertTrue(s.previous_boot(record, current=current))
            def unreadable():
                raise ActivityError("boot_identity_unreadable")
            self.assertFalse(s.previous_boot(record, current=unreadable))
            self.assertFalse(s.previous_boot(None, current=current))
            s.bind(tmp, job, coding, current=current)
            self.assertEqual(s.binding(tmp, job)["coding_job_id"], coding)
            (Path(tmp) / s.BINDING).write_text('{"job_id": "%s", "kind": "text", "coding_job_id": "%s", "boot_id": "%s"}'
                                               % (job, coding, boots["now"]))
            os.chmod(Path(tmp) / s.BINDING, 0o600)
            self.assertIsNone(s.binding(tmp, job))                                # inconsistent kind: not trusted
            s.unbind(tmp)
            s.unbind(tmp)
            self.assertFalse(os.path.lexists(Path(tmp) / s.BINDING))
            for bad in (("x", None), (job, "y")):
                with self.assertRaises(ActivityError):
                    s.bind(tmp, *bad, current=current)

    def test_boot_identity_is_validated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "boot_id"
            path.write_text("11111111-2222-3333-4444-555555555555\n")
            self.assertEqual(s.boot_id(path), "11111111-2222-3333-4444-555555555555")
            path.write_text("garbage\n")
            with self.assertRaises(ActivityError):
                s.boot_id(path)
