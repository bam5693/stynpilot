"""Dev62.1: a release BUILD can be stopped right away (no 24-hour wait), safely, by whoever may stop it."""
import fcntl
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
try:
    import test_release_authority as tra
    from stynpilot.broker.release_authority import Authority, AuthorityError
except ImportError:          # pragma: no cover
    tra = None

COMMIT = "c" * 40
VERSION = "0.1.0~dev4"


@unittest.skipIf(tra is None or tra.tu is None, "needs the release test harness")
class BuildCancelTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = Path(t.name)
        os.chmod(self.tmp, 0o700)
        self.machine = tra.FakeMachine(b"!<arch>\npretend package contents" * 100)
        self.http = tra.FakeGitHub()
        self.cancel_at = None                     # the step (by a word in its command) during which a cancel arrives
        self.answers = []

        def sandbox(job, argv, workspace, **kw):
            return ["env", "WORKSPACE=" + workspace] + argv

        def run(argv, timeout, cwd=None, env=None):
            if self.cancel_at and argv[0] == "env" and any(self.cancel_at in a for a in argv):
                self.cancel_at = None
                self.answers.append(self.auth.cancel_build(COMMIT, "claude"))      # arrives while the step runs
            return self.machine(argv, timeout, cwd=cwd, env=env)
        self.auth = Authority(self.tmp, run=run, http=self.http, build_prefix=["env"], inspect=tra.accept_all,
                              fetch=self.http.fetch, sandbox=sandbox, work_root=self.tmp / "work")
        self.auth.init_key()
        self.auth.set_token("github_pat_" + "A" * 30)

    def stops(self):
        return [a[-1] for a in self.machine.stopped if a[:2] == ["systemctl", "stop"]]

    def test_a_cancel_during_a_step_stops_that_unit_and_the_build_ends_cancelled(self):
        self.cancel_at = "pytest"
        record = self.auth.prepare(COMMIT, VERSION, "x", requested_by="claude")
        self.assertEqual((record["state"], record["why"]), ("cancelled", "cancelled_on_request"))
        self.assertTrue(self.answers[0]["cancel_requested"])
        self.assertNotIn("sha256", record)                                   # never "ready"
        stopped = self.stops()
        self.assertTrue(stopped and all(u.startswith("stynpilot-job-") for u in stopped))
        self.assertFalse(any("pytest" in " ".join(c) for c in self.machine.calls[self.machine.calls.index(
            next(c for c in self.machine.calls if "pytest" in " ".join(c))) + 1:]))   # nothing after the stopped step
        with self.assertRaisesRegex(AuthorityError, "no_build_running"):
            self.auth.cancel_build(COMMIT, "claude")                          # finished: nothing to cancel
        self.assertEqual(self.auth.prepare(COMMIT, VERSION, "x")["state"], "ready")   # a new build starts clean

    def test_a_cancel_between_steps_starts_no_further_step(self):
        self.cancel_at = "init"                                               # during the first git step
        record = self.auth.prepare(COMMIT, VERSION, "x")
        self.assertEqual(record["state"], "cancelled")
        self.assertEqual([c for c in self.machine.calls if c[0] != "/usr/bin/cat"][-1][:2], ["/usr/bin/git", "init"])

    def test_cancel_while_constructing_command_prevents_launch(self):
        original = self.auth.sandbox
        def sandbox(job, argv, workspace, **kw):
            self.auth.cancel_build(COMMIT, "claude")
            return original(job, argv, workspace, **kw)
        self.auth.sandbox = sandbox
        record = self.auth.prepare(COMMIT, VERSION, "x", requested_by="claude")
        self.assertEqual(record["state"], "cancelled")
        self.assertFalse(any(c[:2] == ["/usr/bin/git", "init"] for c in self.machine.calls))

    def test_cancel_after_build_result_before_terminal_record(self):
        build = self.auth._build
        def late_cancel(*args, **kw):
            result = build(*args, **kw)
            self.auth.cancel_build(COMMIT, "claude")
            return result
        self.auth._build = late_cancel
        record = self.auth.prepare(COMMIT, VERSION, "x", requested_by="claude")
        self.assertEqual(record["state"], "cancelled")
        self.assertNotIn("sha256", record)

    def test_unverified_stop_blocks_new_build_until_recovered(self):
        self.machine.unit_state = "active"
        record = self.auth.prepare(COMMIT, VERSION, "x", requested_by="claude")
        self.assertEqual(record["state"], "building")
        self.assertEqual(record["why"], "sandbox_did_not_stop")
        with self.assertRaisesRegex(AuthorityError, "previous_build_requires_cancellation"):
            self.auth.prepare("d" * 40, VERSION, "x")
        self.machine.unit_state = "inactive"
        self.assertEqual(self.auth.cancel_build(COMMIT, "owner")["state"], "cancelled")

    def test_a_ready_or_unknown_build_is_never_cancelled(self):
        self.assertEqual(self.auth.prepare(COMMIT, VERSION, "x")["state"], "ready")
        with self.assertRaisesRegex(AuthorityError, "no_build_running"):
            self.auth.cancel_build(COMMIT, "claude")
        with self.assertRaisesRegex(AuthorityError, "no_build_running"):
            self.auth.cancel_build("d" * 40, "claude")
        with self.assertRaisesRegex(AuthorityError, "no_build_running"):
            self.auth.cancel_build("../x", "claude")

    def orphan(self, unit="stynpilot-job-" + "a" * 24 + ".service"):
        self.auth._save(COMMIT, {"state": "building", "commit": COMMIT, "version": VERSION, "started": 1,
                                 "phase": "tests", "unit": unit, "requested_by": "claude"})
        return Authority(self.tmp, run=self.machine, http=self.http, build_prefix=["env"],
                         inspect=tra.accept_all, fetch=self.http.fetch)           # the installer after a restart

    def test_a_build_left_running_by_a_restart_is_closed_after_its_unit_is_verified_stopped(self):
        unit = "stynpilot-job-" + "a" * 24 + ".service"
        restarted = self.orphan(unit)
        record = restarted.cancel_build(COMMIT, "owner")
        self.assertEqual((record["state"], record["why"]), ("cancelled", "cancelled_on_request"))
        self.assertIn(unit, self.stops())
        self.machine.unit_state = "active"                                   # a unit that will not stop: refuse
        self.orphan(unit)
        with self.assertRaisesRegex(AuthorityError, "sandbox_did_not_stop"):
            restarted.cancel_build(COMMIT, "owner")
        self.assertEqual(restarted.status(COMMIT)["state"], "building")

    def test_a_build_lock_held_by_something_unknown_is_not_guessed_about(self):
        restarted = self.orphan()
        fd = os.open(self.tmp / "release" / "build.lock", os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaisesRegex(AuthorityError, "build_state_uncertain"):
            restarted.cancel_build(COMMIT, "owner")
        self.assertEqual(restarted.status(COMMIT)["state"], "building")
        self.assertTrue(restarted.status(COMMIT)["cancel_requested"])          # recorded; ends at its next check


@unittest.skipIf(tra is None or tra.tu is None, "needs the release test harness")
class ExecutorBuildCancelTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import Mock
        from stynpilot.broker.executor import Executor
        t = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(t.cleanup)
        state = Path(t.name) / "state"
        state.mkdir(mode=0o700)
        self.executor = Executor(state_dir=state, owner="owner", device="dtdev_SYNTHETIC904", verifier=Mock(),
                                 require_root=False, passkeys=Mock(), owner_uid=1000)
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.authority = Mock()
        self.authority.status.return_value = {"state": "building", "requested_by": "claude"}
        self.authority.cancel_build.return_value = {"state": "building", "cancel_requested": True}
        self.executor.authority = self.authority

    def test_only_the_assistant_that_started_it_or_the_owner_may_cancel(self):
        from stynpilot.broker.executor import ExecutionDenied
        with self.assertRaisesRegex(ExecutionDenied, "build_not_yours_to_cancel"):
            self.executor.release_build_cancel(COMMIT, "chatgpt")
        self.authority.cancel_build.assert_not_called()
        self.assertTrue(self.executor.release_build_cancel(COMMIT, "claude")["cancel_requested"])
        self.executor.release_build_cancel(COMMIT, by_owner=True)
        self.assertEqual([c.args for c in self.authority.cancel_build.call_args_list],
                         [(COMMIT, "claude"), (COMMIT, "owner")])


if __name__ == "__main__":
    unittest.main()
