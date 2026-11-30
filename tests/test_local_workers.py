"""Dev43 #5: the shared task board drives the local coding worker, with claims enforced end to end."""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stynpilot import board as board_mod, projects_helper, runner
from stynpilot.board import Board, Denied
from stynpilot.broker import jobs as jobs_mod
from stynpilot.projects_helper import Refuse
from stynpilot.server.local_workers import LOCAL_CODER, Dispatcher

WS = "/home/o/StyNpilot-Projects/app"
RELAY = "/home/o/.local/state/stynpilot/relay/" + "a" * 32 + ".sock"
OPENCODE = "/var/lib/stynpilot-tools/opencode-1.19.6/opencode"


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


class Harness:
    """Fakes for everything outside the dispatcher; records what it was asked to do."""

    def __init__(self, test):
        self.test = test
        self.ready = True
        self.visible = {("chatgpt-client", "app")}
        self.active_clients = {"chatgpt-client"}
        self.started, self.cancelled, self.files, self.removed = [], [], {}, []
        self.fail_start = None
        self.running = set()                     # job ids NOT proven stopped
        self.cancel_fails = False
        self.asked, self.settled, self.start_anyway = [], [], False
        self.output = "patched src/app.py"

    def coding_job(self, client, workspace, task_file, authorized, *, writable=None, on_end=None, job_id=None):
        self.asked.append(job_id)
        if self.fail_start:
            if self.start_anyway:                    # the installer started it, but the reply was lost
                self.running.add(job_id)
            raise self.fail_start
        job = {"client": client, "workspace": workspace, "task_file": task_file, "authorized": authorized,
               "writable": writable, "on_end": on_end, "job_id": job_id}
        self.started.append(job)
        self.running.add(job["job_id"])
        return {"job_id": job["job_id"]}

    def cancel(self, jid, client):
        self.cancelled.append((jid, client))
        if self.cancel_fails:
            raise OSError("installer did not answer")

    def settle(self, jid):
        """The installer's durable cancel of one exact id: a never-started id is recorded, so it is stopped."""
        self.settled.append(jid)
        if self.cancel_fails:
            raise OSError("installer did not answer")
        return jid not in self.running

    def end(self, index, state):
        """The job is proven stopped: the coordinator's watcher calls on_end only then."""
        job = self.started[index]
        self.running.discard(job["job_id"])
        job["on_end"](state)

    def kwargs(self, clock, monotonic):
        return dict(can_start=lambda: self.ready, coding_job=self.coding_job, job_cancel=self.cancel,
                    job_stopped=lambda jid, client: jid not in self.running,
                    job_settle=self.settle,
                    job_output=lambda jid, client: self.output,
                    workspace_visible=lambda client, ws: (client, ws) in self.visible,
                    client_active=lambda client: client in self.active_clients,
                    write_task=self.write_task, remove_task=lambda ws, rel: self.removed.append((ws, rel)),
                    clock=clock, monotonic=monotonic)

    def write_task(self, project, task_id, text):
        rel = "stynpilot-tasks/%s.md" % task_id
        self.files[(project, rel)] = text
        return rel


class DispatcherCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.chmod(self.tmp, 0o700)
        self.clock = Clock()
        self.board = Board(self.tmp / "board.sqlite3", clock=self.clock)
        self.board.enroll_assistant("chatgpt-client", "chatgpt", "chatgpt", ["app", "site"], can_assign=True)
        self.board.enroll_assistant("claude-client", "claude", "claude", ["app"])
        self.board.enroll_assistant(LOCAL_CODER, "local-coder", "local", ["app"])
        self.fx = Harness(self)
        self.mono = Clock()
        import secrets as _secrets
        from stynpilot.server import local_workers as _lw
        real, counter = _secrets.token_hex, iter(range(1000))
        ids = patch.object(_lw.secrets, "token_hex", side_effect=lambda n=32: "j%d" % next(counter) if n == 16 else real(n))
        ids.start()
        self.addCleanup(ids.stop)
        self.dispatcher = Dispatcher(self.board, **self.fx.kwargs(self.clock, self.mono))

    def delegate(self, claims=("path:src/app.py",), title="Fix the parser", **extra):
        return self.board.create("chatgpt-client", "app", title, description="Make parse() accept spaces.",
                                 assignee=LOCAL_CODER, claims=list(claims), **extra)

    def task(self, task_id):
        return next(t for t in self.board.list_tasks("chatgpt-client", "app", include_finished=True)
                    if t["task_id"] == task_id)


class DelegationTests(DispatcherCase):
    def held(self):
        return {h["task_id"]: h["job_id"] for h in self.board.holds(LOCAL_CODER)}

    def test_chatgpt_delegates_and_the_local_worker_writes_only_the_claims(self):
        task = self.delegate(claims=("path:src/app.py", "path:tests"))
        out = self.dispatcher.tick()
        self.assertEqual(out["job_id"], "j0")
        job = self.fx.started[0]
        self.assertEqual((job["client"], job["workspace"], job["writable"]), ("chatgpt-client", "app", ["src/app.py", "tests"]))
        text = self.fx.files[("app", job["task_file"])]
        self.assertIn("Make parse() accept spaces.", text)
        self.assertIn("ONLY these paths", text)
        self.assertTrue(job["authorized"]())
        self.assertEqual(self.held(), {task["task_id"]: "j0"})           # held, durably, with its job id
        # Progress renews the lease while the job runs.
        self.mono.now += 61
        self.clock.now += 61
        self.assertEqual(self.dispatcher.tick()["state"], "running")
        self.assertEqual(self.task(task["task_id"])["state"], "running")
        self.assertGreater(self.task(task["task_id"])["progress"], 1)
        # The job is proven stopped: finished with its result, task file removed, and only then the hold released.
        self.fx.end(0, "done")
        self.assertEqual(self.dispatcher.tick()["ended"], "done")
        done = self.task(task["task_id"])
        self.assertEqual(done["state"], "done")
        self.assertIn("patched src/app.py", done["result"])
        self.assertEqual(self.fx.removed, [("app", job["task_file"])])
        self.assertEqual(self.held(), {})
        self.assertFalse(job["authorized"]())                         # no model access after the task ended

    def test_nothing_is_claimed_while_a_job_could_not_start(self):
        task = self.delegate()
        self.fx.ready = False
        self.assertIsNone(self.dispatcher.tick())
        self.assertEqual(self.task(task["task_id"])["state"], "queued")
        self.assertEqual(self.task(task["task_id"])["attempts"], 0)    # waiting never spends a retry
        self.board.revoke_assistant(LOCAL_CODER)
        self.fx.ready = True
        self.assertIsNone(self.dispatcher.tick())

    def test_refused_tasks_fail_with_the_reason_start_nothing_and_hold_nothing(self):
        task = self.delegate(title="no paths", claims=("branch:feature-x",))
        self.assertEqual(self.dispatcher.tick()["refused"], "needs_path_claims")
        self.assertEqual(self.task(task["task_id"])["state"], "failed")
        self.fx.visible.clear()
        self.delegate(title="not visible")
        self.assertEqual(self.dispatcher.tick()["refused"], "creator_not_authorized_for_workspace")
        self.fx.visible.add(("chatgpt-client", "app"))
        self.fx.active_clients.clear()
        self.delegate(title="inactive client", claims=("path:b",))
        self.assertEqual(self.dispatcher.tick()["refused"], "creator_not_authorized_for_workspace")
        self.assertEqual(self.fx.started, [])
        self.assertEqual(self.held(), {})

    def test_only_assigners_can_delegate_and_claims_cannot_overlap(self):
        with self.assertRaises(Denied) as caught:
            self.board.create("claude-client", "app", "x", assignee=LOCAL_CODER, claims=["path:a"])
        self.assertEqual(caught.exception.code, "not_allowed_to_assign")
        self.board.create("claude-client", "app", "Claude edits src", claims=["path:src"])
        with self.assertRaises(Denied) as caught:
            self.delegate(claims=("path:src/app.py",))
        self.assertEqual(caught.exception.code, "conflict")
        with self.assertRaises(Denied):                               # the local identity can never assign
            self.board.create(LOCAL_CODER, "app", "y", assignee="claude-client", claims=["path:y"])
        self.board.create(LOCAL_CODER, "app", "Self-made", claims=["path:z"])
        self.assertEqual(self.dispatcher.tick()["refused"], "local_worker_cannot_delegate_to_itself")

    def test_a_definite_start_refusal_gives_the_task_back_and_drops_the_hold(self):
        task = self.delegate()
        self.fx.fail_start = jobs_mod.JobError("claimed_path_not_a_plain_folder")
        out = self.dispatcher.tick()
        self.assertIn("claimed_path_not_a_plain_folder", out["released"])
        self.assertEqual(self.task(task["task_id"])["state"], "queued")
        self.assertEqual(self.fx.removed, [("app", "stynpilot-tasks/%s.md" % task["task_id"])])
        self.assertIsNone(self.dispatcher.current)
        self.assertEqual(self.held(), {})

    def test_a_lost_start_reply_is_settled_for_the_exact_id_never_by_time(self):
        task = self.delegate()
        self.fx.fail_start, self.fx.start_anyway = TimeoutError(), True   # it started; the reply was lost
        self.dispatcher.tick()
        self.assertEqual(self.fx.asked, ["j0"])
        self.assertEqual(self.held(), {task["task_id"]: "j0"})          # the id was recorded BEFORE asking
        self.assertEqual(self.board.path_claimed_by_other("app", "src/app.py", "claude-client"), task["task_id"])
        self.fx.fail_start = None
        self.clock.now += 30 * 24 * 3600                                # no amount of time releases it
        self.mono.now += 30 * 24 * 3600
        self.assertEqual(self.dispatcher.tick(), {"settling": [task["task_id"]]})
        self.assertIn(task["task_id"], self.held())
        self.assertEqual(len(self.fx.started), 0)                       # nothing new while it is unsettled
        self.fx.running.discard("j0")                                   # the installer proves it stopped
        self.fx.ready = False
        self.dispatcher.tick()
        self.assertEqual(self.held(), {})
        self.assertIn("j0", self.fx.settled)

    def test_a_lost_reply_for_a_start_that_never_happened_is_settled_at_once(self):
        task = self.delegate()
        self.fx.fail_start = OSError("installer socket closed")         # never reached the installer
        self.dispatcher.tick()
        self.fx.fail_start, self.fx.ready = None, False
        self.dispatcher.tick()                                          # installer records j0 as never started
        self.assertEqual(self.held(), {})
        self.assertEqual(self.fx.settled, ["j0"])
        self.assertEqual(self.task(task["task_id"])["state"], "queued")

    def test_an_installer_unavailable_reply_is_not_taken_as_a_refusal(self):
        from stynpilot.broker.service import BrokerRefused
        task = self.delegate()
        self.fx.fail_start, self.fx.start_anyway = BrokerRefused("installer_unavailable"), True
        self.dispatcher.tick()
        self.assertEqual(self.held(), {task["task_id"]: "j0"})          # kept: the job may be running


class StoppingAndRecoveryTests(DispatcherCase):
    def held(self):
        return {h["task_id"]: h["job_id"] for h in self.board.holds(LOCAL_CODER)}

    def assert_reserved(self, task_id):
        """New overlapping tasks and other identities' direct file changes are both refused."""
        self.assertEqual(self.board.path_claimed_by_other("app", "src/app.py", "claude-client"), task_id)
        self.assertEqual(self.board.path_claimed_by_other("app", "src/app.py", "chatgpt-client"), task_id)
        with self.assertRaises(Denied) as caught:
            self.board.create("chatgpt-client", "app", "Overlapping %s" % task_id, claims=["path:src"])
        self.assertEqual(caught.exception.code, "conflict")
        with self.assertRaises(Denied):
            with self.board.guard("app", ["src/app.py"], "claude-client"):
                self.fail("a write ran while the claim was held")

    def test_withdrawal_during_execution_keeps_the_claim_until_the_job_is_proven_stopped(self):
        task = self.delegate()
        self.dispatcher.tick()
        job = self.fx.started[0]
        self.board.withdraw("chatgpt-client", task["task_id"])
        self.assertFalse(job["authorized"]())                         # the relay refuses the very next request
        self.assertEqual(self.task(task["task_id"])["state"], "cancelled")
        self.assert_reserved(task["task_id"])                         # cancelled task, but NOT released
        self.mono.now += 61
        self.assertEqual(self.dispatcher.tick()["state"], "stopping")
        self.assertEqual(self.fx.cancelled, [("j0", "chatgpt-client")])
        self.dispatcher.tick()                                        # still running: cancel again, still held
        self.assert_reserved(task["task_id"])
        self.fx.end(0, "cancelled")
        self.dispatcher.tick()
        self.assertEqual(self.held(), {})
        self.assertIsNone(self.board.path_claimed_by_other("app", "src/app.py", "claude-client"))

    def test_a_failed_cancellation_is_retried_and_never_releases_the_claim(self):
        task = self.delegate()
        self.dispatcher.tick()
        self.fx.cancel_fails = True
        self.board.withdraw("chatgpt-client", task["task_id"])
        self.mono.now += 61
        for _ in range(4):
            self.dispatcher.tick()
            self.assert_reserved(task["task_id"])
        self.assertGreaterEqual(len(self.fx.cancelled), 4)
        self.fx.cancel_fails = False
        self.fx.end(0, "cancelled")
        self.dispatcher.tick()
        self.assertEqual(self.held(), {})

    def test_revoking_the_creator_stops_the_job_and_fails_the_task_after_it_stopped(self):
        task = self.delegate()
        self.dispatcher.tick()
        job = self.fx.started[0]
        self.fx.active_clients.clear()                                # creator's client revoked
        self.assertFalse(job["authorized"]())
        self.dispatcher.tick()
        self.assertEqual(self.fx.cancelled, [("j0", "chatgpt-client")])
        self.assert_reserved(task["task_id"])
        self.fx.end(0, "cancelled")
        self.dispatcher.tick()
        done = self.task(task["task_id"])
        self.assertEqual(done["state"], "failed")
        self.assertIn("creator_not_authorized", done["result"])
        self.assertEqual(self.held(), {})

    def test_revoking_the_local_worker_blocks_its_task_and_keeps_the_claim_until_stopped(self):
        task = self.delegate()
        self.dispatcher.tick()
        self.board.revoke_assistant(LOCAL_CODER)
        self.assertEqual(self.task(task["task_id"])["state"], "blocked")
        self.assert_reserved(task["task_id"])
        self.mono.now += 61
        self.dispatcher.tick()
        self.assertEqual(self.fx.cancelled, [("j0", "chatgpt-client")])
        self.fx.end(0, "cancelled")
        self.dispatcher.tick()
        self.assertEqual(self.held(), {})

    def test_lease_expiry_requeues_the_task_but_the_claim_stays_held(self):
        task = self.delegate()
        self.dispatcher.tick()
        self.clock.now += board_mod.LEASE_SECONDS + 1                 # the dispatcher stalled past its lease
        self.assertEqual(self.task(task["task_id"])["state"], "queued")
        self.assert_reserved(task["task_id"])
        self.assertIsNone(self.board.claim(LOCAL_CODER, hold=True))   # not re-claimed while its old job is held
        self.mono.now += 61
        self.dispatcher.tick()
        self.assertEqual(self.fx.cancelled, [("j0", "chatgpt-client")])
        self.fx.end(0, "cancelled")
        self.dispatcher.tick()
        self.assertEqual(self.held(), {})
        self.dispatcher.tick()                                        # now it can run again
        self.assertEqual(len(self.fx.started), 2)

    def test_timeouts_retry_once_then_block_and_failures_do_not_retry(self):
        task = self.delegate()
        self.dispatcher.tick()
        self.fx.end(0, "timeout")
        self.dispatcher.tick()
        self.assertEqual(self.task(task["task_id"])["state"], "queued")
        self.dispatcher.tick()
        self.fx.end(1, "lost")
        self.dispatcher.tick()
        self.assertEqual(self.task(task["task_id"])["state"], "blocked")  # MAX_ATTEMPTS reached: the owner decides
        other = self.delegate(title="Second", claims=("path:other.py",))
        self.dispatcher.tick()
        self.fx.end(2, "failed")
        self.dispatcher.tick()
        self.assertEqual(self.task(other["task_id"])["state"], "failed")
        self.assertEqual(self.held(), {})

    def test_restart_cancels_the_old_job_and_releases_only_after_it_is_proven_stopped(self):
        task = self.delegate()
        self.dispatcher.tick()                                        # job j0 runs; then the owner service restarts
        restarted = Dispatcher(self.board, **self.fx.kwargs(self.clock, self.mono))
        self.assertEqual(restarted.recover(), [])
        self.assertIn("j0", self.fx.settled)                          # restricted settle: no client needed
        self.assert_reserved(task["task_id"])
        self.assertEqual(restarted.tick(), {"settling": [task["task_id"]]})
        self.fx.running.discard("j0")                                 # proven stopped now
        self.fx.ready = False                                         # (so the task is not immediately re-run)
        restarted.tick()
        self.assertEqual(self.held(), {})
        self.assertEqual(self.task(task["task_id"])["state"], "queued")
        self.assertIn(("app", "stynpilot-tasks/%s.md" % task["task_id"]), self.fx.removed)
        # The first dispatcher's late report changes nothing: its lease is gone.
        self.fx.started[0]["on_end"]("done")
        self.dispatcher.tick()
        self.assertEqual(self.task(task["task_id"])["state"], "queued")
        self.assertFalse(self.fx.started[0]["authorized"]())


class BoardAdditionsTests(DispatcherCase):
    def test_release_is_fenced_and_path_claims_are_visible_to_file_tools(self):
        task = self.delegate(claims=("path:src/app.py", "branch:fix"))
        claimed = self.board.claim(LOCAL_CODER)
        with self.assertRaises(Denied):
            self.board.release(LOCAL_CODER, task["task_id"], "wrong-lease")
        self.assertEqual(self.board.path_claimed_by_other("app", "src/app.py", "claude-client"), task["task_id"])
        self.assertEqual(self.board.path_claimed_by_other("app", "src", "claude-client"), task["task_id"])
        self.assertIsNone(self.board.path_claimed_by_other("app", "src/other.py", "claude-client"))
        self.assertIsNone(self.board.path_claimed_by_other("app", "src/app.py", LOCAL_CODER))
        self.assertIsNone(self.board.path_claimed_by_other("site", "src/app.py", "claude-client"))
        self.board.release(LOCAL_CODER, task["task_id"], claimed["lease_id"], "retry")
        self.assertEqual(self.board.origin(task["task_id"])["state"], "queued")
        self.board.withdraw("chatgpt-client", task["task_id"])
        self.assertIsNone(self.board.path_claimed_by_other("app", "src/app.py", "claude-client"))
        self.assertFalse(self.board.release_hold(task["task_id"], claimed["lease_id"]))   # nothing was held

    def test_file_change_and_claim_creation_are_one_step(self):
        """A task cannot be created between the guard's check and the file change it protects."""
        import threading
        entered, proceed, created = threading.Event(), threading.Event(), []

        def write():
            with self.board.guard("app", ["src/app.py"], "claude-client"):
                entered.set()
                proceed.wait(5)

        def create():
            entered.wait(5)
            created.append(self.delegate(title="Racing", claims=("path:src",)))
        writer, creator = threading.Thread(target=write), threading.Thread(target=create)
        writer.start()
        creator.start()
        entered.wait(5)
        creator.join(0.3)
        self.assertTrue(creator.is_alive())                           # creation waits for the file change to finish
        self.assertEqual(created, [])
        proceed.set()
        writer.join(5)
        creator.join(5)
        self.assertEqual(len(created), 1)
        with self.assertRaises(Denied):                               # and after it, the claim is enforced
            with self.board.guard("app", ["src/app.py"], "claude-client"):
                pass
        with self.board.guard("app", ["src/app.py", "docs/x.md"], LOCAL_CODER):
            pass                                                      # the assignee is not blocked by its own task


class WritablePathsTests(unittest.TestCase):
    def props(self, **extra):
        cmd = runner.unit_command("a" * 16, ("/usr/bin/python3", "x"), WS, seconds=60, memory_mb=2048, tasks=64,
                                  coding=(RELAY, OPENCODE), **extra)
        return [cmd[i + 1] for i, a in enumerate(cmd) if a == "-p"]

    def test_only_claimed_paths_are_writable(self):
        props = self.props(writable=[WS + "/src/app.py", WS + "/tests"])
        self.assertIn("BindReadOnlyPaths=" + WS, props)
        self.assertNotIn("BindPaths=" + WS, props)
        self.assertIn("BindPaths=%s/src/app.py" % WS, props)
        self.assertIn("BindPaths=%s/tests" % WS, props)
        self.assertIn("BindPaths=" + WS, self.props())                # undelegated coding: whole workspace

    def test_bad_writable_paths_are_refused(self):
        for bad in ([], [WS], ["/home/o/.ssh"], [WS + "/../x"], [WS + "/.git/config"], [WS + "/a"] * 2,
                    [WS + "/%d" % i for i in range(9)], "x"):
            with self.assertRaises(runner.RunnerError, msg=bad):
                self.props(writable=bad)
        with self.assertRaises(runner.RunnerError):
            runner.unit_command("a" * 16, ("/usr/bin/python3",), WS, seconds=60, memory_mb=2048, tasks=64,
                                writable=[WS + "/a"])                 # never without the coding worker


class ClaimedPathsHelperTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, True)
        os.chmod(self.home, 0o755)
        self.projects = self.home / "StyNpilot-Projects"
        self.projects.mkdir(mode=0o700)
        self.ws = self.projects / "app"
        (self.ws / "src").mkdir(parents=True)
        (self.ws / "src" / "app.py").write_text("x = 1\n")

    def check(self, paths):
        return projects_helper.op_claimed_paths({"op": "claimed_paths", "home": str(self.home),
                                                 "projects": str(self.projects), "name": "app", "paths": paths})

    def test_kinds_and_refusals(self):
        self.assertEqual(self.check(["src", "src/app.py"])["kinds"], {"src": "dir", "src/app.py": "file"})
        os.symlink(self.home, self.ws / "outside")
        os.symlink(self.home, self.ws / "src" / "link")
        os.link(self.ws / "src" / "app.py", self.ws / "hard.py")
        for bad, code in ((["outside"], "claimed_path_not_a_plain_file_or_folder"),
                          (["outside/x"], "claimed_path_not_a_plain_folder"),
                          (["src/link"], "claimed_path_not_a_plain_file_or_folder"),
                          (["hard.py"], "claimed_path_not_a_plain_file_or_folder"),
                          (["missing.py"], "claimed_path_missing"),
                          (["../app"], "claimed_path_invalid"), ([".git"], "claimed_path_invalid"),
                          (["src/../src"], "claimed_path_invalid"), ([], "claimed_paths_invalid")):
            with self.assertRaises(Refuse, msg=bad) as caught:
                self.check(bad)
            self.assertEqual(caught.exception.code if hasattr(caught.exception, "code") else str(caught.exception), code)


class JobsClaimedPathsTests(unittest.TestCase):
    def test_root_side_accepts_only_what_the_helper_confirmed(self):
        fake = jobs_mod.JobRunner.__new__(jobs_mod.JobRunner)
        fake._workspace_ok = lambda p: p
        answers = {}
        fake._ask = lambda op, timeout, **kw: answers
        answers["kinds"] = {"src": "dir"}
        self.assertEqual(fake.claimed_paths(WS, ["src"]), [WS + "/src"])
        for bad in ({"src": "link"}, {}, {"src": "dir", "other": "dir"}):
            answers["kinds"] = bad
            with self.assertRaises(jobs_mod.JobError):
                fake.claimed_paths(WS, ["src"])
        for names in ([], ["../x"], ["/etc"], [".git"], ["a"] * 2):
            with self.assertRaises(jobs_mod.JobError):
                fake.claimed_paths(WS, names)

    def test_writable_only_for_the_coding_worker(self):
        fake = jobs_mod.JobRunner.__new__(jobs_mod.JobRunner)
        fake.require_ready = lambda: None
        fake._workspace_ok = lambda w: w
        ws = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, ws, True)
        with self.assertRaisesRegex(jobs_mod.JobError, "writable_paths_only_for_coding"):
            fake.run(ws, "npm-test", [], writable=["a"])


if __name__ == "__main__":
    unittest.main()


class SystemdStoppedTests(unittest.TestCase):
    """Proven stopped = unit inactive/failed, no pending job, and its cgroup empty or gone; anything else is not."""

    def check(self, stdout, code=0, events=None):
        import subprocess as sp
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        if events is not None:
            unit = Path(tmp, "stynpilot-job-" + "a" * 32 + ".service")
            unit.mkdir()
            (unit / "cgroup.events").write_text(events)
        done = sp.CompletedProcess([], code, stdout=stdout, stderr="")
        with patch.object(jobs_mod, "JOB_CGROUPS", tmp), patch.object(jobs_mod.subprocess, "run", return_value=done):
            return jobs_mod.SystemdBackend().stopped("a" * 32)

    def test_only_an_inactive_empty_unit_is_stopped(self):
        self.assertTrue(self.check("ActiveState=inactive\nJob=\nControlGroup=\n"))
        self.assertTrue(self.check("ActiveState=failed\nJob=\n", events="populated 0\nfrozen 0\n"))
        self.assertFalse(self.check("ActiveState=active\nJob=\n"))
        self.assertFalse(self.check("ActiveState=deactivating\nJob=\n"))
        self.assertFalse(self.check("ActiveState=inactive\nJob=42\n"))
        self.assertFalse(self.check("ActiveState=inactive\nJob=\n", events="populated 1\nfrozen 0\n"))
        self.assertFalse(self.check("", code=4))
        with patch.object(jobs_mod.subprocess, "run", side_effect=OSError):
            self.assertFalse(jobs_mod.SystemdBackend().stopped("a" * 32))


class Dev48RoleGuidanceTests(DispatcherCase):
    def test_the_role_changes_the_instructions_never_the_writable_paths(self):
        from stynpilot.server.local_workers import ROLE_GUIDANCE
        self.delegate(claims=("path:reports/security.md",), title="Review the parser", role="security-review")
        self.dispatcher.tick()
        job = self.fx.started[0]
        text = self.fx.files[("app", job["task_file"])]
        self.assertIn(ROLE_GUIDANCE["security-review"], text)
        self.assertIn("ONLY these paths", text)
        self.assertEqual(job["writable"], ["reports/security.md"])


class Dev48HostMemoryTests(unittest.TestCase):
    def test_memory_admission_needs_well_formed_available_memory(self):
        from stynpilot.server.local_workers import MIN_AVAILABLE_BYTES, host_memory_ok, read_host_memory_ok
        kb = MIN_AVAILABLE_BYTES // 1024
        self.assertTrue(host_memory_ok("MemTotal: 16000000 kB\nMemAvailable: %d kB\n" % kb))
        self.assertFalse(host_memory_ok("MemTotal: 16000000 kB\nMemAvailable: %d kB\n" % (kb - 1)))
        for bad in ("", "MemFree: 99999999 kB", "MemAvailable: lots kB", "MemAvailable: 9999999 MB", None, b"x"):
            self.assertFalse(host_memory_ok(bad), bad)
        self.assertFalse(read_host_memory_ok("/nonexistent/meminfo"))
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        Path(tmp, "m").write_text("MemAvailable: %d kB\n" % (kb * 2))
        self.assertTrue(read_host_memory_ok(os.path.join(tmp, "m")))
