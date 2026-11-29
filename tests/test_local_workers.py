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
        self.output = "patched src/app.py"

    def coding_job(self, client, workspace, task_file, authorized, *, writable=None, on_end=None):
        if self.fail_start:
            raise self.fail_start
        job = {"client": client, "workspace": workspace, "task_file": task_file, "authorized": authorized,
               "writable": writable, "on_end": on_end, "job_id": "j%d" % len(self.started)}
        self.started.append(job)
        return {"job_id": job["job_id"]}

    def kwargs(self, state_path, clock):
        return dict(can_start=lambda: self.ready, coding_job=self.coding_job,
                    job_cancel=lambda jid, client: self.cancelled.append((jid, client)),
                    job_output=lambda jid, client: self.output,
                    workspace_visible=lambda client, ws: (client, ws) in self.visible,
                    client_active=lambda client: client in self.active_clients,
                    write_task=self.write_task, remove_task=lambda ws, rel: self.removed.append((ws, rel)),
                    state_path=state_path, clock=clock)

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
        self.state = self.tmp / "local-worker.json"
        self.dispatcher = Dispatcher(self.board, **self.fx.kwargs(self.state, self.mono))

    def delegate(self, claims=("path:src/app.py",), title="Fix the parser", **extra):
        return self.board.create("chatgpt-client", "app", title, description="Make parse() accept spaces.",
                                 assignee=LOCAL_CODER, claims=list(claims), **extra)

    def task(self, task_id):
        return next(t for t in self.board.list_tasks("chatgpt-client", "app", include_finished=True)
                    if t["task_id"] == task_id)


class DelegationTests(DispatcherCase):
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
        self.assertEqual(json.loads(self.state.read_text())["job_id"], "j0")
        self.assertEqual(oct(self.state.stat().st_mode & 0o777), "0o600")
        # Progress renews the lease while the job runs.
        self.mono.now += 61
        self.clock.now += 61
        self.assertEqual(self.dispatcher.tick()["state"], "running")
        self.assertEqual(self.task(task["task_id"])["state"], "running")
        self.assertGreater(self.task(task["task_id"])["progress"], 1)
        # The job ends: the task is finished with its result, the task file removed, the state file gone.
        job["on_end"]("done")
        self.assertEqual(self.dispatcher.tick()["ended"], "done")
        done = self.task(task["task_id"])
        self.assertEqual(done["state"], "done")
        self.assertIn("patched src/app.py", done["result"])
        self.assertEqual(self.fx.removed, [("app", job["task_file"])])
        self.assertFalse(self.state.exists())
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

    def test_refused_tasks_fail_with_the_reason_and_start_nothing(self):
        cases = [(dict(claims=("branch:feature-x",)), "needs_path_claims")]
        for extra, code in cases:
            task = self.delegate(title="case " + code, **extra)
            self.assertEqual(self.dispatcher.tick()["refused"], code)
            self.assertEqual(self.task(task["task_id"])["state"], "failed")
        self.fx.visible.clear()
        task = self.delegate(title="not visible")
        self.assertEqual(self.dispatcher.tick()["refused"], "creator_not_authorized_for_workspace")
        self.fx.visible.add(("chatgpt-client", "app"))
        self.fx.active_clients.clear()
        self.delegate(title="inactive client", claims=("path:b",))
        self.assertEqual(self.dispatcher.tick()["refused"], "creator_not_authorized_for_workspace")
        self.assertEqual(self.fx.started, [])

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


class CancellationAndRetryTests(DispatcherCase):
    def test_withdraw_cancels_the_job_and_cuts_model_access(self):
        task = self.delegate()
        self.dispatcher.tick()
        job = self.fx.started[0]
        self.board.withdraw("chatgpt-client", task["task_id"])
        self.assertFalse(job["authorized"]())                         # the relay refuses the very next request
        self.mono.now += 61
        self.dispatcher.tick()
        self.assertEqual(self.fx.cancelled, [("j0", "chatgpt-client")])
        job["on_end"]("cancelled")
        self.dispatcher.tick()
        self.assertEqual(self.task(task["task_id"])["state"], "cancelled")
        self.assertFalse(self.state.exists())

    def test_revoking_the_creator_stops_the_job_and_fails_the_task(self):
        task = self.delegate()
        self.dispatcher.tick()
        job = self.fx.started[0]
        self.fx.active_clients.clear()                                # creator's client revoked
        self.assertFalse(job["authorized"]())
        self.dispatcher.tick()
        self.assertEqual(self.fx.cancelled, [("j0", "chatgpt-client")])
        job["on_end"]("cancelled")
        self.dispatcher.tick()
        done = self.task(task["task_id"])
        self.assertEqual(done["state"], "failed")
        self.assertIn("creator_not_authorized", done["result"])

    def test_revoking_the_local_worker_blocks_its_task_and_stops_the_job(self):
        task = self.delegate()
        self.dispatcher.tick()
        self.board.revoke_assistant(LOCAL_CODER)
        self.mono.now += 61
        self.dispatcher.tick()
        self.assertEqual(self.fx.cancelled, [("j0", "chatgpt-client")])
        self.assertEqual(self.task(task["task_id"])["state"], "blocked")

    def test_timeouts_retry_once_then_block_and_failures_do_not_retry(self):
        task = self.delegate()
        self.dispatcher.tick()
        self.fx.started[0]["on_end"]("timeout")
        self.dispatcher.tick()
        self.assertEqual(self.task(task["task_id"])["state"], "queued")
        self.dispatcher.tick()
        self.fx.started[1]["on_end"]("lost")
        self.dispatcher.tick()
        self.assertEqual(self.task(task["task_id"])["state"], "blocked")  # MAX_ATTEMPTS reached: the owner decides
        other = self.delegate(title="Second", claims=("path:other.py",))
        self.dispatcher.tick()
        self.fx.started[2]["on_end"]("failed")
        self.dispatcher.tick()
        self.assertEqual(self.task(other["task_id"])["state"], "failed")

    def test_a_start_refusal_gives_the_task_back(self):
        task = self.delegate()
        self.fx.fail_start = jobs_mod.JobError("claimed_path_not_a_plain_folder")
        out = self.dispatcher.tick()
        self.assertIn("claimed_path_not_a_plain_folder", out["released"])
        self.assertEqual(self.task(task["task_id"])["state"], "queued")
        self.assertEqual(self.fx.removed, [("app", "stynpilot-tasks/%s.md" % task["task_id"])])
        self.assertIsNone(self.dispatcher.current)

    def test_restart_cancels_the_old_job_and_gives_the_task_back(self):
        task = self.delegate()
        self.dispatcher.tick()
        restarted = Dispatcher(self.board, **self.fx.kwargs(self.state, self.mono))
        self.assertEqual(restarted.recover(), task["task_id"])
        self.assertEqual(self.fx.cancelled, [("j0", "chatgpt-client")])
        self.assertEqual(self.task(task["task_id"])["state"], "queued")
        self.assertFalse(self.state.exists())
        # The first dispatcher's lease is gone: its stale report changes nothing.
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
