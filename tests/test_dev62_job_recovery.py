"""Dev62: jobs interrupted by a restart (state lost) can be listed and started again, exactly and once."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot.broker.jobs import JobError, JobRunner, LocalBackend
from stynpilot.job_queue import ALLOWED

DEVICE = "dtdev_SYNTHETIC902"
A, B, C, D = "a" * 32, "b" * 32, "c" * 32, "d" * 32


class RunnerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.ws = str(root / "home" / "StyNpilot-Projects" / "app")
        os.makedirs(self.ws)
        (root / "state").mkdir(mode=0o700)
        self.jr = JobRunner(root / "state", owner_uid=os.getuid(), home=str(root / "home"), backend=LocalBackend(),
                            gate=False, projects_dir=str(root / "home" / "StyNpilot-Projects"))
        rows = ((A, "pytest", "lost", "claude", ["-k", "cart"]), (B, "git-work-commit", "lost", "claude", ["x"]),
                (C, "pytest", "done", "claude", []), (D, "pytest", "lost", "chatgpt", []))
        for ident, recipe, state, client, args in rows:
            self.jr._db.execute("insert into jobs(id,workspace,recipe,argv,state,created,client,args) "
                                "values(?,?,?,?,?,?,?,?)", (ident, self.ws, recipe, "[]", state, 1, client,
                                                            json.dumps(args)))
        self.started = []
        self.jr.run = lambda ws, recipe, args, client=None: self.started.append((ws, recipe, args, client)) or {
            "job_id": "e" * 32, "argv": [], "limits": {}}

    def test_a_lost_test_job_runs_again_exactly_once(self):
        done = self.jr.rerun(A, "claude", ALLOWED)
        self.assertEqual((done["job_id"], done["rerun_of"]), ("e" * 32, A))
        self.assertEqual(self.started, [(self.ws, "pytest", ["-k", "cart"], "claude")])
        with self.assertRaisesRegex(JobError, "job_already_rerun"):
            self.jr.rerun(A, "claude", ALLOWED)
        self.assertEqual([r["id"] for r in self.jr.interrupted("claude")], [B])

    def test_only_your_own_interrupted_rerunnable_jobs(self):
        for ident, client, code in ((B, "claude", "job_recipe_not_rerunnable"), (C, "claude", "job_not_interrupted"),
                                    (D, "claude", "job_not_yours"), ("f" * 32, "claude", "unknown_job"),
                                    ("../x", "claude", "unknown_job")):
            with self.subTest(code=code), self.assertRaisesRegex(JobError, code):
                self.jr.rerun(ident, client, ALLOWED)
        with self.assertRaisesRegex(JobError, "unknown_job"):
            self.jr.rerun(A, "claude", ALLOWED, check=lambda workspace: False)
        self.assertEqual(self.started, [])

    def test_older_jobs_without_recorded_options_are_not_guessed(self):
        self.jr._db.execute("update jobs set args=null where id=?", (A,))
        with self.assertRaisesRegex(JobError, "job_options_not_recorded"):
            self.jr.rerun(A, "claude", ALLOWED)


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        from stynpilot.broker.service import BrokerService
        temp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(temp.cleanup)
        state = Path(temp.name) / "state"
        state.mkdir(mode=0o700)
        self.executor = Executor(state_dir=state, owner="owner", device=DEVICE, verifier=Mock(),
                                 require_root=False, passkeys=Mock(), owner_uid=1000)
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.jobs = Mock(projects_dir=str(Path(temp.name) / "projects"))
        self.jobs.workspace_allowed.side_effect = lambda path, client: client == "claude"
        self.jobs.interrupted.side_effect = lambda client: [{"id": A, "workspace": "/x/app", "recipe": "pytest",
                                                             "args": [], "created": 1}] if client == "claude" else []
        self.jobs.rerun.return_value = {"job_id": "e" * 32, "rerun_of": A, "argv": [], "limits": {}}
        self.executor.jobs = self.jobs
        self.service = BrokerService(socket_path=state / "socket", executor=self.executor, allowed_uid=1)

    def call(self, call, **args):
        return self.service.handle({"op": "runner", "call": call, "args": args})

    def test_list_and_rerun_go_through_the_callers_authorization(self):
        listed = self.call("jobs_interrupted", client="claude")
        self.assertEqual(listed["result"]["jobs"][0]["workspace"], "app")
        self.assertEqual(self.call("jobs_interrupted", client="chatgpt")["result"]["jobs"], [])
        done = self.call("job_rerun", client="claude", job_id=A)
        self.assertEqual(done["result"]["rerun_of"], A)
        job_id, client, allowed = self.jobs.rerun.call_args[0]
        self.assertEqual((job_id, client, allowed), (A, "claude", ALLOWED))
        self.assertFalse(self.call("job_rerun", client="claude", job_id=A, extra=1)["ok"])

    def test_a_paused_automation_blocks_reruns(self):
        with patch("stynpilot.broker.automation_policy.current", return_value={"paused": True}):
            self.assertIn("delegated_automation_paused", str(self.call("job_rerun", client="claude", job_id=A)))
        self.jobs.rerun.assert_not_called()


if __name__ == "__main__":
    unittest.main()
