"""Dev54: the owner's live view of all runner slots, and the job's owning assistant recorded by the installer."""
import os
import sqlite3
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))

from stynpilot.board import Board
from stynpilot.broker import jobs as jobs_module
from stynpilot.broker.jobs import JobRunner, LocalBackend
from stynpilot.job_queue import Queue

try:
    import test_runner_tools as fixtures
    from test_runner_tools import DEVICE
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None


class JobRunnerViewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))

    def runner(self, state):
        instance = JobRunner(state, owner_uid=os.geteuid(), home=self.root, backend=LocalBackend())
        self.addCleanup(instance._db.close)
        return instance

    def test_an_older_job_database_gains_the_client_column_and_keeps_its_rows(self):
        state = self.root / "state"
        state.mkdir(mode=0o700)
        db = sqlite3.connect(state / "jobs.sqlite3")
        db.executescript("""create table jobs(id text primary key, workspace text, recipe text, argv text, state text,
            created integer, started integer, ended integer, exit_code integer, truncated integer default 0);""")
        db.execute("insert into jobs(id,workspace,recipe,argv,state,created) values('a','/w/app','pytest','[]','done',1)")
        db.commit()
        db.close()
        jobs = self.runner(state)
        columns = {r[1] for r in jobs._db.execute("pragma table_info(jobs)")}
        self.assertIn("client", columns)
        self.assertEqual(jobs._db.execute("select client, recipe from jobs where id='a'").fetchone()[:], (None, "pytest"))

    def test_slots_show_who_where_what_and_resources_without_argv_or_output(self):
        jobs = self.runner(self.root / "state")
        now = int(time.time())
        jobs._db.execute("insert into jobs(id,workspace,recipe,argv,state,created,started,run_user,client) "
                         "values(?,?,?,?,?,?,?,?,?)", ("b" * 32, "/home/o/StyNpilot-Projects/app", "pytest",
                                                     '["secret-arg"]', "running", now - 30, now - 20, "stynpilot-run",
                                                     "claude-connector"))
        jobs._db.execute("insert into jobs(id,workspace,recipe,argv,state,created,run_user) values(?,?,?,?,?,?,?)",
                         ("c" * 32, "/home/o/StyNpilot-Projects/app", "pytest", "[]", "done", now, "stynpilot-run2"))
        jobs._info["b" * 32] = {"memory_mb": 2048, "cpu_quota": 400}
        view = jobs.slots()
        self.assertEqual(len(view["running"]), 1)
        job = view["running"][0]
        self.assertEqual((job["client"], job["workspace"], job["recipe"], job["memory_mb_reserved"],
                          job["cpu_quota_percent"], job["time_limit_seconds"]),
                         ("claude-connector", "app", "pytest", 2048, 400, 600))
        self.assertGreaterEqual(job["elapsed_seconds"], 20)
        self.assertNotIn("argv", job)
        self.assertNotIn("secret-arg", repr(view))
        self.assertIn("max_slots", view["capacity"])
        self.assertIn("gate_open", view)

    def test_unit_usage_reads_the_jobs_cgroup_and_tolerates_absence(self):
        unit = self.root / ("stynpilot-job-%s.service" % ("d" * 32))
        unit.mkdir()
        (unit / "memory.current").write_text(str(300 << 20) + "\n")
        (unit / "cpu.stat").write_text("usage_usec 12500000\nuser_usec 1\n")
        self.assertEqual(jobs_module._unit_usage("d" * 32, root=str(self.root)),
                         {"memory_mb_used": 300, "cpu_seconds_used": 12})
        self.assertEqual(jobs_module._unit_usage("e" * 32, root=str(self.root)), {})


class QueueAndBoardViewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))

    def test_board_running_tasks_and_enrolled_identities(self):
        board = Board(self.root / "board.sqlite3")
        board.enroll_assistant("claude-connector", "claude", "claude", ["stynpilot"], can_assign=True)
        created = board.create("claude-connector", "stynpilot", "Runner view", assignee="claude-connector",
                               description="private details")
        claimed = board.claim("claude-connector")
        board.progress("claude-connector", claimed["task_id"], claimed["lease_id"], 40)
        running = board.running_tasks()
        self.assertEqual([(t["title"], t["assignee_name"], t["progress"], t["project"]) for t in running],
                         [("Runner view", "claude", 40, "stynpilot")])
        self.assertNotIn("private details", repr(running))
        self.assertEqual(board.enrolled(), [{"client_id": "claude-connector", "name": "claude", "kind": "claude",
                                             "projects": ["stynpilot"], "enabled": True}])
        self.assertTrue(created)

    def test_queue_waiting_lists_every_client_without_arguments(self):
        projects = self.root / "projects"
        (projects / "app").mkdir(parents=True)
        queue = Queue(self.root / "queue.sqlite3")
        self.addCleanup(queue.close)
        queue.submit("claude-connector", "dtdev_x", "app", "git-status", [], projects=str(projects))
        waiting = queue.waiting()
        self.assertEqual([(w["client"], w["workspace"], w["recipe"], w["state"]) for w in waiting],
                         [("claude-connector", "app", "git-status", "queued")])
        self.assertNotIn("args", waiting[0])


class InstallerSlotsCallTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import Mock
        from stynpilot.broker.executor import Executor
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))
        self.executor = Executor(state_dir=self.root, owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock())
        self.addCleanup(lambda: os.close(self.executor._alive))

    def test_runner_slots_needs_the_real_runner_and_no_extra_arguments(self):
        from unittest.mock import Mock
        from stynpilot.broker.executor import ExecutionDenied
        self.executor.jobs = Mock(projects_dir=str(self.root))
        with self.assertRaisesRegex(ExecutionDenied, "runner_call_invalid"):
            self.executor._runner_green("runner_slots", {"client": "claude-connector"})
        jobs = JobRunner(self.root / "jobs", owner_uid=os.geteuid(), home=self.root, backend=LocalBackend())
        self.addCleanup(jobs._db.close)
        self.executor.jobs = jobs
        with self.assertRaisesRegex(ExecutionDenied, "runner_call_invalid"):
            self.executor._runner_green("runner_slots", {"client": "x", "workspace": "app"})
        view = self.executor._runner_green("runner_slots", {"client": "claude-connector"})
        self.assertEqual(view["running"], [])
        self.assertIn("max_slots", view["capacity"])

    def test_the_starting_client_is_passed_to_the_job_runner(self):
        from unittest.mock import Mock
        from stynpilot.broker import executor as executor_module
        jobs = Mock(projects_dir=str(self.root))
        jobs.workspaces.return_value = [{"path": str(self.root / "app"), "enrolled_at": 1}]
        jobs.run.return_value = {"job_id": "a" * 32, "argv": [], "limits": {}}
        self.executor.jobs = jobs
        self.executor._workspace_path = lambda name: str(self.root / name)
        with unittest.mock.patch.object(executor_module.automation_policy, "current", return_value={"paused": False}):
            self.executor._runner_green("run", {"client": "claude-connector", "workspace": "app", "recipe": "git-status",
                                                "args": []})
        self.assertEqual(jobs.run.call_args.kwargs.get("client"), "claude-connector")


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class RunnerSlotsOperationTests(unittest.TestCase):
    if create_server is not None:
        call, d, authorize, make_server = (fixtures.RunnerToolTests.call, fixtures.RunnerToolTests.d,
                                           fixtures.RunnerToolTests.authorize, fixtures.RunnerToolTests.make_server)

    def setUp(self):
        fixtures.RunnerToolTests.setUp(self)
        now = int(time.time())
        self.board = Board(self.tmp / "state" / "task-board.sqlite3")
        self.board.enroll_assistant("claude-connector", "claude", "claude", ["stynpilot"], can_assign=True)
        self.board.enroll_assistant("chatgpt-connector", "chatgpt", "chatgpt", ["stynpilot", "secret"])
        self.board.create("claude-connector", "stynpilot", "Runner view", assignee="claude-connector")
        claimed = self.board.claim("claude-connector")
        self.board.progress("claude-connector", claimed["task_id"], claimed["lease_id"], 60)
        self.board.create("claude-connector", "stynpilot", "Review", assignee="chatgpt-connector")
        self.board.claim("chatgpt-connector")
        self.board.enroll_assistant("codex-connector", "codex", "codex", ["secret"])
        self.board.create("codex-connector", "secret", "Hidden secret work", assignee="codex-connector")
        self.assertEqual(self.board.claim("codex-connector")["project"], "secret")
        original = self.broker.runner

        def runner(call, args=None):
            if call == "runner_slots":
                self.broker.calls.append((call, dict(args or {})))
                return {"gate_open": True, "capacity": {"max_slots": 6, "next_standard_job_blocker": None,
                                                        "logical_cpus": 24, "available_memory_mb": 12000},
                        "running": [{"job_id": "b" * 32, "client": "claude-connector", "workspace": "stynpilot-dev-" + "a" * 32,
                                     "recipe": "pytest", "started": now - 5, "elapsed_seconds": 5,
                                     "memory_mb_reserved": 2048, "cpu_quota_percent": 400, "memory_mb_used": 300,
                                     "run_user": "stynpilot-run"},
                                    {"job_id": "c" * 32, "client": None, "workspace": "app", "recipe": "git-log",
                                     "started": now - 9, "elapsed_seconds": 9}],
                        "other_running": {"jobs": 1, "memory_mb_reserved": 1024, "cpu_quota_percent": 200}}
            if call == "job_status":
                return {"id": args["job_id"], "recipe": "pytest", "state": "done", "exit_code": 0, **self.job_extra}
            if call == "job_output":
                text = self.job_text
                window = text[args["offset"]:args["offset"] + args["limit"]]
                return {"text": window, "total": len(text), "next_offset": args["offset"] + len(window)}
            if call == "automation_status":
                return {"paused": True}
            if call == "power_status":
                return {"stynpilot": None}
            return original(call, args)
        self.job_text, self.job_extra = "...\n3 passed, 1 skipped in 0.20s\n", {}
        self.broker.runner = runner
        self.broker.workspaces = ["stynpilot-dev-" + "a" * 32, "app"]
        self.queue_now = [time.time()]
        self.queue = Queue(self.tmp / "state" / "queue.sqlite3", clock=lambda: self.queue_now[0])
        self.addCleanup(self.queue.close)
        for name in ("app", "secret"):
            (self.projects / name).mkdir(parents=True, exist_ok=True)
        self.queue.submit("chatgpt-connector", DEVICE, "app", "git-status", [], projects=str(self.projects))
        self.queue.submit("chatgpt-connector", DEVICE, "secret", "git-log", [], projects=str(self.projects))
        self.server = self.make_server(task_board=self.board, job_queue=self.queue)

    def test_the_view_names_the_assistant_task_and_blockers_for_an_enrolled_reader(self):
        view = self.call("stynpilot_read", self.d(operation="runner.slots"), "readonly")
        self.assertTrue(view["ok"], view)
        result = view["result"]
        self.assertEqual((result["slots_total"], result["slots_busy"], result["detail"]), (6, 3, "authorized_projects"))
        mine, legacy = result["running"]
        self.assertEqual((mine["assistant"], mine["workspace"], mine["memory_mb_used"]), ("claude", "private checkout", 300))
        self.assertEqual([(t["title"], t["progress"]) for t in mine["board_tasks"]], [("Runner view", 60)])
        self.assertNotIn("client", mine)
        self.assertNotIn("run_user", mine)
        self.assertEqual(legacy["assistant"], "unknown (started before Dev54)")
        self.assertEqual([(w["assistant"], w["title"]) for w in result["working_without_a_job"]], [("chatgpt", "Review")])
        self.assertEqual(result["blockers"], ["delegated_automation_paused"])
        self.assertFalse(self.call("stynpilot_read", self.d(operation="runner.slots"), "stranger")["ok"])

    def test_work_outside_the_readers_projects_and_workspaces_is_only_counted(self):
        result = self.call("stynpilot_read", self.d(operation="runner.slots"), "readonly")["result"]
        text = repr(result)
        self.assertNotIn("Hidden secret work", text)
        self.assertNotIn("'secret'", text)
        self.assertEqual(result["other_running"], {"jobs": 1, "memory_mb_reserved": 1024, "cpu_quota_percent": 200})
        self.assertEqual([(w["assistant"], w["workspace"]) for w in result["waiting"]], [("chatgpt", "app")])
        self.assertEqual(result["other_waiting"], 1)

    def test_a_job_the_installer_let_through_outside_the_readers_workspaces_is_still_hidden(self):
        self.broker.workspaces = ["app"]
        result = self.call("stynpilot_read", self.d(operation="runner.slots"), "readonly")["result"]
        self.assertEqual([job["job_id"] for job in result["running"]], ["c" * 32])
        self.assertEqual(result["other_running"]["jobs"], 2)
        self.assertEqual(result["other_running"]["memory_mb_reserved"], 1024 + 2048)

    def test_revoked_or_unenrolled_readers_get_counts_only(self):
        self.board.revoke_assistant("claude-connector")
        result = self.call("stynpilot_read", self.d(operation="runner.slots"), "readonly")["result"]
        self.assertEqual(result["detail"], "counts_only")
        self.assertEqual((result["slots_busy"], result["waiting_count"]), (3, 2))
        for key in ("running", "waiting", "working_without_a_job"):
            self.assertNotIn(key, result)
        for word in ("Runner view", "Review", "claude", "chatgpt", "app", "private checkout"):
            self.assertNotIn(word, repr(result))
        unboarded = self.make_server(job_queue=self.queue)
        self.server = unboarded
        self.assertEqual(self.call("stynpilot_read", self.d(operation="runner.slots"), "readonly")["result"]["detail"],
                         "counts_only")

    def test_dev55_a_grant_change_while_answering_returns_counts_only(self):
        original = self.board.running_tasks

        def revoke_midway():
            rows = original()
            self.board.revoke_assistant("claude-connector")
            return rows
        self.board.running_tasks = revoke_midway
        result = self.call("stynpilot_read", self.d(operation="runner.slots"), "readonly")["result"]
        self.assertEqual(result["detail"], "counts_only")
        self.assertNotIn("Runner view", repr(result))

    def test_dev55_a_workspace_grant_narrowed_while_answering_returns_counts_only(self):
        original = self.board.running_tasks

        def narrow_midway():
            rows = original()
            self.broker.workspaces = ["app"]
            return rows
        self.board.running_tasks = narrow_midway
        result = self.call("stynpilot_read", self.d(operation="runner.slots"), "readonly")["result"]
        self.assertEqual(result["detail"], "counts_only")

    def test_viewing_never_changes_the_queue(self):
        before = self.queue.db.execute("select id,state,args from queued_jobs order by id").fetchall()
        self.queue_now[0] += 10 ** 7                                         # every entry is now past its expiry
        self.call("stynpilot_read", self.d(operation="runner.slots"), "readonly")
        self.assertEqual(self.queue.db.execute("select id,state,args from queued_jobs order by id").fetchall(), before)
        self.assertEqual(self.queue.waiting(), [])

    def test_job_results_operation_reads_the_end_of_the_output(self):
        result = self.call("stynpilot_read", self.d(operation="job.results", arguments={"job_id": "b" * 32}), "readonly")
        self.assertTrue(result["ok"], result)
        self.assertEqual((result["result"]["result"], result["result"]["passed"], result["result"]["skipped"]),
                         ("passed", 3, 1))

    def test_job_results_reads_every_page_and_never_passes_partial_or_failing_output(self):
        def results():
            return self.call("stynpilot_read", self.d(operation="job.results", arguments={"job_id": "b" * 32}),
                             "readonly")["result"]
        self.job_text = "1 failed in 0.1s\n" + "." * 150000 + "\n3 passed in 0.20s\n"
        self.assertEqual(results()["result"], "ambiguous_output")          # the early summary is not skipped
        self.job_text = "x" * 150000 + "\n3 passed in 0.20s\n"
        long = results()
        self.assertEqual((long["result"], long["output_chars_read"], long["output_truncated"]),
                         ("passed", len(self.job_text), False))
        self.job_extra = {"truncated": 1}
        self.assertEqual(results()["result"], "output_incomplete")


if __name__ == "__main__":
    unittest.main()
