"""Dev55: read-all, write-own. Another enrolled StyNpilot developer may READ an assistant's private checkout (files,
read-only Git views, job status and output) but never write to it, run tests in it, or cancel its jobs."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, os.path.dirname(__file__))

from stynpilot import repo_git
from stynpilot.board import Board

try:
    import test_runner_tools as fixtures
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None

CLAUDE, CHATGPT = "claude-connector", "chatgpt-connector"
CLAUDE_CHECKOUT = repo_git.checkout_name(CLAUDE)


class InstallerPeerReadTests(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))
        self.executor = Executor(state_dir=self.root, owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock())
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.enrolled = {CLAUDE, CHATGPT}
        self.executor.lab = Mock()
        self.executor.lab.enrollment.side_effect = lambda client, repo: {"enrolled": client in self.enrolled}
        jobs = self.executor.jobs = Mock(projects_dir=str(self.root))
        self.private = str(self.root / CLAUDE_CHECKOUT)
        jobs.workspaces.return_value = [{"path": self.private, "enrolled_at": 1},
                                        {"path": str(self.root / "app"), "enrolled_at": 1}]
        jobs.workspace_allowed.side_effect = lambda path, client: (
            not repo_git.reserved_checkout(os.path.basename(path)) or os.path.basename(path) == repo_git.checkout_name(client))
        jobs.status.return_value = {"id": "a" * 32, "workspace": self.private, "state": "done"}
        jobs.output.return_value = {"text": "ok"}
        jobs.run.return_value = {"job_id": "b" * 32, "argv": [], "limits": {}}
        self.executor._workspace_path = lambda name: str(self.root / name)

    def call(self, call, **args):
        from unittest.mock import patch
        from stynpilot.broker import executor as executor_module
        with patch.object(executor_module.automation_policy, "current", return_value={"paused": False}):
            return self.executor._runner_green(call, args)

    def denied(self, call, **args):
        from stynpilot.broker.executor import ExecutionDenied
        with self.assertRaises(ExecutionDenied) as caught:
            self.call(call, **args)
        return caught.exception.code

    def test_an_enrolled_peer_sees_the_other_private_checkout_but_never_its_own_as_a_peer(self):
        self.assertEqual(self.call("peer_workspaces", client=CHATGPT)["workspaces"], [CLAUDE_CHECKOUT])
        self.assertEqual(self.call("peer_workspaces", client=CLAUDE)["workspaces"], [])
        self.enrolled.discard(CHATGPT)
        self.assertEqual(self.call("peer_workspaces", client=CHATGPT)["workspaces"], [])
        self.assertEqual(self.denied("peer_workspaces", client=CHATGPT, workspace="x"), "runner_call_invalid")

    def test_peers_run_only_read_only_git_views(self):
        for recipe in sorted(repo_git.PEER_RECIPES):
            with self.subTest(recipe=recipe):
                self.call("run", client=CHATGPT, workspace=CLAUDE_CHECKOUT, recipe=recipe, args=[])
        for recipe in ("pytest", "git-work-commit", "git-work-switch", "make", "npm-test"):
            with self.subTest(recipe=recipe):
                self.assertEqual(self.denied("run", client=CHATGPT, workspace=CLAUDE_CHECKOUT, recipe=recipe, args=[]),
                                 "workspace_not_authorized")
        self.call("run", client=CLAUDE, workspace=CLAUDE_CHECKOUT, recipe="pytest", args=[])   # the owner still can
        self.enrolled.discard(CHATGPT)
        self.assertEqual(self.denied("run", client=CHATGPT, workspace=CLAUDE_CHECKOUT, recipe="git-status", args=[]),
                         "workspace_not_authorized")

    def test_peers_read_job_status_and_output_but_cannot_cancel(self):
        grant = {"peer_reads": [CLAUDE_CHECKOUT]}
        self.assertEqual(self.call("job_status", client=CHATGPT, job_id="a" * 32, **grant)["workspace"], CLAUDE_CHECKOUT)
        self.assertEqual(self.call("job_output", client=CHATGPT, job_id="a" * 32, **grant), {"text": "ok"})
        self.assertEqual(self.denied("job_cancel", client=CHATGPT, job_id="a" * 32, **grant), "job_not_found")
        self.executor.jobs.cancel.assert_not_called()
        for call in ("job_status", "job_output"):
            self.assertEqual(self.denied(call, client=CHATGPT, job_id="a" * 32), "job_not_found")
            self.assertEqual(self.denied(call, client=CHATGPT, job_id="a" * 32, peer_reads="bad"), "job_not_found")
        self.executor.jobs.recent.return_value = [{"workspace": self.private, "id": "a" * 32}]
        self.assertEqual(self.call("jobs", client=CHATGPT)["jobs"], [])
        self.assertEqual(len(self.call("jobs", client=CHATGPT, **grant)["jobs"]), 1)
        self.assertEqual(self.denied("job_status", client="stranger-client", job_id="a" * 32, **grant), "job_not_found")
        self.enrolled.discard(CHATGPT)
        self.assertEqual(self.denied("job_status", client=CHATGPT, job_id="a" * 32, **grant), "job_not_found")


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class ServerPeerReadTests(unittest.TestCase):
    if create_server is not None:
        call, d, authorize, make_server = (fixtures.RunnerToolTests.call, fixtures.RunnerToolTests.d,
                                           fixtures.RunnerToolTests.authorize, fixtures.RunnerToolTests.make_server)

    def setUp(self):
        fixtures.RunnerToolTests.setUp(self)
        folder = self.projects / CLAUDE_CHECKOUT
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "notes.txt").write_text("claude's work\n")
        self.board = Board(self.tmp / "state" / "task-board.sqlite3")
        self.board.enroll_assistant(CLAUDE, "claude", "claude", ["stynpilot"])
        self.board.enroll_assistant(CHATGPT, "chatgpt", "chatgpt", ["stynpilot"])
        self.peers = [CLAUDE_CHECKOUT]
        self.broker.workspaces = ["app"]
        original = self.broker.runner

        def runner(call, args=None):
            if call == "peer_workspaces":
                return {"workspaces": list(self.peers)}
            if call == "run":
                self.broker.calls.append((call, dict(args)))
                return {"job_id": "c" * 32, "argv": [], "limits": {}}
            return original(call, args)
        self.broker.runner = runner
        self.server = self.make_server(task_board=self.board)

    def read(self, token="chatgpt"):
        return self.call("workspace_read", self.d(workspace_name=CLAUDE_CHECKOUT, path="notes.txt"), token)

    def test_an_active_peer_reads_the_files(self):
        result = self.read()
        self.assertTrue(result["ok"], result)
        self.assertIn("claude's work", result["result"]["text"])
        listing = self.call("workspace_files", self.d(workspace_name=CLAUDE_CHECKOUT), "chatgpt")
        self.assertTrue(listing["ok"], listing)
        self.assertEqual(self.call("workspace_list", self.d(), "chatgpt")["result"]["readable_private_checkouts"],
                         [CLAUDE_CHECKOUT])

    def test_peers_never_write(self):
        for tool, args in (("workspace_write", {"path": "x.txt", "content": "no"}),
                           ("workspace_edit", {"path": "notes.txt", "old": "claude", "new": "chatgpt"}),
                           ("workspace_delete", {"path": "notes.txt"})):
            with self.subTest(tool=tool):
                result = self.call(tool, self.d(workspace_name=CLAUDE_CHECKOUT, **args), "chatgpt")
                self.assertFalse(result["ok"])
        self.assertEqual((self.projects / CLAUDE_CHECKOUT / "notes.txt").read_text(), "claude's work\n")
        self.assertFalse((self.projects / CLAUDE_CHECKOUT / "x.txt").exists())

    def test_peers_run_only_read_only_git_views(self):
        ok = self.call("job_run", self.d(workspace_name=CLAUDE_CHECKOUT, recipe="git-status"), "chatgpt")
        self.assertTrue(ok["ok"], ok)
        refused = self.call("job_run", self.d(workspace_name=CLAUDE_CHECKOUT, recipe="pytest"), "chatgpt")
        self.assertFalse(refused["ok"])
        self.assertEqual([args["recipe"] for call, args in self.broker.calls if call == "run"], ["git-status"])

    def test_revoked_unenrolled_or_off_project_readers_are_refused(self):
        self.board.revoke_assistant(CHATGPT)
        self.assertFalse(self.read()["ok"])
        board = Board(self.tmp / "state" / "other-board.sqlite3")
        board.enroll_assistant(CHATGPT, "chatgpt", "chatgpt", ["deckplay-hq"])
        self.server = self.make_server(task_board=board)
        self.assertFalse(self.read()["ok"])
        self.server = self.make_server()
        self.assertFalse(self.read()["ok"])

    def test_peer_job_reads_require_board_membership_and_recheck_after_io(self):
        original = self.broker.runner
        jid = "e" * 32
        revoke = [False]
        def runner(call, args=None):
            if call in ("jobs", "job_status", "job_output"):
                granted = CLAUDE_CHECKOUT in args.get("peer_reads", [])
                row = {"id": jid, "workspace": CLAUDE_CHECKOUT, "state": "done", "exit_code": 0, "recipe": "pytest"}
                if call == "jobs":
                    return {"jobs": [row] if granted else []}
                if not granted:
                    raise fixtures.Refused("job_not_found")
                if call == "job_status":
                    return row
                if revoke[0]:
                    self.board.revoke_assistant(CHATGPT)
                return {"text": "1 passed in 0.1s", "total": 16, "next_offset": 16}
            return original(call, args)
        self.broker.runner = runner
        def invoke(tool, **args):
            return self.call(tool, self.d(**args), "chatgpt")
        def results():
            return invoke("stynpilot_read", operation="job.results", version=1, arguments={"job_id": jid})
        self.assertTrue(invoke("job_status", job_id=jid)["ok"])
        self.assertTrue(invoke("job_output", job_id=jid)["ok"])
        self.assertTrue(results()["ok"])
        self.assertEqual(len(invoke("jobs_list")["result"]["jobs"]), 1)
        with self.board._tx() as db:
            db.execute("UPDATE assistants SET projects=? WHERE client_id=?", ('["deckplay-hq"]', CHATGPT))
        self.assertFalse(invoke("job_status", job_id=jid)["ok"])
        self.assertFalse(invoke("job_output", job_id=jid)["ok"])
        self.assertFalse(results()["ok"])
        self.assertEqual(invoke("jobs_list")["result"]["jobs"], [])
        self.assertEqual(invoke("workspace_list")["result"].get("readable_private_checkouts", []), [])
        with self.board._tx() as db:
            db.execute("UPDATE assistants SET projects=? WHERE client_id=?", ('["stynpilot"]', CHATGPT))
        revoke[0] = True
        self.assertFalse(invoke("job_output", job_id=jid)["ok"])
        self.assertFalse(invoke("job_status", job_id=jid)["ok"])

    def test_the_installer_list_is_required(self):
        self.peers = []
        self.assertFalse(self.read()["ok"])
        self.assertFalse(self.call("workspace_read", self.d(workspace_name="stynpilot-dev-" + "f" * 32,
                                                            path="notes.txt"), "chatgpt")["ok"])


if __name__ == "__main__":
    unittest.main()
