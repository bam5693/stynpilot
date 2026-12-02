"""Dev56 (Claude): owner-granted generic projects, end to end.

One passkey approval grants a project to a group of assistants. After that, every routine step is GREEN: each assistant
starts a LOCAL-ONLY Git repository in its own empty folder, commits there, reads teammates' folders, and copies a
teammate's exact commit into its own folder. Nobody writes another assistant's folder, nothing touches HEAD or files on a
copy, and the built-in projects (StyNpilot, DeckPlay) keep their stricter rules.
"""
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.dirname(__file__))

from stynpilot import project_workspaces as pw, repo_git, vault
from stynpilot.workspace import WorkspaceError

try:
    import test_runner_tools as fixtures
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None

ZERO = "0" * 40
GIT = shutil.which("git")
ALICE, BOB = "chatgpt-connector", "claude-connector"


def git(cwd, *argv):
    return subprocess.run([GIT, "-c", "user.name=t", "-c", "user.email=t@t.invalid", *argv], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout.strip()


def code(fn):
    try:
        fn()
    except WorkspaceError as error:
        return error.code
    return None


@unittest.skipIf(GIT is None, "git not installed")
class LocalOnlyRepositoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))
        self.alice = self.root / pw.private_name("future", ALICE)
        self.bob = self.root / pw.private_name("future", BOB)
        self.alice.mkdir()
        self.bob.mkdir()

    def test_init_starts_a_local_only_repository_with_one_empty_commit(self):
        head = repo_git.run(repo_git.INIT, ["work/main"], self.alice)
        self.assertRegex(head, r"^[0-9a-f]{40}$")
        self.assertEqual(git(self.alice, "rev-parse", "HEAD"), head)
        self.assertEqual(git(self.alice, "symbolic-ref", "HEAD"), "refs/heads/work/main")
        self.assertEqual(git(self.alice, "config", "--get", "remote.origin.url"), "stynpilot-local:future")
        self.assertEqual(git(self.alice, "ls-tree", "-r", "--name-only", "HEAD"), "")
        # every ordinary recipe now works there (its origin check passes)
        (self.alice / "app.py").write_text("print('hi')\n")
        commit = repo_git.run(repo_git.COMMIT, ["work/main", head, "First file", "app.py"], self.alice)
        self.assertEqual(git(self.alice, "rev-parse", "HEAD"), commit)

    def test_init_refusals(self):
        (self.bob / "notes.txt").write_text("existing work")
        self.assertEqual(code(lambda: repo_git.run(repo_git.INIT, ["work/main"], self.bob)), "git_init_requires_empty_folder")
        self.assertEqual((self.bob / "notes.txt").read_text(), "existing work")
        repo_git.run(repo_git.INIT, ["work/main"], self.alice)
        self.assertEqual(code(lambda: repo_git.run(repo_git.INIT, ["work/main"], self.alice)), "git_checkout_exists")
        for folder in (self.root / repo_git.WORKSPACE, self.root / pw.private_name("stynpilot", ALICE),
                       self.root / pw.private_name("deckplay-hq", ALICE), self.root / "ordinary"):
            folder.mkdir()
            with self.subTest(folder=folder.name):
                self.assertEqual(code(lambda: repo_git.run(repo_git.INIT, ["work/main"], folder)), "git_workspace_not_bound")
        for bad in ([], ["main"], ["work/main", "x"], ["-c"]):
            with self.subTest(args=bad):
                self.assertEqual(code(lambda: repo_git.validate(repo_git.INIT, bad, str(self.bob))), "git_request_invalid")

    def test_a_built_in_project_never_accepts_a_whole_history_copy(self):
        shared = self.root / repo_git.WORKSPACE
        shared.mkdir()
        self.assertEqual(code(lambda: repo_git.run(repo_git.PROMOTE_EXPORT, ["work/a", "c" * 40, ZERO],
                                                   self.root / pw.private_name("stynpilot", ALICE))),
                         "git_promote_basis_required")

    def pull(self, bundle, branch, expected, commit, where):
        digest = hashlib.sha256(bundle).hexdigest()
        with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(bundle))):
            return repo_git.run(repo_git.PROMOTE_IMPORT, [branch, expected, commit, digest], where)

    def test_a_teammate_copies_an_exact_commit_without_touching_its_own_files(self):
        start = repo_git.run(repo_git.INIT, ["work/main"], self.alice)
        (self.alice / "app.py").write_text("v1\n")
        first = repo_git.run(repo_git.COMMIT, ["work/main", start, "v1", "app.py"], self.alice)
        bob_head = repo_git.run(repo_git.INIT, ["work/main"], self.bob)
        (self.bob / "scratch.txt").write_text("bob's unsaved work\n")
        # whole history: Bob starts from Alice's work
        whole = repo_git.run(repo_git.PROMOTE_EXPORT, ["work/main", first, ZERO], self.alice)
        self.assertEqual(self.pull(whole, "work/from-alice", ZERO, first, self.bob), first)
        self.assertEqual(git(self.bob, "rev-parse", "refs/heads/work/from-alice"), first)
        self.assertEqual(git(self.bob, "rev-parse", "HEAD"), bob_head)
        self.assertEqual((self.bob / "scratch.txt").read_text(), "bob's unsaved work\n")
        self.assertFalse((self.bob / "app.py").exists())
        # then only the difference, fast-forward only
        (self.alice / "app.py").write_text("v2\n")
        second = repo_git.run(repo_git.COMMIT, ["work/main", first, "v2", "app.py"], self.alice)
        delta = repo_git.run(repo_git.PROMOTE_EXPORT, ["work/main", second, first], self.alice)
        self.assertLess(len(delta), len(whole) + 400)
        self.assertEqual(self.pull(delta, "work/from-alice", first, second, self.bob), second)
        self.assertEqual(code(lambda: self.pull(delta, "work/from-alice", first, second, self.bob)),
                         "git_promote_target_changed")
        self.assertEqual(git(self.alice, "status", "--porcelain"), "")         # the source was only read


class GroupGrantTests(unittest.TestCase):
    """set_project_grant end to end with the owner-side helper replaced: enroll, mark, revoke, regrant."""

    def runner(self):
        from stynpilot.broker.jobs import JobRunner
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(os.path.realpath(tmp.name))
        (root / "state").mkdir()
        (root / "projects").mkdir()
        runner = JobRunner.__new__(JobRunner)
        runner.dir = root / "state"
        runner.projects_dir = str(root / "projects")
        runner._lock = threading.RLock()
        runner._ws_lock = threading.RLock()
        runner._db = sqlite3.connect(":memory:")
        self.addCleanup(runner._db.close)
        runner._db.execute("create table workspaces(path text primary key)")
        runner._exclusion = Mock()
        runner._ask = Mock()

        def enroll(path, empty_only=False):
            self.assertTrue(empty_only)
            os.makedirs(path, exist_ok=True)
            runner._db.execute("insert into workspaces values (?)", (path,))
        runner.enroll = enroll
        return runner

    def test_one_grant_enrolls_the_whole_group_and_revocation_keeps_files(self):
        from stynpilot.broker.project_grants import ZERO as NONE
        runner = self.runner()
        first = runner.set_project_grant("future", [ALICE, BOB], NONE)
        paths = {c: os.path.join(runner.projects_dir, pw.private_name("future", c)) for c in (ALICE, BOB)}
        for client, path in paths.items():
            self.assertTrue(runner.workspace_allowed(path, client))
            other = BOB if client == ALICE else ALICE
            self.assertFalse(runner.workspace_allowed(path, other))       # write-own: never another's folder
        Path(paths[BOB], "work.txt").write_text("keep me")
        second = runner.set_project_grant("future", [ALICE], first["revision"])
        self.assertFalse(runner.workspace_allowed(paths[BOB], BOB))
        self.assertTrue(runner.workspace_allowed(paths[ALICE], ALICE))
        self.assertEqual(Path(paths[BOB], "work.txt").read_text(), "keep me")
        runner._exclusion.assert_any_call(paths[BOB], "workspace-access", {"writable": True})
        # a stale revision changes nothing
        from stynpilot.broker.jobs import JobError
        with self.assertRaisesRegex(JobError, "project_grant_changed"):
            runner.set_project_grant("future", [], first["revision"])
        self.assertTrue(runner.workspace_allowed(paths[ALICE], ALICE))
        # regranting Bob reuses his enrolled folder and marker: no second enrollment, files intact
        enrolled = runner._db.execute("select count(*) from workspaces").fetchone()[0]
        runner.set_project_grant("future", [ALICE, BOB], second["revision"])
        self.assertTrue(runner.workspace_allowed(paths[BOB], BOB))
        self.assertEqual(runner._db.execute("select count(*) from workspaces").fetchone()[0], enrolled)
        self.assertEqual(Path(paths[BOB], "work.txt").read_text(), "keep me")

    def test_a_tampered_marker_stops_the_grant(self):
        from stynpilot.broker.jobs import JobError
        from stynpilot.broker.project_grants import ZERO as NONE
        runner = self.runner()
        name = pw.private_name("future", ALICE)
        vault._write_atomic(runner.dir, "generic-private-" + name + ".json",
                            json.dumps({"project": "future", "client": BOB, "workspace": name}).encode())
        with self.assertRaisesRegex(JobError, "project_grant_untrusted"):
            runner.set_project_grant("future", [ALICE], NONE)
        self.assertFalse(runner.project_grants().permits("future", ALICE))


class InstallerPullTests(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))
        self.executor = Executor(state_dir=self.root, owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock())
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.granted = {ALICE, BOB}
        jobs = self.executor.jobs = Mock(projects_dir=str(self.root))
        jobs.project_grants.return_value.permits.side_effect = lambda project, client: (
            project == "future" and client in self.granted)
        jobs.generic_private_owner.side_effect = lambda path: next(
            (c for c in self.granted if os.path.basename(path) == pw.private_name("future", c)), None)
        jobs.workspace_allowed.side_effect = lambda path, client: (
            client in self.granted and os.path.basename(path) == pw.private_name("future", client))
        jobs.promote.return_value = {"job_id": "a" * 32}
        self.executor._workspace_path = lambda name: str(self.root / name)
        self.executor._private_floor_ready = lambda project=False: True
        self.executor._no_other_change = lambda: None
        self.args = {"client": BOB, "source": pw.private_name("future", ALICE), "source_branch": "work/main",
                     "commit": "c" * 40, "basis": ZERO, "branch": "work/from-alice", "expected": ZERO}

    def call(self, **override):
        return self.executor._runner_green("project_pull", dict(self.args, **override))

    def denied(self, **override):
        from stynpilot.broker.executor import ExecutionDenied
        with self.assertRaises(ExecutionDenied) as caught:
            self.call(**override)
        return caught.exception.code

    def test_the_target_is_always_the_callers_own_folder(self):
        self.assertEqual(self.call(), {"job_id": "a" * 32})
        source, target = self.executor.jobs.promote.call_args.args[:2]
        self.assertEqual(os.path.basename(source), pw.private_name("future", ALICE))
        self.assertEqual(os.path.basename(target), pw.private_name("future", BOB))

    def test_refusals(self):
        self.assertEqual(self.denied(source=pw.private_name("future", BOB)), "git_promote_workspace_invalid")
        for source in (pw.private_name("stynpilot", ALICE), pw.private_name("deckplay-hq", ALICE), "stynpilot", "x"):
            with self.subTest(source=source):
                self.assertEqual(self.denied(source=source), "git_promote_workspace_invalid")
        self.assertEqual(self.denied(target="anything"), "git_promote_workspace_invalid")
        self.granted.discard(BOB)                                  # the caller lost the grant
        self.assertEqual(self.denied(), "workspace_not_authorized")
        self.granted = {BOB}                                       # the source's owner lost it
        self.assertEqual(self.denied(), "workspace_not_authorized")
        self.executor.jobs.promote.assert_not_called()


class InstallerApprovalTests(unittest.TestCase):
    """The owner-approved request is re-checked by the installer and applied once, bound to the grant revision."""

    def setUp(self):
        from stynpilot.broker.executor import Executor
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.executor = Executor(state_dir=Path(tmp.name), owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock())
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.executor.jobs = Mock()
        self.executor.jobs.project_grants.return_value.read.return_value = {"revision": "e" * 64}
        self.executor.jobs.set_project_grant.return_value = {"project": "future", "revision": "d" * 64,
                                                            "clients": [ALICE, BOB]}
        self.payload = {"kind": "runner", "action": "project_access", "name": "future", "owner": "owner",
                        "device": "dtdev_SYNTHETIC900", "client": BOB, "workspace_revision": "e" * 64,
                        "workspace_clients": [ALICE, BOB], "expires_at": "2099-01-01T00:00:00Z"}

    def check(self, **override):
        from stynpilot.broker.executor import ExecutionDenied
        try:
            self.executor._check_runner_payload(dict(self.payload, **override))
        except ExecutionDenied as denied:
            return denied.code
        return None

    def test_the_request_is_rechecked_against_the_current_grant(self):
        self.assertIsNone(self.check())
        self.assertEqual(self.check(workspace_revision="0" * 64), "project_grant_changed")
        self.assertEqual(self.check(name="stynpilot"), "project_name_invalid")
        self.assertEqual(self.check(workspace_clients=[BOB, ALICE]), "project_clients_invalid")
        self.assertEqual(self.check(workspace_clients=[BOB, BOB]), "project_clients_invalid")
        self.assertEqual(self.check(owner="someone-else"), "runner_request_invalid")
        self.assertEqual(self.check(extra="x"), "runner_request_invalid")
        self.executor.passkeys = None
        self.assertEqual(self.check(), "workspace_access_invalid")

    def test_applying_installs_the_project_floor_only_when_granting(self):
        self.executor._install_private_floor = Mock()
        self.assertTrue(self.executor._runner_do(dict(self.payload))["ok"])
        self.executor._install_private_floor.assert_called_once_with(project=True)
        self.executor.jobs.set_project_grant.assert_called_once_with("future", [ALICE, BOB], "e" * 64)
        self.executor._install_private_floor.reset_mock()
        self.executor._runner_do(dict(self.payload, workspace_clients=[]))
        self.executor._install_private_floor.assert_not_called()


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class ServerProjectToolsTests(unittest.TestCase):
    if create_server is not None:
        call, d, authorize, make_server = (fixtures.RunnerToolTests.call, fixtures.RunnerToolTests.d,
                                           fixtures.RunnerToolTests.authorize, fixtures.RunnerToolTests.make_server)

    def setUp(self):
        fixtures.RunnerToolTests.setUp(self)
        self.peers = [pw.private_name("future", ALICE)]
        self.revision = "f" * 64
        original = self.broker.runner

        def runner(call, args=None):
            self.broker.calls.append((call, dict(args or {})))
            if call == "project_access_revision":
                return {"workspace_revision": self.revision}
            if call == "peer_workspaces":
                return {"workspaces": list(self.peers)}
            if call == "project_pull":
                return {"job_id": "b" * 32}
            if call == "self_grant":
                from stynpilot.broker.executor import ExecutionDenied
                if args["payload"]["workspace_clients"] != [ALICE]:          # only giving up one's own access is GREEN
                    raise ExecutionDenied("self_grant_needs_owner_approval")
                return {"ok": True, "action": "project_access", "approved_by": "self_grant_green"}
            return original(call, args)
        self.broker.runner = runner
        folder = self.projects / self.peers[0]
        folder.mkdir(parents=True, exist_ok=True)
        self.server = self.make_server()

    def test_one_request_carries_the_whole_group_and_the_current_revision(self):
        # Adding assistants still needs the owner: the installer refuses the GREEN path, so the request is filed.
        result = self.call("commander_request_project_access", self.d(name="future", client_ids=[BOB, ALICE]), "claude")
        self.assertTrue(result["ok"], result)
        payload = self.store.payload(result["result"]["request_id"])
        self.assertEqual((payload["action"], payload["name"], payload["workspace_clients"], payload["workspace_revision"]),
                         ("project_access", "future", [ALICE, BOB], self.revision))
        self.assertIn("Authorize independent workspaces for project future.", repr(result["result"]))

    def test_giving_up_own_access_is_green(self):
        result = self.call("commander_request_project_access", self.d(name="future", client_ids=[ALICE]), "claude")
        self.assertTrue(result["ok"], result)
        self.assertEqual((result["result"]["state"], result["result"]["owner_approval_needed"]), ("done", False))
        sent = [args for call, args in self.broker.calls if call == "self_grant"][-1]
        self.assertEqual(sent["payload"]["workspace_clients"], [ALICE])

    def test_invalid_requests_are_refused_before_anything_is_filed(self):
        for name, ids in (("stynpilot", [BOB]), ("deckplay-hq", [BOB]), ("Bad", [BOB]), ("a-dev-b", [BOB]),
                          ("future", [BOB, BOB]), ("future", ["not-enrolled"]), ("future", [BOB] * 9)):
            with self.subTest(name=name, ids=ids):
                self.assertFalse(self.call("commander_request_project_access",
                                           self.d(name=name, client_ids=ids), "claude")["ok"])
        self.assertFalse(self.call("commander_request_project_access",
                                   self.d(name="future", client_ids=[BOB]), "readonly")["ok"])
        self.assertNotIn("project_access_revision", [c for c, _ in self.broker.calls])

    def test_pull_reaches_the_installer_only_for_a_readable_teammate_folder(self):
        args = dict(source_workspace=self.peers[0], source_branch="work/main", commit="c" * 40,
                    branch="work/from-alice", expected=ZERO)
        result = self.call("workspace_pull_project", self.d(**args), "claude")
        self.assertTrue(result["ok"], result)
        (call, sent), = [c for c in self.broker.calls if c[0] == "project_pull"]
        self.assertEqual((sent["client"], sent["source"], sent["basis"]), (BOB, self.peers[0], ZERO))
        self.peers = []                                             # no longer readable
        self.assertFalse(self.call("workspace_pull_project", self.d(**args), "claude")["ok"])
        self.assertFalse(self.call("workspace_pull_project",
                                   self.d(**dict(args, source_workspace=pw.private_name("stynpilot", ALICE))),
                                   "claude")["ok"])
        self.assertEqual(len([c for c in self.broker.calls if c[0] == "project_pull"]), 1)


if __name__ == "__main__":
    unittest.main()
