"""Dev62: import or sync a project from its registered repository into the assistant's own private checkout."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot import project_workspaces, repo_git
from stynpilot.broker import publishing

DEVICE = "dtdev_SYNTHETIC901"
GH = "github_pat_" + "A" * 40
C1 = "1" * 40


class ImportBranchTests(unittest.TestCase):
    def test_remote_branches_land_on_a_readable_work_branch_that_never_collides(self):
        self.assertRegex(publishing.import_branch("github", "main"), r"^work/import-github-main-[0-9a-f]{8}$")
        self.assertRegex(publishing.import_branch("gl", "release/1.2"), r"^work/import-gl-release-1-2-[0-9a-f]{8}$")
        pairs = [("github", "work/foo-bar"), ("github", "work/foo/bar"), ("github", "Main"), ("github", "main"),
                 ("git", "hub-main"), ("github", "release/" + "x" * 200), ("github", "release/" + "x" * 201)]
        names = [publishing.import_branch(d, b) for d, b in pairs]
        self.assertEqual(len(set(names)), len(names), names)
        for name in names:
            self.assertRegex(name, r"^work/[a-z0-9][a-z0-9_-]{0,63}$")
            repo_git.validate_push(name, "1" * 40, "0" * 40)                 # what the import job accepts
        self.assertEqual(publishing.import_branch("github", "main"), publishing.import_branch("github", "main"))


class FetchFlowTests(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        from stynpilot.broker.service import BrokerService
        temp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / "state"
        self.state.mkdir(mode=0o700)
        self.projects = Path(temp.name) / "projects"
        self.projects.mkdir()
        self.executor = Executor(state_dir=self.state, owner="owner", device=DEVICE, verifier=Mock(),
                                 require_root=False, passkeys=Mock(), owner_uid=1000)
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.jobs = Mock(projects_dir=str(self.projects))
        self.jobs.enabled.return_value = True
        self.jobs.workspace_allowed.side_effect = lambda path, client: (
            os.path.basename(path) == project_workspaces.private_name("shop", client) and client == "claude")
        self.jobs.import_bundle.side_effect = lambda target, bundle, commit, branch, expected: {
            "job_id": "j" * 32, "branch": branch, "commit": commit}
        self.executor.jobs = self.jobs
        self.service = BrokerService(socket_path=self.state / "socket", executor=self.executor, allowed_uid=1)
        self.fetched = []
        p = patch("stynpilot.broker.repo_push.Transport.fetch_project",
                  side_effect=lambda data, branch: self.fetched.append((data["url"], branch)) or (C1, b"bundle"))
        p.start()
        self.addCleanup(p.stop)
        publishing.save(self.state, {"project": "shop", "destination": "github", "provider": "github",
                                     "url": "https://github.com/bam5693/shop.git", "routine": True,
                                     "client": "claude", "days": 90}, GH)

    def fetch(self, client="claude", **extra):
        args = {"client": client, "project": "shop", "destination": "github", "branch": "main",
                "expected": "0" * 40, **extra}
        return self.service.handle({"op": "runner", "call": "project_fetch", "args": args})

    def test_a_member_imports_main_into_its_own_checkout_without_a_fingerprint(self):
        done = self.fetch()
        self.assertTrue(done["ok"], done)
        self.assertEqual(done["result"]["branch"], publishing.import_branch("github", "main"))
        self.assertEqual(done["result"]["remote_commit"], C1)
        self.assertEqual(self.fetched, [("https://github.com/bam5693/shop.git", "main")])
        target, bundle, commit, branch, expected = self.jobs.import_bundle.call_args[0]
        self.assertEqual(os.path.basename(target), project_workspaces.private_name("shop", "claude"))
        self.assertEqual((bundle, commit, branch, expected),
                         (b"bundle", C1, publishing.import_branch("github", "main"), "0" * 40))

    def test_an_expired_registration_is_refused(self):
        import time
        with patch("time.time", return_value=time.time() + 91 * 86400):
            self.assertIn("expired_register_again", str(self.fetch()))
        self.assertEqual(self.fetched, [])

    def test_other_assistants_unknown_destinations_and_bad_branches_are_refused(self):
        self.assertIn("workspace_not_authorized", str(self.fetch(client="chatgpt")))
        self.assertIn("publish_destination_not_registered", str(self.fetch(destination="gitlab")))
        self.assertFalse(self.fetch(branch="../main")["ok"])
        self.assertFalse(self.fetch(extra_arg=1)["ok"])
        self.assertEqual(self.fetched, [])

    def test_a_failed_fetch_changes_nothing(self):
        with patch("stynpilot.broker.repo_push.Transport.fetch_project",
                   side_effect=repo_git.WorkspaceError("git_fetch_outcome_unverified")):
            self.assertIn("git_fetch_outcome_unverified", str(self.fetch()))
        self.jobs.import_bundle.assert_not_called()


class SandboxTests(unittest.TestCase):
    def test_the_fetch_refuses_a_token_url_or_branch_that_does_not_fit(self):
        from stynpilot import repo_push
        for provider, remote, token, branch in (("github", "https://github.com/a/b.git", "glpat-" + "b" * 20, "main"),
                                                ("github", repo_git.ORIGIN, GH, "main"),
                                                ("gitlab", "https://github.com/a/b.git", "glpat-" + "b" * 20, "main"),
                                                ("github", "https://github.com/a/b.git", GH, "../x")):
            with self.subTest(remote=remote, branch=branch), self.assertRaises(repo_git.WorkspaceError):
                repo_push.fetch_bundle(provider, remote, branch, token)


if __name__ == "__main__":
    unittest.main()
