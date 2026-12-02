"""Dev55: promote one independently reviewed commit from an assistant's private checkout into the shared checkout.

The copy creates or fast-forwards ONE work/ or test/ branch of the shared repository. It never switches the shared
checkout, never touches its files, and needs a board review receipt from a different, active assistant naming the
exact commit.
"""
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.dirname(__file__))

from stynpilot import repo_git
from stynpilot.board import Board, Denied
from stynpilot.workspace import WorkspaceError

try:
    import test_runner_tools as fixtures
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None

ZERO = "0" * 40
GIT = shutil.which("git")


def git(cwd, *argv):
    return subprocess.run([GIT, "-c", "user.name=t", "-c", "user.email=t@t.invalid", *argv], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout.strip()


@unittest.skipIf(GIT is None, "git not installed")
class PromoteRecipeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))
        self.shared = self.root / repo_git.WORKSPACE
        self.private = self.root / repo_git.checkout_name("claude-connector")
        for folder in (self.shared, self.private):
            folder.mkdir()
            git(folder, "init", "-q", "-b", "main")
            git(folder, "remote", "add", "origin", repo_git.ORIGIN)
        (self.shared / "f").write_text("1\n")
        git(self.shared, "add", "f")
        git(self.shared, "commit", "-qm", "base")
        self.base = git(self.shared, "rev-parse", "HEAD")
        git(self.private, "fetch", "-q", str(self.shared), "main")
        git(self.private, "switch", "-q", "-c", "work/dev55", "FETCH_HEAD")
        for text in ("2\n", "3\n"):
            (self.private / "f").write_text(text)
            git(self.private, "commit", "-qam", "change")
        self.tip = git(self.private, "rev-parse", "HEAD")
        self.first = git(self.private, "rev-parse", "HEAD~1")

    def export(self, commit=None, basis=None, branch="work/dev55"):
        return repo_git.run(repo_git.PROMOTE_EXPORT, [branch, commit or self.tip, basis or self.base], self.private)

    def import_(self, bundle, branch="work/dev55", expected=ZERO, commit=None, where=None):
        digest = hashlib.sha256(bundle).hexdigest()
        with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(bundle))):
            return repo_git.run(repo_git.PROMOTE_IMPORT, [branch, expected, commit or self.tip, digest],
                                where or self.shared)

    def code(self, fn):
        try:
            fn()
        except WorkspaceError as error:
            return error.code
        return None

    def test_creates_the_branch_without_touching_head_index_or_files(self):
        head, status = git(self.shared, "rev-parse", "HEAD"), git(self.shared, "status", "--porcelain")
        (self.shared / "f").write_text("owner's unsaved edit\n")
        self.assertEqual(self.import_(self.export()), self.tip)
        self.assertEqual(git(self.shared, "rev-parse", "refs/heads/work/dev55"), self.tip)
        self.assertEqual(git(self.shared, "rev-parse", "HEAD"), head)
        self.assertEqual((self.shared / "f").read_text(), "owner's unsaved edit\n")
        self.assertEqual(git(self.shared, "symbolic-ref", "HEAD"), "refs/heads/main")
        self.assertNotEqual(status, None)

    def test_fast_forward_only_and_exact_expected_state(self):
        first = self.export()
        self.assertEqual(self.import_(first), self.tip)
        self.assertEqual(self.import_(first, expected=self.tip), self.tip)        # an exact retry changes nothing
        self.assertEqual(self.code(lambda: self.import_(first)), "git_promote_target_changed")
        git(self.private, "switch", "-q", "-c", "work/side", self.base)
        (self.private / "g").write_text("x\n")
        git(self.private, "add", "g")
        git(self.private, "commit", "-qm", "side")
        side = git(self.private, "rev-parse", "HEAD")
        bundle = self.export(side, branch="work/side")
        self.assertEqual(self.code(lambda: self.import_(bundle, expected=self.tip, commit=side)),
                         "git_promote_not_fast_forward")
        self.assertEqual(git(self.shared, "rev-parse", "refs/heads/work/dev55"), self.tip)

    def test_refusals(self):
        bundle = self.export()
        self.assertEqual(self.code(lambda: self.export(self.first)), "git_promote_commit_mismatch")   # not the tip
        self.assertEqual(self.code(lambda: self.export(basis="f" * 40)), "git_promote_basis_not_ancestor")
        self.assertEqual(self.code(lambda: self.import_(bundle, branch="main")), "git_push_binding_invalid")
        with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(bundle))):
            self.assertEqual(self.code(lambda: repo_git.run(repo_git.PROMOTE_IMPORT,
                                                            ["work/dev55", ZERO, self.tip, "f" * 64], self.shared)),
                             "checkout_bundle_digest_mismatch")
        self.assertEqual(self.code(lambda: self.import_(bundle, commit=self.first)), "git_promote_commit_mismatch")
        self.assertEqual(self.code(lambda: repo_git.run(repo_git.PROMOTE_EXPORT, ["main", self.base, self.base],
                                                        self.shared)), "git_workspace_not_bound")
        self.assertEqual(self.code(lambda: self.import_(bundle, where=self.private)), "git_workspace_not_bound")
        self.assertEqual(self.code(lambda: repo_git.run(repo_git.PROMOTE_EXPORT, ["work/dev55", self.tip, ZERO],
                                                        self.private)), "git_promote_basis_required")

    def test_the_checked_out_branch_is_never_moved(self):
        git(self.shared, "switch", "-q", "-c", "work/dev55")
        self.assertEqual(self.code(lambda: self.import_(self.export(), expected=self.base)),
                         "git_promote_target_checked_out")
        self.assertEqual(git(self.shared, "rev-parse", "HEAD"), self.base)

    def test_deckplay_independent_roots_transfer_without_touching_shared_files(self):
        shared = self.root / repo_git.DECKPLAY_WORKSPACE
        private = self.root / repo_git.project_workspaces.private_name(repo_git.DECKPLAY_WORKSPACE, "claude-connector")
        self.shared.rename(shared)
        self.private.rename(private)
        self.shared, self.private = shared, private
        for folder in (shared, private):
            git(folder, "remote", "set-url", "origin", repo_git.DECKPLAY_ORIGIN)
        # Give the shared project its own unrelated root.
        git(shared, "switch", "--orphan", "independent")
        (shared / "owner.txt").write_text("shared only")
        git(shared, "add", "owner.txt")
        git(shared, "commit", "-qm", "independent snapshot")
        head = git(shared, "rev-parse", "HEAD")
        bundle = self.export(basis=self.base)
        self.assertEqual(self.import_(bundle), self.tip)
        self.assertEqual(git(shared, "rev-parse", "HEAD"), head)
        self.assertEqual((shared / "owner.txt").read_text(), "shared only")
        self.assertEqual(self.code(lambda: self.export(basis=self.first)), "git_promote_snapshot_root_required")

    def test_a_basis_the_shared_repository_lacks_is_refused(self):
        bundle = self.export(basis=self.first)
        fresh = self.root / "fresh" / repo_git.WORKSPACE
        fresh.parent.mkdir()
        shutil.copytree(self.shared, fresh)
        self.assertEqual(self.code(lambda: self.import_(bundle, where=fresh)), "git_promote_basis_missing")


def finished_work(board):
    """A finished work task by Claude (reviews need finished work); a unique title each time."""
    import secrets
    work = board.create("claude-connector", "stynpilot", "Dev55 work " + secrets.token_hex(4), assignee="claude-connector")
    lease = board.claim("claude-connector")
    board.finish("claude-connector", work["task_id"], lease["lease_id"], "done", "built")
    return work["task_id"]


class ReviewReceiptTests(unittest.TestCase):
    """The receipt is the review task's exact commit ref, never text in its evidence."""
    COMMIT = "c" * 40

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.board = Board(Path(tmp.name) / "board.sqlite3")
        self.board.enroll_assistant("claude-connector", "claude", "claude", ["stynpilot"], can_assign=True)
        self.board.enroll_assistant("chatgpt-connector", "chatgpt", "chatgpt", ["stynpilot"], can_assign=True)

    def review(self, verdict="approve", evidence=None, commit=None):
        work = finished_work(self.board)
        review = self.board.create("claude-connector", "stynpilot", "Review " + work, assignee="chatgpt-connector",
                                   kind="review", parent_task_id=work, ref="commit:" + (commit or self.COMMIT))
        lease = self.board.claim("chatgpt-connector")
        self.board.finish("chatgpt-connector", review["task_id"], lease["lease_id"], "done",
                          evidence if evidence is not None else "Reviewed exact commit %s, tests pass." % self.COMMIT,
                          verdict=verdict)
        return review["task_id"]

    def code(self, *args):
        try:
            self.board.review_receipt(*args)
        except Denied as denied:
            return denied.code
        return None

    def test_an_independent_approval_naming_the_commit_is_a_receipt(self):
        task = self.review()
        receipt = self.board.review_receipt(task, "stynpilot", self.COMMIT, "claude-connector")
        self.assertEqual((receipt["reviewer"], receipt["verdict"], receipt["commit"]), ("chatgpt", "approve", self.COMMIT))

    def test_what_never_counts(self):
        task = self.review()
        self.assertEqual(self.code(task, "stynpilot", "d" * 40, "claude-connector"), "review_is_for_another_commit")
        self.assertEqual(self.code(task, "deckplay-hq", self.COMMIT, "claude-connector"), "review_receipt_not_found")
        self.assertEqual(self.code(task, "stynpilot", self.COMMIT, "chatgpt-connector"), "review_not_independent")
        self.assertEqual(self.code("nothex", "stynpilot", self.COMMIT, "claude-connector"), "review_receipt_invalid")
        self.board.revoke_assistant("chatgpt-connector")
        self.assertEqual(self.code(task, "stynpilot", self.COMMIT, "claude-connector"), "reviewer_not_active")

    def test_conditional_or_objecting_verdicts_and_prefix_matches_do_not_count(self):
        for verdict in ("approve-with-changes", "object"):
            with self.subTest(verdict=verdict):
                self.assertEqual(self.code(self.review(verdict), "stynpilot", self.COMMIT, "claude-connector"),
                                 "review_not_approved")
        other = self.review(commit="e" * 40, evidence="Mentions %s but reviewed another commit" % self.COMMIT)
        self.assertEqual(self.code(other, "stynpilot", self.COMMIT, "claude-connector"), "review_is_for_another_commit")

    def test_only_the_author_of_the_reviewed_work_holds_the_receipt(self):
        self.board.enroll_assistant("codex-connector", "codex", "codex", ["stynpilot"])
        self.assertEqual(self.code(self.review(), "stynpilot", self.COMMIT, "codex-connector"),
                         "review_is_not_of_your_work")

    def test_receipt_requires_current_project_membership(self):
        task = self.review()
        with self.board._tx() as db:
            db.execute("UPDATE assistants SET projects=? WHERE client_id=?", ('["deckplay-hq"]', "chatgpt-connector"))
        self.assertEqual(self.code(task, "stynpilot", self.COMMIT, "claude-connector"), "reviewer_project_not_authorized")
        with self.board._tx() as db:
            db.execute("UPDATE assistants SET projects=? WHERE client_id=?", ('["stynpilot"]', "chatgpt-connector"))
            db.execute("UPDATE assistants SET projects=? WHERE client_id=?", ('["deckplay-hq"]', "claude-connector"))
        self.assertEqual(self.code(task, "stynpilot", self.COMMIT, "claude-connector"), "author_project_not_authorized")

    def test_a_work_task_is_not_a_receipt(self):
        work = self.board.create("claude-connector", "stynpilot", "Not a review", assignee="claude-connector")
        self.assertEqual(self.code(work["task_id"], "stynpilot", self.COMMIT, "chatgpt-connector"),
                         "review_receipt_not_found")


class InstallerPromoteTests(unittest.TestCase):
    def setUp(self):
        from stynpilot.broker.executor import Executor
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))
        self.executor = Executor(state_dir=self.root, owner="owner", device="dtdev_SYNTHETIC900", verifier=Mock(),
                                 require_root=False, passkeys=Mock())
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.executor.lab = Mock()
        self.executor.lab.enrollment.return_value = {"enrolled": True}
        self.executor.jobs = Mock()
        self.executor.jobs.workspace_allowed.side_effect = lambda path, client: (
            os.path.basename(path) == repo_git.checkout_name(client))
        self.executor.jobs.promote.return_value = {"job_id": "a" * 32}
        self.executor._workspace_path = lambda name: str(self.root / name)
        self.executor._no_other_change = lambda: None
        self.args = {"client": "claude-connector", "repository": "bam5693/stynpilot", "source_branch": "work/dev55",
                     "commit": "c" * 40, "basis": "b" * 40, "branch": "work/dev55", "expected": ZERO}

    def test_the_source_is_always_the_callers_own_private_checkout(self):
        self.assertEqual(self.executor._lab_call("lab_promote", dict(self.args)), {"job_id": "a" * 32})
        source, target = self.executor.jobs.promote.call_args.args[:2]
        self.assertEqual(os.path.basename(source), repo_git.checkout_name("claude-connector"))
        self.assertEqual(os.path.basename(target), repo_git.WORKSPACE)

    def test_enrollment_and_exact_arguments_are_required(self):
        from stynpilot.broker.executor import ExecutionDenied
        with self.assertRaisesRegex(ExecutionDenied, "lab_request_invalid"):
            self.executor._lab_call("lab_promote", dict(self.args, source="stynpilot-dev-" + "f" * 32))
        self.executor.lab.enrollment.return_value = {"enrolled": False}
        with self.assertRaisesRegex(ExecutionDenied, "lab_enrollment_required"):
            self.executor._lab_call("lab_promote", dict(self.args))
        self.executor.jobs.promote.assert_not_called()

    def test_jobrunner_refuses_any_other_pair_of_workspaces(self):
        from stynpilot.broker.jobs import JobError, JobRunner
        runner = JobRunner.__new__(JobRunner)
        for source, target in (("stynpilot", "stynpilot"), ("stynpilot-dev-" + "a" * 32, "deckplay-hq"),
                               ("app", "stynpilot")):
            with self.subTest(source=source, target=target):
                with self.assertRaisesRegex(JobError, "git_promote_workspace_invalid"):
                    JobRunner.promote.__wrapped__(runner, "/p/" + source, "/p/" + target, "work/a", "c" * 40,
                                                  "b" * 40, "work/a", ZERO)


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class PromoteToolTests(unittest.TestCase):
    if create_server is not None:
        call, d, authorize, make_server = (fixtures.RunnerToolTests.call, fixtures.RunnerToolTests.d,
                                           fixtures.RunnerToolTests.authorize, fixtures.RunnerToolTests.make_server)
    COMMIT = "c" * 40

    def setUp(self):
        fixtures.RunnerToolTests.setUp(self)
        self.board = Board(self.tmp / "state" / "task-board.sqlite3")
        self.board.enroll_assistant("claude-connector", "claude", "claude", ["stynpilot"], can_assign=True)
        self.board.enroll_assistant("chatgpt-connector", "chatgpt", "chatgpt", ["stynpilot"], can_assign=True)
        work = finished_work(self.board)
        review = self.board.create("claude-connector", "stynpilot", "Review", assignee="chatgpt-connector",
                                   kind="review", parent_task_id=work, ref="commit:" + self.COMMIT)
        lease = self.board.claim("chatgpt-connector")
        self.board.finish("chatgpt-connector", review["task_id"], lease["lease_id"], "done",
                          "PASS on %s" % self.COMMIT, verdict="approve")
        self.review_id = review["task_id"]
        original = self.broker.runner

        def runner(call, args=None):
            if call == "lab_promote":
                self.broker.calls.append((call, dict(args)))
                return {"job_id": "a" * 32, "branch": args["branch"], "commit": args["commit"]}
            return original(call, args)
        self.broker.runner = runner
        self.server = self.make_server(task_board=self.board)

    def promote(self, token="claude", **override):
        args = dict(repository="bam5693/stynpilot", source_branch="work/dev55", commit=self.COMMIT, basis="b" * 40,
                    branch="work/dev55", expected=ZERO, review_task_id=self.review_id)
        args.update(override)
        return self.call("workspace_promote_stynpilot", self.d(**args), token)

    def test_a_receipted_promotion_reaches_the_installer_with_the_callers_identity(self):
        result = self.promote()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["result"]["review"]["reviewer"], "chatgpt")
        (call, args), = [c for c in self.broker.calls if c[0] == "lab_promote"]
        self.assertEqual((args["client"], args["commit"], args["branch"]), ("claude-connector", self.COMMIT, "work/dev55"))

    def test_without_a_valid_receipt_nothing_is_asked_of_the_installer(self):
        for override, code in (({"commit": "d" * 40}, "review_is_for_another_commit"),
                               ({"review_task_id": "0" * 16}, "review_receipt_not_found")):
            with self.subTest(code=code):
                result = self.promote(**override)
                self.assertFalse(result["ok"])
                self.assertIn(code, repr(result))
        self.assertFalse(self.promote(token="chatgpt")["ok"])          # the reviewer cannot promote its own receipt
        self.assertFalse(self.promote(token="readonly")["ok"])         # read-only credentials cannot write
        self.assertEqual([c for c in self.broker.calls if c[0] == "lab_promote"], [])


if __name__ == "__main__":
    unittest.main()
