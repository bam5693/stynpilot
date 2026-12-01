"""The same checkout may have at most one admitted job, even if read-only."""
import sqlite3
import unittest
from unittest.mock import Mock
from stynpilot.broker.jobs import JobRunner, JobError


class WorkspaceExclusionTests(unittest.TestCase):
    def setUp(self):
        self.jr = JobRunner.__new__(JobRunner)
        self.jr._db = sqlite3.connect(":memory:")
        self.addCleanup(self.jr._db.close)
        self.jr._db.row_factory = sqlite3.Row
        self.jr._db.execute("create table jobs(id text, workspace text, recipe text, quiesced int)")
        self.jr._confirmed = set()
        self.jr.stopped = Mock(return_value=False)
        self.jr._db.execute("insert into jobs values ('a','/project/one','pytest',null)")

    def test_running_job_blocks_every_recipe_on_its_checkout(self):
        for label, limits in (("pytest", {"writes": True}), ("git-status", {"writes": False}),
                              ("git-show-base", {"writes": False})):
            with self.subTest(label=label), self.assertRaisesRegex(JobError, "workspace_busy_with_job"):
                self.jr._exclusion("/project/one", label, limits)

    def test_other_workspaces_are_independent(self):
        self.jr._exclusion("/project/two", "pytest", {"writes": True})
        self.jr.stopped.assert_not_called()

    def test_only_proven_stop_releases_checkout(self):
        with self.assertRaisesRegex(JobError, "workspace_busy_with_job"):
            self.jr._exclusion("/project/one", "pytest", {"writes": True})
        self.jr.stopped.return_value = True
        self.jr._exclusion("/project/one", "pytest", {"writes": True})

    def test_delegated_coding_refusal_is_preserved(self):
        with self.assertRaisesRegex(JobError, "workspace_busy_for_delegated_coding"):
            self.jr._exclusion("/project/one", "opencode-run", {"writes": True})
        self.jr._db.execute("update jobs set recipe='opencode-run'")
        with self.assertRaisesRegex(JobError, "workspace_busy_with_delegated_coding"):
            self.jr._exclusion("/project/one", "git-status", {"writes": False})
