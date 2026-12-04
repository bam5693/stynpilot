"""Dev68: activity-aware workspace leases. Active holders stay protected; idle or interrupted holders stop blocking."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from test_dev67_workspace_pool import A, B, WorkspacePoolTests, insert  # noqa: E402

from stynpilot.broker.jobs import JobError  # noqa: E402


class WorkspaceIdleTests(WorkspacePoolTests):
    def claim_shared(self):
        self.runner.pool_claim(A, self.a_name)                    # A pools its own checkout
        return self.path[self.a_name]

    def test_idle_holder_can_be_taken_over_promptly_and_is_fenced(self):
        path = self.claim_shared()
        self.runner.pool_checkpoint(A, self.a_name, "a" * 40, ["src/unfinished.py"])
        self.now[0] += 299
        with self.assertRaises(JobError) as caught:
            self.runner.pool_claim(B, self.a_name)
        self.assertEqual(caught.exception.args[0], "workspace_occupied")
        self.now[0] += 2                                          # 301 s idle, lease (1800 s) still valid
        got = self.runner.pool_claim(B, self.a_name)
        self.assertEqual(got["previous_holder"], A)
        self.assertEqual(got["checkpoint"]["dirty"], ["src/unfinished.py"])   # uncommitted work is handed over
        self.assertTrue(self.runner.workspace_allowed(path, B))
        self.assertFalse(self.runner.workspace_allowed(path, A))   # the interrupted holder is fenced

    def test_use_of_the_workspace_is_activity_and_renews_the_lease(self):
        path = self.claim_shared()
        self.now[0] += 250
        self.assertTrue(self.runner.workspace_allowed(path, A))    # a read/write/job request by the holder
        self.now[0] += 250
        with self.assertRaises(JobError):
            self.runner.pool_claim(B, self.a_name)
        self.now[0] += 1700                                        # active holder keeps it past the first lease
        self.assertTrue(self.runner.workspace_allowed(path, A))
        self.now[0] += 100
        with self.assertRaises(JobError):
            self.runner.pool_claim(B, self.a_name)

    def test_a_running_job_is_never_idle(self):
        path = self.claim_shared()
        insert(self.runner._db, "jobs", id=os.urandom(16).hex(), workspace=path, state="running",
               created=int(self.now[0]))
        self.now[0] += 1000
        with self.assertRaises(JobError) as caught:
            self.runner.pool_claim(B, self.a_name)
        self.assertEqual(caught.exception.args[0], "workspace_occupied")
        status = {w["workspace"]: w for w in self.runner.pool_status(B)["workspaces"]}
        self.assertEqual(status[self.a_name]["state"], "occupied")

    def test_a_finished_job_counts_as_recent_activity(self):
        path = self.claim_shared()
        self.now[0] += 280
        insert(self.runner._db, "jobs", id=os.urandom(16).hex(), workspace=path, state="done",
               created=int(self.now[0]) - 10, ended=int(self.now[0]), quiesced=1)
        self.runner.backend.stopped = lambda *_: True
        self.now[0] += 100
        with self.assertRaises(JobError):
            self.runner.pool_claim(B, self.a_name)
        self.now[0] += 250
        self.assertEqual(self.runner.pool_claim(B, self.a_name)["previous_holder"], A)

    def test_idle_timeout_is_live_policy_and_status_says_so(self):
        self.claim_shared()
        self.runner._policy_value = lambda key, fallback: 60 if key == "workspace.idle_seconds" else fallback
        self.now[0] += 61
        status = {w["workspace"]: w for w in self.runner.pool_status(B)["workspaces"]}
        self.assertEqual(status[self.a_name]["state"], "idle_takeover_allowed")
        self.assertEqual(self.runner.pool_status(B)["idle_seconds"], 60)
        self.runner._policy_value = lambda key, fallback: 5 if key == "workspace.idle_seconds" else fallback
        self.assertEqual(self.runner._pool_idle_seconds(), 300)          # outside hard bounds: safe default

    def interleave(self, during):
        """Make the NEXT pool read return its snapshot, then run ``during`` before the reader continues (a delayed
        writer working from a stale read)."""
        original = self.runner._pool_read

        def stale():
            snapshot = original()
            self.runner._pool_read = original
            during()
            return snapshot
        self.runner._pool_read = stale

    def test_delayed_touch_cannot_resurrect_a_holder_after_takeover(self):
        path = self.claim_shared()
        self.now[0] += 400                                         # A idle: B may take over
        self.interleave(lambda: self.runner.pool_claim(B, self.a_name))
        self.runner._pool_touch(path, A)                           # A's request read BEFORE B's takeover
        self.assertEqual(self.runner.pool_holder(path), B)
        self.assertFalse(self.runner.workspace_allowed(path, A))   # the stale client cannot write or run
        self.assertTrue(self.runner.workspace_allowed(path, B))

    def test_delayed_touch_cannot_undo_a_release_or_lose_a_checkpoint(self):
        path = self.claim_shared()
        self.now[0] += 60
        self.interleave(lambda: self.runner.pool_checkpoint(A, self.a_name, "b" * 40, ["x.py"]))
        self.runner._pool_touch(path, A)
        self.assertEqual(self.runner._pool_read()[self.a_name]["checkpoint"]["head"], "b" * 40)
        self.now[0] += 60
        self.interleave(lambda: self.runner.pool_release(A, self.a_name))
        self.runner._pool_touch(path, A)
        self.assertEqual(self.runner.pool_holder(path), "")       # stays vacant

    def test_a_claim_judged_on_a_stale_record_is_refused(self):
        path = self.claim_shared()
        self.now[0] += 400
        self.interleave(lambda: self.runner._pool_cas(
            self.a_name, self.runner._pool_read()[self.a_name],
            dict(self.runner._pool_read()[self.a_name], active=self.now[0])))   # A became active meanwhile
        with self.assertRaises(JobError) as caught:
            self.runner.pool_claim(B, self.a_name)
        self.assertEqual(caught.exception.args[0], "workspace_occupied")
        self.assertEqual(self.runner.pool_holder(path), A)

    def test_release_never_rewrites_another_workspace(self):
        self.runner.pool_claim(A, self.a_name)
        self.runner.pool_claim(B, self.b_name)
        self.now[0] += 60
        self.interleave(lambda: self.runner._pool_touch(self.path[self.b_name], B))
        self.runner.pool_release(A, self.a_name)
        self.assertEqual(self.runner._pool_read()[self.b_name]["active"], self.now[0])

    def test_pooled_shared_checkout_is_review_readable_only(self):
        shared = self.path["stynpilot"]
        self.assertFalse(self.runner.pool_review_project(shared))    # never pooled: unchanged rules
        self.runner.pool_claim(A, "stynpilot")
        self.assertTrue(self.runner.pool_review_project(shared))
        self.assertFalse(self.runner.workspace_allowed(shared, B))    # reading is not writing
        self.assertFalse(self.runner.pool_review_project(self.path[self.a_name]))

    def test_separate_workspaces_are_independent(self):
        self.runner.pool_claim(A, self.a_name)
        self.runner.pool_claim(B, self.b_name)
        self.now[0] += 10
        self.assertTrue(self.runner.workspace_allowed(self.path[self.a_name], A))
        self.assertTrue(self.runner.workspace_allowed(self.path[self.b_name], B))
        self.assertFalse(self.runner.workspace_allowed(self.path[self.b_name], A))


if __name__ == "__main__":
    unittest.main()
