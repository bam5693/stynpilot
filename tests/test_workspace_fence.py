"""The owner/installer fence is kernel-held and fails closed."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from stynpilot import inference_fence, workspace_fence
from stynpilot.broker.jobs import JobRunner, JobError, _fenced
from stynpilot.managed_activity import ActivityError


class FenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name) / "fence"
        self.uid, self.gid = os.geteuid(), os.getegid()
        inference_fence._provision(self.folder, self.gid, self.uid, allow_create=True)

    def hold(self):
        return workspace_fence._hold(self.folder, self.gid, self.uid)

    def test_admission_and_edit_cannot_overlap(self):
        with self.hold():
            with self.assertRaisesRegex(ActivityError, "workspace_edit_or_admission_busy"):
                with self.hold():
                    self.fail("overlapping fence")
        with self.hold():
            pass

    def test_released_on_exception(self):
        with self.assertRaisesRegex(RuntimeError, "failed edit"):
            with self.hold():
                raise RuntimeError("failed edit")
        with self.hold():
            pass

    def test_missing_or_altered_lock_refused(self):
        (self.folder / inference_fence.NAME).unlink()
        with self.assertRaisesRegex(ActivityError, "workspace_edit_fence_unavailable"):
            with self.hold():
                self.fail("missing fence")

    def test_broker_operation_is_not_called_when_edit_holds_lock(self):
        jr = JobRunner.__new__(JobRunner)
        jr.edit_fence = self.hold
        mutate = Mock(return_value="done")
        guarded = _fenced(mutate)
        with self.hold():
            with self.assertRaisesRegex(JobError, "workspace_edit_or_admission_busy"):
                guarded(jr)
        mutate.assert_not_called()
        self.assertEqual(guarded(jr), "done")
