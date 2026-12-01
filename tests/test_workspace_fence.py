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


class Dev51NamespaceTests(unittest.TestCase):
    """Dev51: inside the owner's user namespace root-owned files look owned by `nobody`. The owner must check the
    root-reported inodes instead of the uid; without them it fails closed, with a wrong or replaced lock it refuses."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name) / "fence"
        self.uid, self.gid = os.geteuid(), os.getegid()
        inference_fence._provision(self.folder, self.gid, self.uid, allow_create=True)
        self.seen_as = self.uid + 54321            # what the owner's namespace shows instead of the real owner

    def test_uid_check_alone_fails_as_on_the_live_system(self):
        with self.assertRaisesRegex(ActivityError, "workspace_edit_fence_untrusted"):
            with workspace_fence._hold(self.folder, self.gid, self.seen_as):
                self.fail("must not hold")

    def test_root_reported_identity_lets_the_owner_hold_and_still_excludes_admission(self):
        identity = inference_fence._attest(self.folder, self.gid, self.uid)
        with workspace_fence._hold(self.folder, self.gid, self.seen_as, identity):
            with self.assertRaisesRegex(ActivityError, "workspace_edit_or_admission_busy"):
                with workspace_fence._hold(self.folder, self.gid, self.uid):        # the root/admission side
                    self.fail("overlap")
        with workspace_fence._hold(self.folder, self.gid, self.uid):
            pass

    def test_a_replaced_lock_or_wrong_identity_is_refused(self):
        identity = inference_fence._attest(self.folder, self.gid, self.uid)
        lock = self.folder / inference_fence.NAME
        lock.rename(self.folder / "kept-so-the-inode-number-is-not-reused")
        lock.touch(mode=0o640)
        os.chmod(lock, 0o640)
        with self.assertRaisesRegex(ActivityError, "workspace_edit_fence_untrusted"):
            with workspace_fence._hold(self.folder, self.gid, self.seen_as, identity):
                self.fail("replaced lock accepted")

    def test_owner_requires_a_well_formed_identity(self):
        if os.geteuid() == 0:
            with self.assertRaisesRegex(ActivityError, "workspace_fence_untrusted"):
                workspace_fence.owner({"directory": [1, 2], "worker_lock": [1, 3]})
            return
        for bad in (None, {}, {"directory": [1, 2]}, {"directory": [1, 2], "worker_lock": [0, 3]},
                    {"directory": [1, 2], "worker_lock": ["1", 3]}):
            with self.assertRaisesRegex(ActivityError, "workspace_edit_fence_untrusted"):
                workspace_fence.owner(bad)
