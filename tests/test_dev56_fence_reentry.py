"""Dev56.1: a fenced broker operation that starts a job (promote -> _start) must not refuse itself.

Live Dev56: workspace.pull-project (and Dev55 promotion) failed with workspace_edit_or_admission_busy because the
production edit fence is a non-blocking exclusive lock taken again on a new descriptor by the nested _start.
"""
import threading
import unittest
from contextlib import contextmanager

from stynpilot import managed_activity
from stynpilot.broker import jobs as jobs_module
from stynpilot.broker.jobs import JobError, _fenced


class Fence:
    """Non-reentrant, non-blocking exclusive lock: the production fence's behaviour."""

    def __init__(self):
        self.lock = threading.Lock()
        self.taken = 0

    @contextmanager
    def __call__(self):
        if not self.lock.acquire(blocking=False):
            raise managed_activity.ActivityError("workspace_edit_or_admission_busy")
        self.taken += 1
        try:
            yield
        finally:
            self.lock.release()


class Runner:
    def __init__(self, fence):
        self.edit_fence = fence

    @_fenced
    def outer(self):
        return self.inner()

    @_fenced
    def inner(self):
        return "started"


class FenceReentryTests(unittest.TestCase):
    def test_nested_fenced_call_runs_under_the_outer_fence(self):
        fence = Fence()
        runner = Runner(fence)
        self.assertEqual(runner.outer(), "started")
        self.assertEqual(fence.taken, 1)
        self.assertEqual(runner.inner(), "started")          # released afterwards, taken again normally
        self.assertEqual(fence.taken, 2)

    def test_another_holder_still_refuses(self):
        fence = Fence()
        runner = Runner(fence)
        fence.lock.acquire()                                  # an owner edit holds the fence
        try:
            with self.assertRaisesRegex(JobError, "workspace_edit_or_admission_busy"):
                runner.outer()
        finally:
            fence.lock.release()

    def test_another_thread_is_not_let_in(self):
        fence = Fence()
        runner = Runner(fence)
        seen = []
        inside = threading.Event()
        release = threading.Event()

        class Slow(Runner):
            @_fenced
            def outer(self):
                inside.set()
                release.wait(5)
                return "done"
        slow = Slow(fence)
        worker = threading.Thread(target=lambda: seen.append(slow.outer()))
        worker.start()
        inside.wait(5)
        try:
            with self.assertRaisesRegex(JobError, "workspace_edit_or_admission_busy"):
                slow.inner()                                  # same runner, different thread: excluded
        finally:
            release.set()
            worker.join(5)
        self.assertEqual(seen, ["done"])

    def test_the_fence_is_released_after_an_error(self):
        fence = Fence()

        class Failing(Runner):
            @_fenced
            def inner(self):
                raise JobError("git_promote_target_changed")
        runner = Failing(fence)
        with self.assertRaisesRegex(JobError, "git_promote_target_changed"):
            runner.outer()
        self.assertFalse(jobs_module._FENCE_HELD.runners)
        self.assertEqual(runner.outer.__wrapped__.__name__, "outer")
        with self.assertRaisesRegex(JobError, "git_promote_target_changed"):
            runner.outer()                                    # fence free again


if __name__ == "__main__":
    unittest.main()
