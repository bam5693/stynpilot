import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock
from stynpilot.job_queue import Queue, QueueError, TTL, MAX_PER_CLIENT


class QueueTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.now = 1000
        self.q = Queue(self.root / "queue.sqlite", clock=lambda: self.now)
        self.addCleanup(lambda: self.q.close())

    def submit(self, recipe="pytest", args=None):
        return self.q.submit("client-a", "device-a", "project", recipe,
                             ["tests", "-q"] if args is None else args, projects=self.root)["id"]

    def attempt(self, ident, authorize=None, dispatch=None):
        return self.q.attempt("client-a", "device-a", ident,
                              authorize=authorize or Mock(),
                              dispatch=dispatch or Mock(return_value={"job_id": "a"*32}))

    def test_busy_retry_then_success_never_duplicates(self):
        ident = self.submit()
        dispatch = Mock(side_effect=[QueueError("too_many_jobs_running"), {"job_id": "a"*32}])
        authorize = Mock()
        first = self.attempt(ident, authorize, dispatch)
        self.assertEqual(first["state"], "queued")
        self.assertEqual(first["reason"], "too_many_jobs_running")
        self.assertEqual(self.attempt(ident, authorize, dispatch)["state"], "submitted")
        self.assertEqual(self.attempt(ident, authorize, dispatch)["job_id"], "a"*32)
        self.assertEqual(dispatch.call_count, 2)
        self.assertEqual(authorize.call_count, 2)

    def test_revocation_and_expiry_never_dispatch(self):
        ident = self.submit()
        start = Mock()
        self.assertEqual(self.attempt(ident, Mock(side_effect=PermissionError()), start)["state"], "refused")
        other = self.submit()
        self.now += TTL
        self.assertEqual(self.attempt(other, dispatch=start)["state"], "expired")
        start.assert_not_called()

    def test_only_own_queue_is_visible_or_cancellable(self):
        ident = self.submit()
        for client, device in (("client-b", "device-a"), ("client-a", "device-b")):
            for method in (self.q.status, self.q.cancel):
                with self.assertRaisesRegex(QueueError, "queue_job_not_found"):
                    method(client, device, ident)
        self.assertEqual(self.q.cancel("client-a", "device-a", ident)["state"], "cancelled")
        start = Mock()
        self.attempt(ident, dispatch=start)
        start.assert_not_called()

    def test_unknown_dispatch_is_not_retried_even_after_restart(self):
        ident = self.submit()
        start = Mock(side_effect=TimeoutError())
        self.assertEqual(self.attempt(ident, dispatch=start)["reason"], "dispatch_outcome_unknown")
        self.q.close()
        self.q = Queue(self.root / "queue.sqlite", clock=lambda: self.now)
        self.assertEqual(self.attempt(ident, dispatch=start)["state"], "held")
        self.assertEqual(start.call_count, 1)
        self.assertEqual(self.q.cancel("client-a", "device-a", ident)["state"], "held")

    def test_restart_requires_fresh_authorization(self):
        ident = self.submit()
        self.q.close()
        self.q = Queue(self.root / "queue.sqlite", clock=lambda: self.now)
        self.assertEqual(self.q.status("client-a", "device-a", ident)["reason"], "fresh_authorization_required")
        authorize = Mock()
        self.assertEqual(self.attempt(ident, authorize)["state"], "submitted")
        authorize.assert_called_once()

    def test_concurrent_dispatch_claim_is_exclusive(self):
        ident = self.submit()
        entered, release = threading.Event(), threading.Event()
        def start(row):
            entered.set()
            if not release.wait(5):
                raise TimeoutError()
            return {"job_id": "b"*32}
        dispatch = Mock(side_effect=start)
        thread = threading.Thread(target=lambda: self.attempt(ident, dispatch=dispatch))
        thread.start()
        try:
            self.assertTrue(entered.wait(3))
            self.assertEqual(self.attempt(ident, dispatch=dispatch)["state"], "dispatching")
            self.assertEqual(self.q.cancel("client-a", "device-a", ident)["state"], "dispatching")
        finally:
            release.set()
            thread.join(5)
        self.assertEqual(dispatch.call_count, 1)
        self.assertEqual(self.q.status("client-a", "device-a", ident)["state"], "submitted")

    def test_dispatcher_automatically_retries_and_stops(self):
        from stynpilot.job_queue import Dispatcher
        ident = self.submit()
        authorize = Mock()
        start = Mock(side_effect=[QueueError("too_many_jobs_running"), {"job_id": "c"*32}])
        worker = Dispatcher(self.q)
        self.assertTrue(worker.register("client-a", "device-a", ident, authorize=authorize, dispatch=start))
        worker.tick()
        self.assertEqual(self.q.status("client-a", "device-a", ident)["state"], "queued")
        worker.tick()
        self.assertEqual(self.q.status("client-a", "device-a", ident)["job_id"], "c"*32)
        worker.tick()
        self.assertEqual(start.call_count, 2)
        self.assertTrue(worker.stop())

    def test_dispatcher_rechecks_revocation_and_expiry(self):
        from stynpilot.job_queue import Dispatcher
        worker = Dispatcher(self.q)
        start = Mock()
        ident = self.submit()
        worker.register("client-a", "device-a", ident, authorize=Mock(side_effect=PermissionError()), dispatch=start)
        worker.tick()
        self.assertEqual(self.q.status("client-a", "device-a", ident)["state"], "refused")
        ident = self.submit()
        worker.register("client-a", "device-a", ident, authorize=Mock(), dispatch=start)
        self.now += TTL
        worker.tick()
        self.assertEqual(self.q.status("client-a", "device-a", ident)["state"], "expired")
        start.assert_not_called()
        self.assertFalse(worker._pending)
        worker.stop()

    def test_dispatcher_restart_does_not_recover_session(self):
        from stynpilot.job_queue import Dispatcher
        ident = self.submit()
        start = Mock()
        worker = Dispatcher(self.q)
        worker.register("client-a", "device-a", ident, authorize=Mock(), dispatch=start)
        worker.stop()
        self.q.close()
        self.q = Queue(self.root / "queue.sqlite", clock=lambda: self.now)
        Dispatcher(self.q).tick()
        start.assert_not_called()
        self.assertEqual(self.q.status("client-a", "device-a", ident)["reason"], "fresh_authorization_required")

    def test_queue_storage_private_and_single_owner(self):
        import os
        import stat
        path = self.root / "queue.sqlite"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        ident = self.submit()
        with self.assertRaises(OSError):
            Queue(path)
        self.assertEqual(self.q.status("client-a", "device-a", ident)["state"], "queued")
        alias = self.root / "alias.sqlite"
        alias.symlink_to(path)
        with self.assertRaises(OSError):
            Queue(alias)
        exposed = self.root / "exposed"
        exposed.mkdir(mode=0o755)
        exposed.chmod(0o755)
        with self.assertRaises(OSError):
            Queue(exposed / "queue.sqlite")

    def test_expired_uncertainty_is_never_replayed(self):
        start = Mock(side_effect=TimeoutError())
        ident = self.submit()
        self.attempt(ident, dispatch=start)
        self.now += TTL
        self.assertEqual(self.attempt(ident, dispatch=start)["state"], "uncertain")
        self.assertEqual(self.q.cancel("client-a", "device-a", ident)["reason"], "dispatch_outcome_unknown")
        start.assert_called_once()
        self.assertEqual(self.q.db.execute("select args from queued_jobs where id=?", (ident,)).fetchone()[0], "[]")
        for _ in range(MAX_PER_CLIENT):
            self.submit()

    def test_bounds_and_recipe_policy(self):
        for recipe, args in (("opencode-run", ["task.txt"]), ("git-work-commit", []),
                             ("archive-extract", ["a.tar", "out"]), ("pytest", ["-c", "/etc/passwd"])):
            with self.subTest(recipe=recipe), self.assertRaises(QueueError):
                self.submit(recipe, args)
        for _ in range(MAX_PER_CLIENT):
            self.submit()
        with self.assertRaisesRegex(QueueError, "client_queue_full"):
            self.submit()
