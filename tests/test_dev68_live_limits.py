"""Dev68 SMOKE: board backlog cap, board lease and job-queue limits follow runtime policy live (no reinstall)."""
import tempfile
import unittest
from pathlib import Path

from stynpilot import board as board_mod, job_queue, resource_plan, runtime_policy
from stynpilot.board import Board, Denied
from stynpilot.server.clients import KINDS
from stynpilot.service import live_policy

KIND = next(k for k in sorted(KINDS) if k != getattr(board_mod, "LOCAL_KIND", None))


class BoardLiveLimitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.now = [1000.0]
        self.board = Board(Path(temp.name) / "board.sqlite3", clock=lambda: self.now[0])
        self.board.enroll_assistant("assistant-a", "alpha", KIND, ["stynpilot"], max_open=2, rate_per_minute=120)

    def make(self, n):
        return self.board.create("assistant-a", "stynpilot", "task number %d" % n)

    def test_compiled_cap_without_policy(self):
        self.make(1)
        self.make(2)
        with self.assertRaises(Denied) as caught:
            self.make(3)
        self.assertEqual(caught.exception.code, "too_many_open_tasks")

    def test_policy_raises_the_backlog_cap_live_and_never_below_the_enrolled_floor(self):
        self.make(1)
        self.make(2)
        self.board.open_cap = lambda: 4
        self.make(3)
        self.make(4)
        with self.assertRaises(Denied):
            self.make(5)
        for bad in (lambda: 0, lambda: "9", lambda: 10 ** 6, lambda: 1 / 0):
            self.board.open_cap = bad
            with self.assertRaises(Denied):
                self.make(6)
        self.board.open_cap = lambda: 1                    # lower than the enrolled 2: the floor still applies
        self.assertEqual(self.board._cap({"max_open": 2}), 2)

    def test_lease_length_follows_policy(self):
        self.make(1)
        self.board.lease_policy = lambda: 1800
        view = self.board.claim("assistant-a")
        self.assertEqual(view["lease_seconds"], 1800)
        self.board.lease_policy = lambda: 99999          # outside the hard bounds: compiled lease
        self.assertEqual(self.board._lease(), board_mod.LEASE_SECONDS)


class QueueLiveLimitTests(unittest.TestCase):
    def test_queue_limits_follow_policy_with_compiled_fallback(self):
        with tempfile.TemporaryDirectory() as temp:
            q = job_queue.Queue(Path(temp) / "q.sqlite3")
            self.assertEqual((q.max_pending(), q.max_per_client()), (job_queue.MAX_PENDING, job_queue.MAX_PER_CLIENT))
            q.pending_policy, q.per_client_policy = (lambda: 256), (lambda: 32)
            self.assertEqual((q.max_pending(), q.max_per_client()), (256, 32))
            q.pending_policy = lambda: -1
            self.assertEqual(q.max_pending(), job_queue.MAX_PENDING)


class LivePolicyReaderTests(unittest.TestCase):
    def test_reads_through_the_installer_caches_and_survives_failures(self):
        calls, t = [], [0.0]

        class Broker:
            value = 77

            def runner(self, call, args):
                calls.append((call, args))
                if self.value is None:
                    raise OSError("installer down")
                return {"result": {"settings": [{"key": "board.max_open_per_assistant", "effective": self.value}]}}
        broker = Broker()
        read = live_policy(broker, "board.max_open_per_assistant", "assistants", 50, ttl=30, clock=lambda: t[0])
        self.assertEqual(read(), 77)
        broker.value = 90
        self.assertEqual(read(), 77)                       # cached
        t[0] = 31
        self.assertEqual(read(), 90)
        broker.value = None
        t[0] = 62
        self.assertEqual(read(), 90)                       # failure keeps the last good value
        self.assertEqual(calls[0], ("policy_describe", {"client": "owner-service", "category": "assistants"}))

    def test_new_tunables_are_registered_with_safe_bounds(self):
        with tempfile.TemporaryDirectory() as temp:
            store = runtime_policy.PolicyStore(Path(temp) / "runtime-policy.json")
            self.assertEqual(store.effective("board.max_open_per_assistant"), 50)
            self.assertEqual(store.effective("queue.max_pending"), 32)
            self.assertEqual(store.effective("queue.max_per_client"), 8)
            self.assertEqual(store.effective("lab.guest_disk_gb"), 16)
        self.assertTrue(resource_plan)


if __name__ == "__main__":
    unittest.main()
