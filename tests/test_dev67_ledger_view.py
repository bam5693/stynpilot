"""Dev67: policy.ledger shows the one runner/lab reservation book (read only, fenced like the other policy reads)."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from stynpilot import resource_plan
from stynpilot.broker import executor, power

FACTS = {"cpus": 8, "memory_total_mb": 32000, "root_free_mb": 100000}


def _policy_call():
    return next(c for c in vars(executor).values() if isinstance(c, type) and "_policy_call" in vars(c))._policy_call


class LedgerViewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.stub = SimpleNamespace(dir=Path(self.tmp.name))

    def test_registered_as_read_only_call(self):
        self.assertEqual(executor.POLICY_CALLS["policy_ledger"], ("client",))
        self.assertIn("policy_ledger", power.FENCED_CALLS)

    def test_view_shows_the_same_book_the_runner_and_lab_use(self):
        book = resource_plan.ledger_for(Path(self.tmp.name) / "runtime-policy.json")
        book.reserve("runner", "job-1", cpus=2, memory_mb=2048, f=FACTS)
        book.reserve("lab", "lab-1", cpus=2, memory_mb=4096, f=FACTS)
        view = _policy_call()(self.stub, "policy_ledger", {"client": "assistant"})
        self.assertEqual(view["by_family"]["runner"], 1)
        self.assertEqual(view["by_family"]["lab"], 1)
        self.assertEqual(sorted(r["id"] for r in view["reservations"]), ["job-1", "lab-1"])
        self.assertIn("budget", view)

    def test_bad_arguments_refused(self):
        for args in ({}, {"client": "assistant", "extra": 1}, {"client": "bad client!"}):
            with self.assertRaises(executor.ExecutionDenied) as caught:
                _policy_call()(self.stub, "policy_ledger", args)
            self.assertEqual(caught.exception.code, "policy_request_invalid")


if __name__ == "__main__":
    unittest.main()
