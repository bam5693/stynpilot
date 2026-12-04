'''Dev67: the runner and the lab share one reservation ledger per installer state directory.'''
import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import resource_plan
from stynpilot.broker.jobs import JobError, JobRunner, LocalBackend

FACTS = {'cpus': 24, 'memory_total_mb': 31800, 'memory_available_mb': 28900, 'root_free_mb': 800000}


class SharedLedgerTests(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        os.chmod(root, 0o700)
        self.runner = JobRunner(root / 'state', owner_uid=os.geteuid(), home=str(root), backend=LocalBackend())
        self.addCleanup(self.runner._db.close)
        self.runner._pressure_admission = True                        # as with the confined systemd backend
        self.ledger = resource_plan.ledger_for(Path(self.runner.dir) / 'runtime-policy.json')
        self.ledger.measure = lambda: dict(FACTS)

    def test_runner_jobs_and_a_lab_guest_are_counted_together(self):
        self.assertIs(self.ledger, resource_plan.ledger_for(Path(self.runner.dir) / 'runtime-policy.json'))
        self.runner._reserve('a' * 32, {'memory_mb': 2048, 'cpu_quota': 400}, True)
        held = self.ledger.view()['reservations']
        self.assertEqual([(r['family'], r['cpus'], r['memory_mb']) for r in held], [('runner', 4, 2048)])
        self.ledger.reserve('lab', 'guest', cpus=8, memory_mb=24000)          # a big guest takes most of it
        with self.assertRaises(JobError) as caught:
            self.runner._reserve('b' * 32, {'memory_mb': 4096, 'cpu_quota': 200}, True)
        self.assertEqual(caught.exception.args[0], 'host_memory_budget_full')
        self.runner._release('a' * 32)
        self.ledger.release('lab', 'guest')
        self.assertEqual(self.ledger.view()['reservations'], [])

    def test_unenrolled_or_unconfined_jobs_are_not_reserved(self):
        self.runner._reserve('c' * 32, {'memory_mb': 2048}, False)
        self.runner._pressure_admission = False
        self.runner._reserve('d' * 32, {'memory_mb': 2048}, True)
        self.assertEqual(self.ledger.view()['reservations'], [])


if __name__ == '__main__':
    unittest.main()
