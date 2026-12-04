'''Dev67: bookings follow real workloads: freed when a job is proven stopped, adopted when found running.'''
import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import resource_plan
from stynpilot.broker.jobs import JobRunner, LocalBackend

FACTS = {'cpus': 24, 'memory_total_mb': 31800, 'root_free_mb': 800000}


class LedgerRecoveryTests(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        os.chmod(root, 0o700)
        self.runner = JobRunner(root / 'state', owner_uid=os.geteuid(), home=str(root), backend=LocalBackend())
        self.addCleanup(self.runner._db.close)
        self.runner._pressure_admission = True
        self.ledger = resource_plan.ledger_for(Path(self.runner.dir) / 'runtime-policy.json')
        self.ledger.measure = lambda: dict(FACTS)

    def test_proven_stopped_job_frees_its_booking(self):
        job = 'e' * 32
        self.runner._reserve(job, {'memory_mb': 4096, 'cpu_quota': 200}, True)
        self.assertTrue(self.ledger.holds('runner', job))
        self.runner.backend.stopped = lambda *_: False          # crashed client, unit not yet proven stopped
        self.assertFalse(self.runner.stopped(job))
        self.assertTrue(self.ledger.holds('runner', job))      # doubt keeps the booking
        self.runner.backend.stopped = lambda *_: True
        self.assertTrue(self.runner.stopped(job))
        self.assertFalse(self.ledger.holds('runner', job))

    def test_adopted_workload_counts_without_budget_check_and_blocks_new_work(self):
        self.ledger.adopt('lab', 'survivor', cpus=8, memory_mb=29000)    # found running after a restart
        self.ledger.adopt('lab', 'survivor', cpus=8, memory_mb=29000)    # idempotent
        self.assertEqual(self.ledger.view()['by_family']['lab'], 1)
        with self.assertRaises(resource_plan.LedgerError) as caught:
            self.ledger.reserve('runner', 'new', cpus=2, memory_mb=2048)
        self.assertEqual(caught.exception.code, 'host_memory_budget_full')
        self.assertTrue(self.ledger.release('lab', 'survivor'))
        self.ledger.reserve('runner', 'new', cpus=2, memory_mb=2048)
        self.ledger.release('runner', 'new')

    def test_adopt_validates_shape(self):
        for bad in (dict(cpus=0, memory_mb=1), dict(cpus=1, memory_mb='9')):
            with self.assertRaises(resource_plan.LedgerError):
                self.ledger.adopt('lab', 'x', **bad)
        with self.assertRaises(resource_plan.LedgerError):
            self.ledger.adopt('nope', 'x', cpus=1, memory_mb=1)
        with self.assertRaises(resource_plan.LedgerError):
            self.ledger.adopt('lab', 'x', cpus=1, memory_mb=1, disk_mb=-1)

    def test_adopted_disk_counts_against_new_disk_bookings(self):
        facts = {'cpus': 24, 'memory_total_mb': 31800, 'root_free_mb': 30000}
        self.ledger.adopt('lab', 'survivor', cpus=2, memory_mb=4096, disk_mb=22528)
        with self.assertRaises(resource_plan.LedgerError) as caught:      # 30000 - 6144 floor - 22528 < 2048
            self.ledger.reserve('lab', 'new', cpus=2, memory_mb=2048, disk_mb=2048, f=facts)
        self.assertEqual(caught.exception.code, 'host_disk_budget_full')
        self.ledger.release('lab', 'survivor')


if __name__ == '__main__':
    unittest.main()
