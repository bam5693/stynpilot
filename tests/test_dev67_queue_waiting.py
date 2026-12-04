'''Dev67: a full shared budget makes queued work wait (retry), never a held/unknown outcome.'''
import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import job_queue


class Busy(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class QueueWaitsForBudgetTests(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        os.chmod(root, 0o700)
        (root / 'projects' / 'demo').mkdir(parents=True)
        self.queue = job_queue.Queue(root / 'queue.db', clock=lambda: 1000.0)
        self.addCleanup(self.queue.close)
        self.row = self.queue.submit('claude', 'dev1', 'demo', 'pytest', ['-q'], projects=root / 'projects')

    def test_budget_full_is_retryable(self):
        for code in ('host_memory_budget_full', 'host_cpu_budget_full'):
            self.assertIn(code, job_queue.RETRY)
            def dispatch(_):
                raise Busy(code)
            view = self.queue.attempt('claude', 'dev1', self.row['id'], authorize=lambda _: None, dispatch=dispatch)
            self.assertEqual((view['state'], view['reason']), ('queued', code))

    def test_unreadable_host_is_not_silently_retried(self):
        self.assertNotIn('host_resources_unreadable', job_queue.RETRY)


if __name__ == '__main__':
    unittest.main()
