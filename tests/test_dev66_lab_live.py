'''Dev66 review: live lab telemetry for the caller's own running job, and a capacity preview that matches admission.'''
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_dev_lab_broker as base
from stynpilot.broker import jobs as jobs_mod, lab
from stynpilot.broker.jobs import JobRunner, LocalBackend


class Live:
    def report(self):
        return {'schema': 2, 'job': {'samples': 7}, 'coverage_complete': False}


class LiveLabTelemetryTests(unittest.TestCase):
    setUp = base.LabBrokerTests.setUp
    call = base.LabBrokerTests.call
    start = base.LabBrokerTests.start

    def test_running_job_shows_bounded_live_telemetry_only_to_its_owner(self):
        self.jobs.enroll('assistant')
        job = self.start()['result']['id']
        self.assertIsNone(self.call('lab_job_status', job=job)['result']['performance_live'])
        lab._write(self.jobs._folder(job) / 'performance-checkpoint.json',
                   {'schema': 2, 'job': {'samples': 3}, 'coverage_complete': False})
        seen = self.call('lab_job_status', job=job)['result']['performance_live']
        self.assertEqual((seen['source'], seen['live'], seen['job']['samples']), ('last_checkpoint', False, 3))
        self.jobs._performance[job] = Live()
        seen = self.call('lab_job_status', job=job)['result']['performance_live']
        self.assertEqual((seen['source'], seen['live'], seen['job']['samples']), ('sampler', True, 7))
        self.assertEqual(self.call('lab_job_status', 'other', job=job)['error'], 'lab_unknown_job')

    def test_finished_job_has_no_live_section(self):
        self.jobs.enroll('assistant')
        job = self.start()['result']['id']
        self.backend.idle.return_value = True
        self.assertEqual(self.call('lab_cancel', job=job)['result']['state'], 'cancelled')
        self.assertNotIn('performance_live', self.call('lab_job_status', job=job)['result'])


class CapacityPreviewTests(unittest.TestCase):
    def test_preview_reports_the_pressure_refusal_a_two_slot_start_would_get(self):
        root = Path(tempfile.mkdtemp())
        runner = JobRunner(root / 'state', owner_uid=os.geteuid(), home=str(root), backend=LocalBackend())
        self.addCleanup(runner._db.close)
        self.assertFalse(runner._resource_admission)
        facts = {'available_bytes': 8 << 30, 'cpus': 8, 'load1': 0.1, 'memory_pressure_avg10': 55.0,
                 'io_pressure_avg10': 0.0}
        with patch.object(jobs_mod.resource_gate, 'snapshot', return_value=facts):
            runner._pressure_admission = False
            self.assertIsNone(runner.capacity_status()['next_standard_job_blocker'])
            runner._pressure_admission = True
            status = runner.capacity_status()
        self.assertEqual(status['next_standard_job_blocker'], 'host_memory_pressure')
        self.assertTrue(status['blocked_start_is_refused_not_queued'])


if __name__ == '__main__':
    unittest.main()
