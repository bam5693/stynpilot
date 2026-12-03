'''Dev66: whole-lifetime unit totals come from systemd's own trusted record, never from the workload.'''
import json
import unittest

from stynpilot import unit_accounting as ua
from stynpilot.job_performance import JobTelemetry

UNIT = 'stynpilot-job-' + 'a' * 32 + '.service'
BOOT = 'b' * 32
NL = chr(10)


def entry(**fields):
    base = {'UNIT': UNIT, '_PID': '1', '_UID': '0', '_BOOT_ID': BOOT}
    base.update(fields)
    return json.dumps(base)


STARTED = entry(MESSAGE_ID=ua.JOB_DONE_ID, JOB_TYPE='start', JOB_RESULT='done', __MONOTONIC_TIMESTAMP='1000000')
RESOURCES = entry(MESSAGE_ID=ua.RESOURCES_ID, CPU_USAGE_NSEC='2500000000', MEMORY_PEAK='104857600',
                  MEMORY_SWAP_PEAK='0', IO_METRIC_READ_BYTES='4096', IO_METRIC_WRITE_BYTES='8192',
                  __MONOTONIC_TIMESTAMP='4500000')


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class ParseTests(unittest.TestCase):
    def test_trusted_record_gives_complete_totals_and_unit_runtime(self):
        report = ua.parse(NL.join([STARTED, RESOURCES]), UNIT)
        self.assertEqual((report['cpu_usage_nsec'], report['memory_peak_bytes'], report['io_read_bytes'],
                          report['io_write_bytes'], report['unit_active_seconds']),
                         (2500000000, 104857600, 4096, 8192, 3.5))
        self.assertTrue(report['complete'] and report['io_complete'])

    def test_records_not_from_pid1_as_root_or_for_another_unit_are_ignored(self):
        forged = [entry(MESSAGE_ID=ua.RESOURCES_ID, CPU_USAGE_NSEC='1', MEMORY_PEAK='1', _PID='4242'),
                  entry(MESSAGE_ID=ua.RESOURCES_ID, CPU_USAGE_NSEC='1', MEMORY_PEAK='1', _UID='1000'),
                  entry(MESSAGE_ID=ua.RESOURCES_ID, CPU_USAGE_NSEC='1', MEMORY_PEAK='1',
                        UNIT='stynpilot-job-' + 'c' * 32 + '.service'), 'not json', '[]']
        self.assertIsNone(ua.parse(NL.join(forged), UNIT))

    def test_malformed_or_unknown_numbers_are_absent_and_not_complete(self):
        bad = entry(MESSAGE_ID=ua.RESOURCES_ID, CPU_USAGE_NSEC='-5', MEMORY_PEAK=str((1 << 64) - 1),
                    IO_METRIC_READ_BYTES='1e9')
        report = ua.parse(bad, UNIT)
        self.assertEqual((report['cpu_usage_nsec'], report['memory_peak_bytes'], report['io_read_bytes']),
                         (None, None, None))
        self.assertFalse(report['complete'] or report['io_complete'])
        self.assertIsNone(report['unit_active_seconds'])           # no start record: runtime unknown, not guessed

    def test_runtime_needs_the_same_boot(self):
        started = entry(MESSAGE_ID=ua.JOB_DONE_ID, JOB_TYPE='start', JOB_RESULT='done', _BOOT_ID='d' * 32,
                        __MONOTONIC_TIMESTAMP='1')
        self.assertIsNone(ua.parse(NL.join([started, RESOURCES]), UNIT)['unit_active_seconds'])


class ReadTests(unittest.TestCase):
    def test_read_queries_only_trusted_pid1_records_for_one_unit_and_polls_briefly(self):
        clock, calls = Clock(), []

        def run(argv, timeout):
            calls.append(argv)
            return '' if len(calls) < 3 else RESOURCES

        report = ua.read(UNIT, since=1_800_000_000, run=run, clock=clock, sleep=clock.sleep)
        self.assertTrue(report['complete'])
        self.assertEqual(len(calls), 3)
        self.assertIn('_PID=1', calls[0])
        self.assertIn('UNIT=' + UNIT, calls[0])
        self.assertEqual(calls[0][0], 'journalctl')

    def test_read_gives_up_in_bounded_time_and_never_raises(self):
        clock = Clock()

        def run(argv, timeout):
            raise OSError('journal unavailable')

        report = ua.read(UNIT, since=1_800_000_000, wait=1.0, run=run, clock=clock, sleep=clock.sleep)
        self.assertEqual((report['complete'], report['error']), (False, 'journal_read_failed'))
        self.assertLessEqual(clock.now, 101.3)
        self.assertEqual(ua.read('ssh.service', since=1)['error'], 'invalid_request')
        self.assertEqual(ua.read(UNIT, since=0)['error'], 'invalid_request')

    def test_the_whole_read_including_journal_calls_stays_within_the_budget(self):
        clock, timeouts = Clock(), []

        def run(argv, timeout):
            timeouts.append(timeout)
            clock.now += timeout                     # a hung journal uses its whole allowance, then times out
            raise ua.subprocess.TimeoutExpired(argv, timeout)

        report = ua.read(UNIT, since=1_800_000_000, wait=0.6, run=run, clock=clock, sleep=clock.sleep)
        self.assertEqual((report['complete'], report['error']), (False, 'journal_read_timeout'))
        self.assertLessEqual(clock.now - 100.0, 0.6 + ua.MIN_CALL + 1e-9)
        self.assertTrue(all(t <= 0.6 for t in timeouts))


class SilentSampler:
    populated, closed = False, True

    def sample(self):
        return {}


class TelemetryTests(unittest.TestCase):
    def test_short_job_with_no_samples_still_gets_complete_totals(self):
        telemetry = JobTelemetry('a' * 32, host=SilentSampler(), job=SilentSampler(), interval=0.01)
        telemetry.start()
        telemetry.finish()
        self.assertFalse(telemetry.report()['coverage_complete'])
        telemetry.attach_unit_accounting(ua.parse(NL.join([STARTED, RESOURCES]), UNIT))
        report = telemetry.report()
        self.assertTrue(report['coverage_complete'])
        self.assertEqual((report['totals']['cpu_seconds'], report['totals']['memory_peak_bytes'],
                          report['workload_runtime_seconds']), (2.5, 104857600, 3.5))
        self.assertEqual(report['samples_coverage'], 'best_effort_interval_samples')
        json.dumps(report, allow_nan=False)

    def test_incomplete_accounting_is_reported_but_never_claims_coverage(self):
        telemetry = JobTelemetry('a' * 32, host=SilentSampler(), job=SilentSampler(), interval=0.01)
        telemetry.finish()
        telemetry.attach_unit_accounting({'complete': False, 'error': 'unit_not_confirmed_stopped'})
        telemetry.attach_unit_accounting(ua.parse(RESOURCES, UNIT))     # only the first record is kept
        report = telemetry.report()
        self.assertFalse(report['coverage_complete'])
        self.assertIsNone(report['totals'])
        self.assertEqual(report['unit_accounting']['error'], 'unit_not_confirmed_stopped')

    def test_light_job_below_systemd_threshold_reports_a_labelled_lower_bound(self):
        class Busy:
            populated, closed = True, False

            def sample(self):
                return {'cpu_usage_usec': 300000, 'memory_peak_bytes': 9 << 20, 'io_reported_write_bytes': 2048}

        telemetry = JobTelemetry('a' * 32, host=SilentSampler(), job=Busy(), interval=0.01)
        telemetry.sample()
        telemetry.finish()
        telemetry.attach_unit_accounting({'complete': False, 'error': 'unit_resources_record_not_found'})
        report = telemetry.report()
        self.assertFalse(report['coverage_complete'])
        self.assertIsNone(report['workload_runtime_seconds'])
        self.assertEqual((report['totals']['source'], report['totals']['lower_bound'], report['totals']['cpu_seconds'],
                          report['totals']['memory_peak_bytes'], report['totals']['io_write_bytes']),
                         ('last_cgroup_sample', True, 0.3, 9 << 20, 2048))


if __name__ == '__main__':
    unittest.main()
