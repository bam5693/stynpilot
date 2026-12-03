'''Dev66 real-workload qualification: REAL systemd job units with the production sandbox argv.

Runs only as root on a host whose PID 1 is systemd (the KVM qualification guest), never on the owner's desktop from a
sandboxed job. Proves on live units: whole-lifetime totals from systemd for a CPU-heavy job, a labelled lower bound for a
light job, accounting for a cancelled job, no cross-attribution between two concurrent jobs, quiescence before the
read, and the monitoring overhead of the sampler itself.
'''
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from stynpilot import runner, unit_accounting
from stynpilot.broker.jobs import SystemdBackend
from stynpilot.job_performance import JobTelemetry


def _systemd_host():
    try:
        with open('/proc/1/comm') as handle:
            init = handle.read().strip()
    except OSError:
        return False
    return (os.geteuid() == 0 and init == 'systemd' and shutil.which('systemd-run') is not None
            and shutil.which('journalctl') is not None and os.path.isdir('/sys/fs/cgroup/system.slice'))


def evidence(name, report, **extra):
    totals = report.get('totals') or {}
    line = {'test': name, 'complete': report.get('coverage_complete'), 'samples': report['job']['samples'],
            'runtime': report.get('workload_runtime_seconds')}
    line.update({k: totals.get(k) for k in ('source', 'lower_bound', 'cpu_seconds', 'memory_peak_bytes',
                                              'io_read_bytes', 'io_write_bytes')})
    line.update(extra)
    print('STYNPILOT_PERF ' + json.dumps(line, sort_keys=True), file=sys.stderr)


BURN = chr(10).join(['import time', 'end = time.process_time() + %s',
                    'while time.process_time() < end:', '    pass', ''])


@unittest.skipUnless(_systemd_host(), 'needs root on a systemd host (qualification guest)')
class RealUnits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.made_user = subprocess.run(['id', runner.RUN_USER], capture_output=True).returncode != 0
        if cls.made_user:
            subprocess.run(['useradd', '--system', '--no-create-home', '--shell', '/usr/sbin/nologin',
                            runner.RUN_USER], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        if cls.made_user:
            subprocess.run(['userdel', runner.RUN_USER], capture_output=True)

    def setUp(self):
        self.backend = SystemdBackend()
        self.ws = tempfile.mkdtemp(dir='/var/tmp')
        os.chmod(self.ws, 0o755)
        self.addCleanup(shutil.rmtree, self.ws, True)

    def launch(self, code, seconds=60):
        job_id = secrets.token_hex(16)
        since = time.time()
        proc = self.backend.start(job_id, ['/usr/bin/python3', '-I', '-c', code], self.ws,
                                  {'seconds': seconds, 'memory_mb': 512, 'tasks': 64, 'writes': False},
                                  runner.RUN_USER)
        self.addCleanup(self.backend.stop_unit, job_id)
        telemetry = JobTelemetry(job_id)
        telemetry.start()
        return job_id, proc, telemetry, since

    def settle(self, job_id, proc, telemetry, since):
        proc.communicate(timeout=120)
        telemetry.finish()
        deadline = time.monotonic() + 10
        while not self.backend.stopped(job_id, proc.pid):
            self.assertLess(time.monotonic(), deadline, 'unit never quiesced')
            time.sleep(0.1)
        telemetry.attach_unit_accounting(
            unit_accounting.read('stynpilot-job-%s.service' % job_id, since=since, wait=3.0))
        return telemetry.report()

    def test_cpu_heavy_job_has_complete_whole_lifetime_totals(self):
        report = self.settle(*self.launch(BURN % '2.5'))
        evidence('cpu_heavy', report)
        self.assertTrue(report['coverage_complete'], report.get('unit_accounting'))
        self.assertGreaterEqual(report['totals']['cpu_seconds'], 2.3)
        self.assertGreater(report['totals']['memory_peak_bytes'], 1 << 20)
        self.assertGreaterEqual(report['workload_runtime_seconds'], 2.0)
        self.assertGreater(report['job']['samples'], 3)             # dense startup sampling saw it running

    def test_light_job_reports_a_labelled_lower_bound_or_complete_totals(self):
        report = self.settle(*self.launch('import time; time.sleep(1.5)'))
        evidence('light', report)
        if report['coverage_complete']:
            return                                                   # this systemd logs below-threshold units too
        self.assertEqual(report['totals']['source'], 'last_cgroup_sample')
        self.assertTrue(report['totals']['lower_bound'])
        self.assertIsNone(report['workload_runtime_seconds'])

    def test_cancelled_job_is_quiesced_and_still_accounted(self):
        job_id, proc, telemetry, since = self.launch(BURN % '30')
        time.sleep(2.5)
        self.backend.cancel(job_id, proc)
        report = self.settle(job_id, proc, telemetry, since)
        evidence('cancelled', report)
        self.assertTrue(report['coverage_complete'], report.get('unit_accounting'))
        self.assertGreaterEqual(report['totals']['cpu_seconds'], 1.5)
        self.assertLess(report['totals']['cpu_seconds'], 20)        # it really stopped

    def test_concurrent_jobs_are_not_cross_attributed(self):
        heavy = self.launch(BURN % '3')
        idle = self.launch('import time; time.sleep(3)')
        results = {}
        threads = [threading.Thread(target=lambda k, a: results.__setitem__(k, self.settle(*a)), args=(k, a))
                   for k, a in (('heavy', heavy), ('idle', idle))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(150)
        evidence('concurrent_heavy', results['heavy'])
        evidence('concurrent_idle', results['idle'])
        self.assertGreaterEqual(results['heavy']['totals']['cpu_seconds'], 2.7)
        self.assertLess(results['idle']['totals']['cpu_seconds'], 1.0)

    def test_monitoring_overhead_is_small(self):
        before_cpu, before_wall = time.process_time(), time.monotonic()
        report = self.settle(*self.launch('import time; time.sleep(12)'))
        cpu, wall = time.process_time() - before_cpu, time.monotonic() - before_wall
        evidence('overhead', report, broker_cpu_seconds=round(cpu, 4), wall_seconds=round(wall, 2))
        self.assertGreater(report['job']['samples'], 15)
        # The broker side (sampler thread, journal read, this test's own waiting) stays far below 5% of one core.
        self.assertLess(cpu / wall, 0.05, 'monitoring used %.3fs CPU over %.1fs' % (cpu, wall))


if __name__ == '__main__':
    unittest.main()
