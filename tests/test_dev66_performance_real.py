'''Dev66 real-workload qualification on REAL systemd (root only, disposable guest).

Two layers, reported separately so nothing observed is confused with something outstanding:

* RealUnits: job units with the production sandbox argv (runner.unit_command via SystemdBackend), the production
  quiescence check and the production accounting read (JobRunner.unit_accounting, 0.6 s budget). CPU-heavy,
  sub-second, cancelled, disk-writing, memory-allocating and six concurrent jobs (the production slot count), plus the
  monitoring overhead including the journal reader's own CPU.
* ProductionRunner: the installer's own JobRunner built exactly like service.build_installer (max_running=6, pool
  accounts, owner-side helper, projects folder), its real confinement self-test, an enrolled workspace, real jobs
  through run()/wait()/cancel(), and the performance report persisted in the runner's database. Needs an owner
  account named in STYNPILOT_PERF_OWNER (the release drill provides one); skipped otherwise, and the drill treats a
  skip as a failure.
'''
import json
import os
import pwd
import resource
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from stynpilot import runner
from stynpilot.broker.jobs import JobRunner, SystemdBackend
from stynpilot.job_performance import JobTelemetry

NL = chr(10)
MIB = 1 << 20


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
    line = {'test': name, 'complete': report.get('coverage_complete'), 'samples': (report.get('job') or {}).get('samples'),
            'runtime': report.get('workload_runtime_seconds'),
            'accounting_error': (report.get('unit_accounting') or {}).get('error')}
    line.update({k: totals.get(k) for k in ('source', 'lower_bound', 'cpu_seconds', 'memory_peak_bytes',
                                              'io_read_bytes', 'io_write_bytes')})
    line.update(extra)
    print('STYNPILOT_PERF ' + json.dumps(line, sort_keys=True), file=sys.stderr)


def burn(seconds):
    return NL.join(['import time', 'end = time.process_time() + %s' % seconds,
                    'while time.process_time() < end:', '    pass', ''])


WRITE = NL.join(['import os', 'fd = os.open("perf.bin", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)',
                 'block = os.urandom(1 << 20)', 'for _ in range(16):', '    os.write(fd, block)', 'os.fsync(fd)',
                 'os.close(fd)', 'os.unlink("perf.bin")', ''])
ALLOCATE = NL.join(['import time', 'data = bytearray(96 << 20)', 'for i in range(0, len(data), 4096):',
                    '    data[i] = 1', 'end = time.process_time() + 1.5', 'while time.process_time() < end:',
                    '    pass', ''])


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
        self.ws = tempfile.mkdtemp(dir='/var/tmp')                   # a real disk, so block I/O is accounted
        uid = pwd.getpwnam(runner.RUN_USER).pw_uid
        os.chown(self.ws, uid, uid)
        os.chmod(self.ws, 0o700)
        self.addCleanup(shutil.rmtree, self.ws, True)

    def launch(self, code, seconds=60, writes=False):
        job_id = secrets.token_hex(16)
        since = time.time()
        proc = self.backend.start(job_id, ['/usr/bin/python3', '-I', '-c', code], self.ws,
                                  {'seconds': seconds, 'memory_mb': 512, 'tasks': 64, 'writes': writes},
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
        # The production read: same function, same 0.6 s total budget as the job runner.
        telemetry.attach_unit_accounting(JobRunner.unit_accounting('stynpilot-job-%s.service' % job_id, since=since))
        return telemetry.report()

    def test_cpu_heavy_job_has_complete_whole_lifetime_totals(self):
        report = self.settle(*self.launch(burn(2.5)))
        evidence('cpu_heavy', report)
        self.assertTrue(report['coverage_complete'], report.get('unit_accounting'))
        self.assertGreaterEqual(report['totals']['cpu_seconds'], 2.3)
        self.assertGreaterEqual(report['workload_runtime_seconds'], 2.0)
        self.assertGreater(report['job']['samples'], 3)

    def test_sub_second_job_is_truthfully_labelled(self):
        report = self.settle(*self.launch('import time; time.sleep(0.3)'))
        evidence('sub_second', report)
        if report['coverage_complete']:
            return
        self.assertEqual((report['unit_accounting'] or {}).get('error'), 'unit_resources_record_not_found')
        self.assertIsNone(report['workload_runtime_seconds'])
        if report['totals'] is not None:                              # sampled at least once
            self.assertTrue(report['totals']['lower_bound'])

    def test_disk_writes_and_memory_peak_are_accounted(self):
        written = self.settle(*self.launch(WRITE + burn(1.2), writes=True))
        evidence('disk_write', written)
        self.assertTrue(written['coverage_complete'], written.get('unit_accounting'))
        self.assertTrue(written['totals']['io_complete'])
        self.assertGreaterEqual(written['totals']['io_write_bytes'], 16 * MIB)
        allocated = self.settle(*self.launch(ALLOCATE))
        evidence('memory', allocated)
        self.assertTrue(allocated['coverage_complete'], allocated.get('unit_accounting'))
        self.assertGreaterEqual(allocated['totals']['memory_peak_bytes'], 96 * MIB)

    def test_cancelled_job_is_quiesced_and_still_accounted(self):
        job_id, proc, telemetry, since = self.launch(burn(30))
        time.sleep(2.5)
        self.backend.cancel(job_id, proc)
        report = self.settle(job_id, proc, telemetry, since)
        evidence('cancelled', report)
        self.assertTrue(report['coverage_complete'], report.get('unit_accounting'))
        self.assertGreaterEqual(report['totals']['cpu_seconds'], 1.5)
        self.assertLess(report['totals']['cpu_seconds'], 20)

    def test_six_concurrent_jobs_are_not_cross_attributed(self):
        plan = [('heavy%d' % i, burn(2.0 + i * 0.5)) for i in range(3)] + [
            ('idle%d' % i, 'import time; time.sleep(3)') for i in range(3)]
        launched = [(name, self.launch(code)) for name, code in plan]
        results = {}
        threads = [threading.Thread(target=lambda n, a: results.__setitem__(n, self.settle(*a)), args=(n, a))
                   for n, a in launched]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(180)
        for name, report in sorted(results.items()):
            evidence('concurrent_' + name, report)
        self.assertEqual(len(results), 6)
        for i in range(3):
            heavy = results['heavy%d' % i]
            self.assertTrue(heavy['coverage_complete'], heavy.get('unit_accounting'))
            self.assertGreaterEqual(heavy['totals']['cpu_seconds'], 1.8 + i * 0.5)
            self.assertLess(heavy['totals']['cpu_seconds'], 2.6 + i * 0.5)
            idle = results['idle%d' % i]['totals']
            self.assertTrue(idle is None or idle['cpu_seconds'] < 1.0)

    def test_monitoring_overhead_including_the_journal_reader_is_small(self):
        own, kids, wall = time.process_time(), resource.getrusage(resource.RUSAGE_CHILDREN), time.monotonic()
        report = self.settle(*self.launch('import time; time.sleep(12)'))
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        # Children here are systemd-run (waiting) and journalctl; both count against monitoring.
        child = (after.ru_utime + after.ru_stime) - (kids.ru_utime + kids.ru_stime)
        cpu, wall = time.process_time() - own + child, time.monotonic() - wall
        evidence('overhead', report, monitor_cpu_seconds=round(cpu, 4), wall_seconds=round(wall, 2))
        self.assertGreater(report['job']['samples'], 15)
        self.assertLess(cpu / wall, 0.05, 'monitoring used %.3fs CPU over %.1fs' % (cpu, wall))


OWNER = os.environ.get('STYNPILOT_PERF_OWNER', '')
UNITTEST_BURN = NL.join(['import time, unittest', '', 'class Burn(unittest.TestCase):', '    def test_burn(self):',
                         '        end = time.process_time() + %s', '        while time.process_time() < end:',
                         '            pass', ''])


@unittest.skipUnless(_systemd_host() and OWNER, 'needs root, systemd and STYNPILOT_PERF_OWNER (release drill)')
class ProductionRunner(unittest.TestCase):
    '''The installer's JobRunner, configured as service.build_installer configures it.'''

    @classmethod
    def setUpClass(cls):
        from stynpilot import __version__
        owner = pwd.getpwnam(OWNER)
        cls.owner = owner
        cls.state = tempfile.mkdtemp(prefix='perf-runner-', dir='/var/lib')
        cls.jr = JobRunner(cls.state, owner_uid=owner.pw_uid, home=owner.pw_dir,
                           projects_dir=os.path.join(owner.pw_dir, 'StyNpilot-Projects'), version=__version__,
                           max_running=6, disk_start_free=None, disk_kill_free=None)
        cls.jr.setup()
        verdict = cls.jr.selftest()
        if not (isinstance(verdict, dict) and verdict.get('ok') is True):
            raise AssertionError('confinement self-test failed: %r' % (verdict,))
        cls.ws = []
        for name in ('perf-a', 'perf-b'):
            path = os.path.join(owner.pw_dir, 'StyNpilot-Projects', name)
            cls.jr.enroll(path)
            for module, seconds in (('burn_test', 2.5), ('long_test', 30)):
                target = os.path.join(path, module + '.py')
                with open(target, 'w') as handle:
                    handle.write(UNITTEST_BURN % seconds)
                os.chown(target, owner.pw_uid, owner.pw_gid)
                os.chmod(target, 0o644)
            cls.ws.append(path)

    def persisted(self, job_id):
        db = sqlite3.connect(os.path.join(self.state, 'jobs.sqlite3'))
        try:
            row = db.execute('select performance_json from jobs where id=?', (job_id,)).fetchone()
        finally:
            db.close()
        return json.loads(row[0]) if row and row[0] else None

    def test_real_job_reports_persisted_whole_lifetime_totals(self):
        job = self.jr.run(self.ws[0], 'python-unittest', ['burn_test'], client='perf-qualification')['job_id']
        status = self.jr.wait(job, 120)
        report = status.get('performance') or {}
        evidence('production_job', report, state=status['state'])
        self.assertEqual(status['state'], 'done')
        self.assertTrue(report.get('coverage_complete'), report.get('unit_accounting'))
        self.assertGreaterEqual(report['totals']['cpu_seconds'], 2.3)
        self.assertEqual(self.persisted(job), report)

    def test_concurrent_production_jobs_and_a_cancelled_one(self):
        first = self.jr.run(self.ws[0], 'python-unittest', ['long_test'], client='perf-qualification')['job_id']
        second = self.jr.run(self.ws[1], 'python-unittest', ['burn_test'], client='perf-qualification')['job_id']
        time.sleep(3)
        self.jr.cancel(first)
        cancelled, done = self.jr.wait(first, 120), self.jr.wait(second, 120)
        evidence('production_cancelled', cancelled.get('performance') or {}, state=cancelled['state'])
        evidence('production_concurrent', done.get('performance') or {}, state=done['state'])
        self.assertEqual(done['state'], 'done')
        self.assertNotEqual(cancelled['state'], 'done')
        self.assertTrue(cancelled['stopped'])
        self.assertTrue((cancelled.get('performance') or {}).get('coverage_complete'))
        self.assertLess(cancelled['performance']['totals']['cpu_seconds'], 20)
        self.assertEqual(self.persisted(first), cancelled['performance'])


if __name__ == '__main__':
    unittest.main()
