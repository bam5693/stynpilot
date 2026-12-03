'''Dev66: the disposable guest scenario that runs the real-workload performance qualification.'''
import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path

from stynpilot import dev_lab_policy
from stynpilot.broker import lab_guest, lab_performance

SOURCE = b'candidate source archive'
DIGEST = hashlib.sha256(SOURCE).hexdigest()
COMMIT = '2' * 40


class PerformanceMediaTests(unittest.TestCase):
    def build(self, **kw):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        made = {}

        def run(argv, **kwargs):
            staged = Path(argv[-1])
            made[staged.name] = sorted(p.name for p in staged.iterdir())
            if staged.name == 'seed':
                made['user-data'] = (staged / 'user-data').read_text()
            else:
                made['sums'] = (staged / 'sha256sums').read_text()
            Path(argv[argv.index('-output') + 1]).write_bytes(b'iso')
        options = dict(run=run, scenario=lab_guest.PERFORMANCE_SCENARIO,
                       fetch_archive=lambda name, folder, max_bytes: ('deb of ' + name).encode())
        options.update(kw)
        lab_guest.media(SOURCE, COMMIT, DIGEST, folder, **options)
        self.assertFalse((folder / 'media').exists())
        return made

    def test_scenario_is_registered_as_a_guest_scenario_with_its_marker(self):
        self.assertIn('guest_job_performance', lab_guest.GUEST_SCENARIOS)
        self.assertEqual(dev_lab_policy.SCENARIOS['guest_job_performance'],
                         ('guest', 'job-performance', 'STYNPILOT_JOB_PERFORMANCE_OK'))

    def test_payload_is_exactly_the_candidate_and_verified_debs(self):
        made = self.build()
        self.assertEqual(made['payload'], ['acl.deb', 'commit', 'python3-cffi-backend.deb', 'python3-cryptography.deb',
                                           'sha256sums', 'source.tar'])
        self.assertEqual(made['sums'].splitlines()[0], '%s  source.tar' % DIGEST)
        text = made['user-data']
        for needle in ('STYNPILOT-DISPOSABLE', 'test "$(ls /sys/class/net)" = lo', COMMIT,
                       'STYNPILOT_PERF_OWNER=labowner', 'useradd --create-home', 'dpkg --install ./acl.deb',
                       'unittest -v test_dev66_performance_real ', '^Ran 8 tests', "grep -q 'skipped'",
                       'STYNPILOT_JOB_PERFORMANCE_OK', 'trap'):
            self.assertIn(needle, text)

    def test_refusals(self):
        with self.assertRaisesRegex(lab_guest.GuestError, 'lab_source_digest_mismatch'):
            lab_performance.media(b'other', COMMIT, DIGEST, Path(tempfile.mkdtemp()), iso_tool='x', run=None,
                                  fetch_archive=None, cache_dir=None)

        def unverified(name, folder, max_bytes):
            raise RuntimeError('package_not_from_the_ubuntu_archive')
        with self.assertRaisesRegex(lab_guest.GuestError, 'drill_prerequisites_unverified'):
            self.build(fetch_archive=unverified)
        with self.assertRaises(dev_lab_policy.LabError):
            lab_performance.media(SOURCE, 'nope', DIGEST, Path(tempfile.mkdtemp()), iso_tool='x', run=None,
                                  fetch_archive=None, cache_dir=None)


class DrillPhaseTests(unittest.TestCase):
    '''Phase 5 of the release drill: the installed package's runner path; every test must run, no skips.'''

    def drill(self):
        import importlib.util
        path = Path(__file__).resolve().parents[1] / 'tools' / 'dev' / 'release_rollback_drill.py'
        spec = importlib.util.spec_from_file_location('release_rollback_drill_dev66', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def verdict(self, text, code=0, production=True):
        from types import SimpleNamespace
        from unittest.mock import patch
        drill, seen = self.drill(), {}

        def run(argv, **kwargs):
            seen.update(argv=argv, env=kwargs['env'])
            return SimpleNamespace(stdout=text, returncode=code)
        which = (lambda name, path=None: '/usr/bin/' + name) if production else (lambda name, path=None: None)
        with patch.object(drill.subprocess, 'run', run), patch.object(drill.shutil, 'which', which):
            result = drill.job_performance(Path('/srv/drill/candidate/tests'), 'labowner')
        self.assertIn(drill.INSTALLED_LIB, seen['argv'][-1])            # the installed package, not the source
        self.assertLess(seen['argv'][-1].index(drill.INSTALLED_LIB), seen['argv'][-1].index('/srv/drill'))
        if production:
            self.assertEqual(seen['env']['STYNPILOT_PERF_OWNER'], 'labowner')
            self.assertEqual(result['production_runner'], 'ran')
        else:
            self.assertNotIn('STYNPILOT_PERF_OWNER', seen['env'])
            self.assertIn('RealUnits', seen['argv'][-1])
            self.assertEqual(result['production_runner'], 'outstanding_no_setfacl_in_guest')
        return result

    def test_without_setfacl_only_the_unit_layer_runs_and_production_is_outstanding(self):
        good = 'Ran 6 tests in 26.5s' + chr(10) + chr(10) + 'OK' + chr(10)
        self.assertTrue(self.verdict(good, production=False)['passed'])
        self.assertFalse(self.verdict(good.replace('Ran 6', 'Ran 8'), production=False)['passed'])

    def test_only_a_complete_unskipped_run_passes(self):
        good = 'STYNPILOT_PERF {}' + chr(10) + 'Ran 8 tests in 61.2s' + chr(10) + chr(10) + 'OK' + chr(10)
        result = self.verdict(good)
        self.assertTrue(result['passed'])
        self.assertEqual(result['evidence'], ['STYNPILOT_PERF {}'])
        self.assertFalse(self.verdict(good.replace('Ran 8', 'Ran 6'))['passed'])
        self.assertFalse(self.verdict(good.replace('OK', 'OK (skipped=2)'))['passed'])
        self.assertFalse(self.verdict(good, code=1)['passed'])


if __name__ == '__main__':
    unittest.main()
