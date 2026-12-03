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
        self.assertEqual(made['payload'], ['commit', 'python3-cffi-backend.deb', 'python3-cryptography.deb',
                                           'sha256sums', 'source.tar'])
        self.assertEqual(made['sums'].splitlines()[0], '%s  source.tar' % DIGEST)
        text = made['user-data']
        for needle in ('STYNPILOT-DISPOSABLE', 'test "$(ls /sys/class/net)" = lo', COMMIT,
                       'tests/test_dev66_performance_real.py', '^Ran 5 tests', "grep -q 'skipped'",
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


if __name__ == '__main__':
    unittest.main()
