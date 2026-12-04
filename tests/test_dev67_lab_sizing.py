'''Dev67 (task 3573e55b2b39169a): resource-sized disposable guests come from runtime policy, not hardcodes.'''
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from stynpilot import dev_lab_guest, dev_lab_guest_run
from stynpilot.broker import lab_guest


def files():
    folder = Path(tempfile.mkdtemp())
    for name in ('overlay.qcow2', 'seed.iso', 'payload.iso'):
        (folder / name).write_bytes(b'x')
    return folder


class BootCommandTests(unittest.TestCase):
    def test_size_comes_from_the_caller_inside_hard_bounds(self):
        folder = files()
        argv = dev_lab_guest.boot_command(Path('/usr'), folder / 'overlay.qcow2', folder / 'seed.iso',
                                          folder / 'payload.iso', memory_mib=10496, vcpus=8)
        self.assertEqual(argv[argv.index('-smp') + 1], '8')
        self.assertEqual(argv[argv.index('-m') + 1], '10496')
        base = dev_lab_guest.boot_command(Path('/usr'), folder / 'overlay.qcow2', folder / 'seed.iso')
        self.assertEqual((base[base.index('-smp') + 1], base[base.index('-m') + 1]), ('2', '3072'))
        for memory, vcpus in ((3000, 2), (1024, 2), (70000, 2), (3072, 0), (3072, 65), ('3072', 2)):
            with self.assertRaises(ValueError):
                dev_lab_guest.boot_command(Path('/usr'), folder / 'overlay.qcow2', folder / 'seed.iso',
                                           memory_mib=memory, vcpus=vcpus)


class GuestUnitTests(unittest.TestCase):
    ROW = {'commit': '1' * 40, 'scenario': 'guest_claimed_paths'}

    def command(self, row):
        return lab_guest.guest_command(row, Path('/tmp/f'), Path('/tmp/i.img'), 1800, 'stynpilot-lab-' + 'a' * 32 + '.service')

    def props(self, argv):
        return dict(a[len('--property='):].split('=', 1) for a in argv if a.startswith('--property='))

    def test_ordinary_scenarios_keep_the_base_guest_exactly(self):
        argv = self.command(self.ROW)
        self.assertEqual(argv[-3:], ['1' * 40, 'guest_claimed_paths', '1740'])     # unchanged worker arguments
        props = self.props(argv)
        self.assertEqual((props['CPUQuota'], props['MemoryMax']), ('200%', '4096M'))

    def test_sized_row_sets_vcpus_memory_and_the_enclosing_caps(self):
        row = dict(self.ROW, scenario='guest_job_performance', guest_profile={'memory_mb': 10496, 'vcpus': 8})
        argv = self.command(row)
        self.assertEqual(argv[-2:], ['10496', '8'])
        props = self.props(argv)
        self.assertEqual((props['CPUQuota'], props['MemoryMax'], props['MemorySwapMax']), ('800%', '11520M', '0'))
        self.assertIn('guest_job_performance', lab_guest.SIZED_SCENARIOS)
        # Dev68: the claimed-paths confinement guest is sized too (its in-guest ledger needs real CPUs)
        self.assertIn('guest_claimed_paths', lab_guest.SIZED_SCENARIOS)
        self.assertNotIn('guest_forgejo_drill', lab_guest.SIZED_SCENARIOS)

    def test_invalid_profiles_are_refused(self):
        for profile in ({'memory_mb': 3000, 'vcpus': 2}, {'memory_mb': 99999, 'vcpus': 2},
                        {'memory_mb': 4096, 'vcpus': 0}, {'memory_mb': '4096', 'vcpus': 2}):
            with self.assertRaises(lab_guest.GuestError):
                self.command(dict(self.ROW, guest_profile=profile))

    def test_worker_refuses_a_malformed_size_before_anything_runs(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = dev_lab_guest_run.main('1' * 40, 'guest_job_performance', '600', 'lots', '8',
                                          run=lambda *a, **k: self.fail('nothing may run'))
        self.assertEqual(code, 1)
        self.assertIn('invalid guest size', out.getvalue())


if __name__ == '__main__':
    unittest.main()
