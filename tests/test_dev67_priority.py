'''Dev67: assistant jobs and lab runs get low CPU/IO weights from policy; bounded at systemd normal (100).'''
import unittest

from stynpilot import runner, runtime_policy
from stynpilot.broker import lab_guest

BASE = dict(seconds=60, memory_mb=1024, tasks=64)


class PriorityTests(unittest.TestCase):
    def props(self, **extra):
        cmd = runner.unit_command('a' * 32, ['/usr/bin/true'], '/home/o/work', **BASE, **extra)
        return [cmd[i + 1] for i, part in enumerate(cmd[:-1]) if part == '-p'] or cmd

    def test_weights_added_only_when_given(self):
        plain = runner.unit_command('a' * 32, ['/usr/bin/true'], '/home/o/work', **BASE)
        self.assertFalse(any('Weight=' in part for part in plain))
        weighted = runner.unit_command('a' * 32, ['/usr/bin/true'], '/home/o/work', **BASE, cpu_weight=25, io_weight=10)
        self.assertTrue(any(part.endswith('CPUWeight=25') for part in weighted))
        self.assertTrue(any(part.endswith('IOWeight=10') for part in weighted))

    def test_weights_never_above_normal_or_malformed(self):
        for bad in (0, 101, 10000, '25', 2.5, True):
            with self.assertRaises(runner.RunnerError):
                runner.unit_command('a' * 32, ['/usr/bin/true'], '/home/o/work', **BASE, cpu_weight=bad)

    def test_lab_guest_weights_from_the_run_record(self):
        base = {'CPUQuota': '200%'}
        self.assertEqual(lab_guest.with_weights(base, {}), base)
        self.assertEqual(lab_guest.with_weights(base, {'weights': {'cpu': 25, 'io': 25}}),
                         {'CPUQuota': '200%', 'CPUWeight': '25', 'IOWeight': '25'})
        with self.assertRaises(lab_guest.GuestError):
            lab_guest.with_weights(base, {'weights': {'cpu': 500, 'io': 25}})

    def test_policy_bounds(self):
        for key in ('resources.cpu_weight', 'resources.io_weight'):
            tunable = runtime_policy.REGISTRY[key]
            self.assertEqual((tunable.default, tunable.hard, tunable.envelope), (25, (1, 100), (5, 40)))


if __name__ == '__main__':
    unittest.main()
