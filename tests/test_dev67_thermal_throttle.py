'''Dev67: a running job is throttled to one core while hot and gets its exact limit back once cool.'''
import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

from stynpilot.broker.jobs import JobRunner, LocalBackend


class Stop:
    def __init__(self, rounds):
        self.rounds = rounds

    def wait(self, _):
        self.rounds -= 1
        return self.rounds < 0


class ThrottleTests(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        os.chmod(root, 0o700)
        self.runner = JobRunner(root / 'state', owner_uid=os.geteuid(), home=str(root), backend=LocalBackend())
        self.addCleanup(self.runner._db.close)
        self.calls = []

    def guard(self, temps, quota='4s', fail_set=False):
        temps = list(temps)
        def run(argv):
            self.calls.append(argv)
            if argv[1] == 'show':
                return SimpleNamespace(returncode=0, stdout=quota + '\n')
            return SimpleNamespace(returncode=1 if fail_set else 0, stdout='')
        return self.runner._thermal_guard('a' * 32, Stop(len(temps)), run=run,
                                          temperature=lambda: temps.pop(0), interval=0)

    def sets(self):
        return [argv[-1] for argv in self.calls if argv[1] == 'set-property']

    def test_hot_throttles_cool_restores_exactly(self):
        left = self.guard([70.0, 93.0, 95.0, 85.0, 79.0, 70.0])
        self.assertEqual(self.sets(), ['CPUQuota=100%', 'CPUQuota=400%'])        # once down, once back (hysteresis)
        self.assertIsNone(left)
        self.assertTrue(all(argv[-2] == 'stynpilot-job-' + 'a' * 32 + '.service' for argv in self.calls
                            if argv[1] == 'set-property'))

    def test_never_raises_and_gives_up_on_doubt(self):
        self.guard([95.0], quota='1s')                                           # already one core
        self.guard([95.0], quota='infinity')                                     # unknown limit
        self.guard([None, None])                                                 # no sensor
        self.assertEqual(self.sets(), [])
        self.calls.clear()
        self.assertIsNone(self.guard([95.0, 70.0], fail_set=True))               # systemd refused: not throttled


if __name__ == '__main__':
    unittest.main()
