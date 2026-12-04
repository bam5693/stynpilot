'''Dev67: a running job is throttled to one core while hot and gets its ADMITTED limit back once cool, on the same
unit run only (review 6506a3e).'''
import math
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from stynpilot.broker.jobs import JobRunner, LocalBackend

RUN1, RUN2 = 'a' * 32, 'b' * 32


class Stop:
    def __init__(self, rounds):
        self.rounds = rounds

    def wait(self, _):
        self.rounds -= 1
        return self.rounds < 0


class Unit:
    """A fake systemd unit: its live quota and invocation, changed by set-property."""
    def __init__(self, quota=400, invocation=RUN1, fail_set=False):
        self.quota, self.invocation, self.fail_set, self.sets = quota, invocation, fail_set, []

    def __call__(self, argv):
        if argv[1] == 'show':
            return SimpleNamespace(returncode=0, stdout='CPUQuotaPerSecUSec=%ss\nInvocationID=%s\n'
                                   % (self.quota / 100, self.invocation))
        self.sets.append(argv[-1])
        if self.fail_set:
            return SimpleNamespace(returncode=1, stdout='')
        self.quota = int(argv[-1].split('=')[1].rstrip('%'))
        return SimpleNamespace(returncode=0, stdout='')


class ThrottleTests(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        os.chmod(root, 0o700)
        self.runner = JobRunner(root / 'state', owner_uid=os.geteuid(), home=str(root), backend=LocalBackend())
        self.addCleanup(self.runner._db.close)

    def guard(self, temps, unit, admitted=400, between=None):
        temps = list(temps)
        def temperature():
            if between and len(temps) == between[0]:
                between[1](unit)
            return temps.pop(0)
        return self.runner._thermal_guard('c' * 32, Stop(len(temps)), admitted=admitted, run=unit,
                                          temperature=temperature, interval=0)

    def test_hot_throttles_cool_restores_the_admitted_limit(self):
        unit = Unit()
        self.assertIsNone(self.guard([70.0, 93.0, 95.0, 85.0, 79.0, 70.0], unit))
        self.assertEqual(unit.sets, ['CPUQuota=100%', 'CPUQuota=400%'])

    def test_hands_off_when_the_live_limit_is_not_the_admitted_one(self):
        unit = Unit(quota=300)                                              # someone lowered it already
        self.guard([95.0], unit, admitted=400)
        self.assertEqual(unit.sets, [])

    def test_no_restore_onto_another_unit_run_or_a_changed_quota(self):
        unit = Unit()
        self.guard([95.0, 70.0], unit, between=(1, lambda u: setattr(u, 'invocation', RUN2)))
        self.assertEqual(unit.sets, ['CPUQuota=100%'])
        unit = Unit()
        self.guard([95.0, 70.0], unit, between=(1, lambda u: setattr(u, 'quota', 200)))
        self.assertEqual(unit.sets, ['CPUQuota=100%'])

    def test_needs_finite_sensor_evidence_and_gives_up_on_doubt(self):
        unit = Unit()
        self.guard([None, math.nan, math.inf, -5.0, 400.0], unit)
        self.assertEqual(unit.sets, [])
        self.guard([95.0], Unit(quota=100), admitted=100)                   # already one core
        failing = Unit(fail_set=True)
        self.assertIsNone(self.guard([95.0, 70.0], failing))               # systemd refused: not throttled
        self.assertEqual(failing.sets, ['CPUQuota=100%'])


if __name__ == '__main__':
    unittest.main()
