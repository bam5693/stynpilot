'''Dev67: pressure thresholds and telemetry interval come from runtime policy; bad sources never weaken them.'''
import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import runner_capacity, runtime_policy
from stynpilot.broker.jobs import JobRunner, LocalBackend


class PressureGateTests(unittest.TestCase):
    def test_policy_thresholds_are_used(self):
        gate = runner_capacity.PressureGate(thresholds=lambda: (40.0, 15.0, 25.0, 10.0))
        self.assertIsNone(gate.check({'memory_pressure_avg10': 30.0, 'io_pressure_avg10': 0.0}, update=True))
        self.assertEqual(gate.check({'memory_pressure_avg10': 41.0, 'io_pressure_avg10': 0.0}, update=True),
                         'host_memory_pressure')
        self.assertEqual(gate.check({'memory_pressure_avg10': 20.0, 'io_pressure_avg10': 0.0}, update=True),
                         'host_memory_pressure')                 # hysteresis: still above resume 15
        self.assertIsNone(gate.check({'memory_pressure_avg10': 14.0, 'io_pressure_avg10': 0.0}, update=True))

    def test_broken_or_inconsistent_sources_fall_back_to_compiled_defaults(self):
        for source in (lambda: 1 / 0, lambda: (None, None, None, None), lambda: (10.0, 20.0, 25.0, 10.0),
                       lambda: (150.0, 10.0, 25.0, 10.0)):
            gate = runner_capacity.PressureGate(thresholds=source)
            self.assertEqual(gate.check({'memory_pressure_avg10': 21.0, 'io_pressure_avg10': 0.0}),
                             'host_memory_pressure')


class RunnerPolicyTests(unittest.TestCase):
    def test_runner_reads_policy_from_its_state_dir(self):
        root = Path(tempfile.mkdtemp())
        os.chmod(root, 0o700)
        runner = JobRunner(root / 'state', owner_uid=os.geteuid(), home=str(root), backend=LocalBackend())
        self.addCleanup(runner._db.close)
        self.assertEqual(runner._pressure_thresholds(), (20.0, 10.0, 25.0, 10.0))
        store = runtime_policy.PolicyStore(Path(runner.dir) / 'runtime-policy.json')
        store.apply({'pressure.memory_pause_avg10': 35.0, 'telemetry.interval_seconds': 10.0}, actor='claude',
                    expected_version=0)
        self.assertEqual(runner._pressure_thresholds()[0], 35.0)
        self.assertEqual(runner._policy_value('telemetry.interval_seconds', 5.0), 10.0)

    def test_slots_follow_policy_but_never_exceed_provisioned_accounts(self):
        root = Path(tempfile.mkdtemp())
        os.chmod(root, 0o700)
        runner = JobRunner(root / 'state', owner_uid=os.geteuid(), home=str(root), backend=LocalBackend(),
                           max_running=6)
        self.addCleanup(runner._db.close)
        store = runtime_policy.PolicyStore(Path(runner.dir) / 'runtime-policy.json')
        store.apply({'runner.max_slots': 3}, actor='claude', expected_version=0)
        self.assertEqual(runner._slots(), 3)
        store.apply({'runner.max_slots': 8}, actor='claude', expected_version=1)
        self.assertEqual(runner._slots(), 6)                        # bounded by the six provisioned run accounts
        self.assertEqual(runner.capacity_status()['provisioned_slots'], 6)


if __name__ == '__main__':
    unittest.main()
