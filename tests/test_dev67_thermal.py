'''Dev67: hot hardware holds NEW assistant work (hysteresis), from a vendor-neutral sensor, limits from policy.'''
import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import capability_status, job_queue, resource_gate, resource_plan, runtime_policy
from stynpilot.runner_capacity import PressureGate


class ThermalTests(unittest.TestCase):
    def sensor(self, root, index, name, *millidegrees):
        base = root / ('hwmon%d' % index)
        base.mkdir(parents=True)
        (base / 'name').write_text(name + '\n')
        for n, value in enumerate(millidegrees, 1):
            (base / ('temp%d_input' % n)).write_text(str(value))

    def test_hottest_cpu_sensor_any_vendor(self):
        root = Path(tempfile.mkdtemp())
        self.sensor(root, 0, 'k10temp', 61250, 58000)
        self.sensor(root, 1, 'nvme', 99000)                      # drives are not CPU/GPU package sensors
        self.sensor(root, 2, 'amdgpu', 66500)
        self.assertEqual(resource_gate.cpu_temperature(str(root)), 66.5)
        self.assertIsNone(resource_gate.cpu_temperature(str(root / 'none')))

    def test_gate_pauses_hot_and_resumes_cool(self):
        gate = PressureGate()
        self.assertIsNone(gate.check({'temperature_c': 85.0}, update=True))
        self.assertEqual(gate.check({'temperature_c': 92.0}, update=True), 'host_temperature_high')
        self.assertEqual(gate.check({'temperature_c': 84.0}, update=True), 'host_temperature_high')   # hysteresis
        self.assertIsNone(gate.check({'temperature_c': 79.0}, update=True))
        self.assertIsNone(gate.check({}, update=True))                                             # no sensor

    def test_policy_thresholds_and_bad_values(self):
        gate = PressureGate(thermal=lambda: (78.0, 70.0))
        self.assertEqual(gate.check({'temperature_c': 80.0}), 'host_temperature_high')
        broken = PressureGate(thermal=lambda: (50.0, 70.0))                                      # inverted: defaults
        self.assertIsNone(broken.check({'temperature_c': 85.0}))
        self.assertEqual(runtime_policy.REGISTRY['pressure.temperature_pause_c'].hard, (60.0, 105.0))
        self.assertTrue(callable(resource_plan.facts))

    def test_missing_or_invalid_sensor_does_not_clear_hot_latch(self):
        gate = PressureGate()
        self.assertEqual(gate.check({'temperature_c': 92.0}, update=True), 'host_temperature_high')
        for facts in ({}, {'temperature_c': float('nan')}, {'temperature_c': -5.0}):
            self.assertEqual(gate.check(facts, update=True), 'host_temperature_high')
        self.assertIsNone(gate.check({'temperature_c': 79.0}, update=True))

    def test_hot_is_waiting_and_queued_not_refused(self):
        self.assertIn('host_temperature_high', job_queue.RETRY)
        self.assertEqual(capability_status.classify('host_temperature_high'), 'waiting')


if __name__ == '__main__':
    unittest.main()
