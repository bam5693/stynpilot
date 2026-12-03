"""Dev46: host resource gate for autonomous worker starts (read-only procfs, fail closed)."""
import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import resource_gate as gate


class ResourceGateTests(unittest.TestCase):
    def proc(self, available_kib="8000000", load="0.50", psi="some avg10=1.00 avg60=0.00 avg300=0.00 total=1"):
        root = Path(self.tmp.name)
        (root / "meminfo").write_text("MemTotal: 16000000 kB\nMemAvailable: %s kB\n" % available_kib)
        (root / "loadavg").write_text("%s 0.4 0.3 1/200 1234\n" % load)
        (root / "pressure").mkdir(exist_ok=True)
        if psi is not None:
            (root / "pressure" / "memory").write_text(psi + "\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
        return gate.snapshot(str(root), cpus=4)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_reasons(self):
        self.assertIsNone(gate.check(self.proc()))
        self.assertIsNone(gate.check(self.proc(psi=None)))                  # no PSI: not a refusal
        self.assertEqual(gate.check(self.proc(available_kib="1000000")), "host_memory_low")
        self.assertEqual(gate.check(self.proc(load="6.5")), "host_cpu_busy")
        self.assertEqual(gate.check(self.proc(psi="some avg10=55.00 avg60=1 avg300=1 total=9")),
                         "host_memory_pressure")
        self.assertEqual(gate.check({"cpus": 4}), "host_resources_unreadable")
        self.assertEqual(gate.check(gate.snapshot(os.path.join(self.tmp.name, "missing"))), "host_resources_unreadable")

    def test_optional_io_pressure_is_parsed(self):
        self.proc()
        root = Path(self.tmp.name)
        self.assertNotIn("io_pressure_avg10", gate.snapshot(str(root), cpus=4))
        (root / "pressure" / "io").write_text("some avg10=32.50 avg60=0 total=8\n")
        self.assertEqual(gate.snapshot(str(root), cpus=4)["io_pressure_avg10"], 32.5)

    def test_malformed_psi_is_not_equivalent_to_unsupported(self):
        self.proc()
        root = Path(self.tmp.name)
        from stynpilot.runner_capacity import PressureGate
        for raw in ("", "some avg10=bad", "some avg10=nan",
                    "some avg10=101", "some avg10=5 avg10=6"):
            (root / "pressure" / "io").write_text(raw)
            facts = gate.snapshot(str(root), cpus=4)
            self.assertIn("io_pressure_avg10", facts)
            self.assertIsNone(facts["io_pressure_avg10"])
            self.assertEqual(gate.check(facts), "host_resources_unreadable")
            self.assertEqual(PressureGate().check(facts, update=True), "host_io_pressure")
        (root / "pressure" / "io").write_text("some avg10=30 avg60=0 total=8\n")
        self.assertEqual(gate.check(gate.snapshot(str(root), cpus=4)), "host_io_pressure")
        (root / "pressure" / "io").unlink()
        self.assertIsNone(gate.check(gate.snapshot(str(root), cpus=4)))

    def test_live_snapshot_shape(self):
        facts = gate.snapshot()
        self.assertGreaterEqual(facts["cpus"], 1)


if __name__ == "__main__":
    unittest.main()
