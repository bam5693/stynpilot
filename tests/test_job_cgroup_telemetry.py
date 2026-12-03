import tempfile
import unittest
from pathlib import Path

from stynpilot.job_cgroup_telemetry import JobSampler


class JobSamplerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.id = "a" * 32
        self.unit = self.root / "system.slice" / ("stynpilot-job-" + self.id + ".service")
        self.unit.mkdir(parents=True)
        self.now = 10
        self.sampler = JobSampler(self.id, self.root, clock=lambda: self.now)

    def counters(self, cpu, read, write):
        (self.unit / "cpu.stat").write_text(f"usage_usec {cpu}\n")
        (self.unit / "io.stat").write_text(f"8:0 rbytes={read} wbytes={write}\n")
        (self.unit / "memory.current").write_text("1234\n")
        (self.unit / "memory.peak").write_text("4567\n")
        (self.unit / "memory.swap.current").write_text("0\n")

    def test_measured_rates_and_memory(self):
        self.counters(1000000, 100, 200)
        a = self.sampler.sample()
        self.assertEqual(a["memory_bytes"], 1234)
        self.assertEqual(a["memory_peak_bytes"], 4567)
        self.assertNotIn("cpu_busy_cores", a)
        self.now += 2
        self.counters(4000000, 300, 600)
        b = self.sampler.sample()
        self.assertEqual(b["cpu_busy_cores"], 1.5)
        self.assertEqual(b["io_reported_read_bytes_per_sec"], 100)
        self.assertEqual(b["io_reported_write_bytes_per_sec"], 200)

    def test_missing_before_creation_can_recover(self):
        self.unit.rmdir()
        self.assertEqual(self.sampler.sample(), {})
        self.unit.mkdir()
        self.counters(0, 0, 0)
        self.assertEqual(self.sampler.sample()["cpu_usage_usec"], 0)

    def test_replacement_is_not_sampled(self):
        self.counters(100, 100, 100)
        self.sampler.sample()
        self.unit.rename(self.unit.with_name("retired"))
        self.unit.mkdir()
        self.counters(200, 200, 200)
        self.assertEqual(self.sampler.sample(), {})
        self.assertTrue(self.sampler.closed)

    def test_reset_and_changed_devices_do_not_report_rates(self):
        self.counters(100, 100, 100)
        self.sampler.sample()
        self.now += 1
        self.counters(50, 50, 50)
        (self.unit / "io.stat").write_text("8:1 rbytes=999 wbytes=999\n")
        sample = self.sampler.sample()
        self.assertNotIn("cpu_busy_cores", sample)
        self.assertNotIn("io_reported_read_bytes_per_sec", sample)

    def test_path_and_symlink_rejected(self):
        with self.assertRaises(ValueError):
            JobSampler("../other", self.root)
        self.counters(10, 20, 30)
        path = self.unit / "memory.current"
        path.unlink()
        path.symlink_to(self.unit / "memory.peak")
        self.assertNotIn("memory_bytes", self.sampler.sample())
        self.unit.rename(self.unit.with_name("retired"))
        self.unit.symlink_to(self.unit.with_name("retired"), target_is_directory=True)
        self.assertEqual(JobSampler(self.id, self.root).sample(), {})

    def test_invalid_counters_are_missing(self):
        self.counters(100, 100, 100)
        (self.unit / "memory.current").write_text("-1")
        (self.unit / "cpu.stat").write_text("usage_usec 999999999999999999999999")
        (self.unit / "io.stat").write_text("8:0 rbytes=10 rbytes=20 wbytes=0")
        self.now += 1
        result = self.sampler.sample()
        self.assertNotIn("memory_bytes", result)
        self.assertNotIn("cpu_usage_usec", result)
        self.assertNotIn("io_reported_read_bytes_per_sec", result)
