import tempfile
import unittest
from pathlib import Path

from stynpilot.job_telemetry import HostSampler, Summary


class HostTelemetryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "pressure").mkdir()
        self.sampler = HostSampler(self.root, self.root / "sys")
        (self.root / "meminfo").write_text(
            "MemTotal: 1000 kB\nMemAvailable: 750 kB\nSwapTotal: 100 kB\nSwapFree: 80 kB\n")
        (self.root / "pressure" / "memory").write_text("some avg10=1.25 avg60=0 total=3\n")
        (self.root / "pressure" / "io").write_text("some avg10=2.5 avg60=0 total=4\n")

    def cpu(self, row):
        (self.root / "stat").write_text("cpu " + row + "\n")

    def test_counter_deltas_and_missing_first_cpu(self):
        self.cpu("100 0 100 800 0 0 0 0 50 0")
        first = self.sampler.sample()
        self.assertNotIn("cpu_busy_percent", first)
        self.assertEqual(first["memory_used_percent"], 25)
        self.assertEqual(first["swap_used_percent"], 20)
        self.assertEqual(first["io_pressure_avg10"], 2.5)
        self.cpu("120 0 110 860 10 0 0 0 65 0")
        second = self.sampler.sample()
        self.assertEqual(second["cpu_busy_percent"], 30)
        self.assertEqual(second["cpu_iowait_percent"], 10)

    def test_missing_and_reset_counters_do_not_fake_cpu(self):
        self.cpu("100 0 100 800 0 0 0 0")
        self.sampler.sample()
        self.cpu("1 0 1 8 0 0 0 0")
        self.assertNotIn("cpu_busy_percent", self.sampler.sample())
        self.cpu("garbage")
        self.assertNotIn("cpu_busy_percent", self.sampler.sample())
        self.cpu("10 0 10 80 0 0 0 0")
        self.assertNotIn("cpu_busy_percent", self.sampler.sample())

    def test_disk_throughput_excludes_partitions_and_virtual_devices(self):
        sysroot = self.root / "sys"
        (sysroot / "block" / "sda" / "device").mkdir(parents=True)
        (sysroot / "block" / "dm-0").mkdir()
        now = [10]
        sampler = HostSampler(self.root, sysroot, clock=lambda: now[0])
        def diskstats(read, written, minor=0):
            (self.root / "diskstats").write_text(
                f"8 {minor} sda 1 0 {read} 0 1 0 {written} 0\n"
                "8 1 sda1 1 0 9999 0 1 0 9999 0\n"
                "253 0 dm-0 1 0 9999 0 1 0 9999 0\n")
        diskstats(100, 200)
        first = sampler.sample()
        self.assertNotIn("physical_disk_read_bytes_per_sec", first)
        self.assertGreaterEqual(first["root_filesystem_available_bytes"], 0)
        now[0] = 12
        diskstats(120, 240)
        second = sampler.sample()
        self.assertEqual(second["physical_disk_read_bytes_per_sec"], 5120)
        self.assertEqual(second["physical_disk_write_bytes_per_sec"], 10240)
        now[0] = 14
        diskstats(1, 1)
        self.assertNotIn("physical_disk_read_bytes_per_sec", sampler.sample())
        now[0] = 16
        diskstats(10, 10, minor=2)
        self.assertNotIn("physical_disk_read_bytes_per_sec", sampler.sample())

    def test_invalid_pressure_and_memory_are_missing(self):
        (self.root / "meminfo").write_text("MemTotal: 100 kB\nMemAvailable: 110 kB\n")
        (self.root / "pressure" / "io").write_text("some avg10=nan\n")
        values = self.sampler.sample()
        self.assertNotIn("memory_used_percent", values)
        self.assertNotIn("io_pressure_avg10", values)
        self.assertNotIn("temperature_c", values)


class SummaryTests(unittest.TestCase):
    def test_online_summary_and_missing_values(self):
        report = Summary()
        report.add({"memory_used_percent": 20, "unknown": 123})
        report.add({"memory_used_percent": 40, "cpu_busy_percent": 10})
        report.add({"memory_used_percent": 60, "cpu_busy_percent": float("nan")})
        values = report.report()
        self.assertEqual(values["samples"], 3)
        self.assertEqual(values["metrics"]["memory_used_percent"],
                         {"count": 3, "first": 20, "mean": 40, "peak": 60, "missing": 0})
        self.assertEqual(values["metrics"]["cpu_busy_percent"],
                         {"count": 1, "first": 10, "mean": 10, "peak": 10, "missing": 2})
        self.assertEqual(values["metrics"]["temperature_c"]["missing"], 3)
        self.assertNotIn("unknown", values["metrics"])

    def test_report_is_copy_and_invalid_samples_ignored(self):
        report = Summary()
        report.add({"cpu_busy_percent": True, "memory_used_percent": 101})
        self.assertEqual(report.report()["metrics"]["cpu_busy_percent"]["count"], 0)
        report.add({"cpu_busy_percent": 30})
        report.report()["metrics"]["cpu_busy_percent"]["peak"] = 99
        self.assertEqual(report.report()["metrics"]["cpu_busy_percent"]["peak"], 30)
