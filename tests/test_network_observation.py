import tempfile
import unittest
from pathlib import Path

from stynpilot import network_observation as net

BOOT = "01234567-89ab-cdef-0123-456789abcdef"


class NetworkObservationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sys = self.root / "sys"
        self.proc = self.root / "proc"
        self.dev = self.sys / "class/net/wlan0"
        (self.dev / "device").mkdir(parents=True)
        (self.dev / "wireless").mkdir()
        self.write(self.proc / "sys/kernel/random/boot_id", BOOT)
        self.write(self.dev / "ifindex", "3")
        self.write(self.dev / "carrier", "1")
        self.write(self.dev / "operstate", "up")
        self.write(self.dev / "speed", "-1")
        self.write(self.dev / "statistics/rx_bytes", "50")
        self.write(self.dev / "statistics/tx_bytes", "70")
        self.write(self.proc / "net/wireless", "wlan0: 0000 45. -55. -90. 0 0 0 0 0 0\n")

    def write(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)

    def sample(self, at):
        return net.sample(sys_root=self.sys, proc_root=self.proc,
                          monotonic=lambda: at, clock=lambda: 100 + at)

    def test_idle_traffic_does_not_mean_disconnect(self):
        a, b = self.sample(1), self.sample(3)
        row = net.compare(a, b)["wlan0"]
        self.assertEqual(row["link"], "up")
        self.assertEqual(row["rx_bytes_per_s"], 0)
        self.assertEqual(row["tx_bytes_per_s"], 0)
        self.assertEqual(a["interfaces"]["wlan0"]["signal_dbm"], -55)
        self.assertIsNone(a["interfaces"]["wlan0"]["link_speed_mbps"])

    def test_real_carrier_transition(self):
        a = self.sample(1)
        self.write(self.dev / "carrier", "0")
        b = self.sample(2)
        self.assertEqual(net.compare(a, b)["wlan0"]["link"], "disconnected")
        self.write(self.dev / "carrier", "1")
        self.assertEqual(net.compare(b, self.sample(3))["wlan0"]["link"], "reconnected")

    def test_missing_and_reset_counters_are_not_zero(self):
        a = self.sample(1)
        self.write(self.dev / "statistics/rx_bytes", "1")
        (self.dev / "statistics/tx_bytes").unlink()
        row = net.compare(a, self.sample(2))["wlan0"]
        self.assertIsNone(row["rx_bytes_per_s"])
        self.assertIsNone(row["tx_bytes_per_s"])
        self.assertEqual(row["link"], "up")

    def test_reboot_or_interface_recreation_breaks_comparison(self):
        a = self.sample(1)
        self.write(self.dev / "ifindex", "4")
        self.assertIsNone(net.compare(a, self.sample(2))["wlan0"]["counter_deltas"])
        self.write(self.dev / "ifindex", "3")
        self.write(self.proc / "sys/kernel/random/boot_id", "11111111-1111-1111-1111-111111111111")
        self.assertIsNone(net.compare(a, self.sample(2))["wlan0"]["counter_deltas"])

    def test_missing_carrier_is_unknown(self):
        a = self.sample(1)
        (self.dev / "carrier").unlink()
        self.assertEqual(net.compare(a, self.sample(2))["wlan0"]["link"], "unknown")

    def test_malformed_metrics_and_invalid_counter(self):
        self.assertEqual(net.wireless_metrics("wlan0: 0 nan -40. -90."), {})
        self.assertIsNone(net._uint("18446744073709551616"))
        self.assertEqual(net.wireless_metrics("wlan0: 0 40. 255. -90.")["wlan0"]["signal_dbm"], None)

    def test_unavailable_inventory_is_explicit(self):
        result = net.sample(sys_root=self.root / "missing", proc_root=self.proc)
        self.assertFalse(result["complete"])
        self.assertEqual(result["interfaces"], {})
