import sys
import unittest

from stynpilot import network_diagnostics as nd


def snapshot():
    return {"complete": True, "interfaces": {"wlan0": {"kind": "wifi", "carrier": True,
                                                      "operstate": "up"}}}


LINK = """Connected to aa:bb:cc:dd:ee:ff (on wlan0)
    SSID: private-network
    freq: 5180
    signal: -58 dBm
    tx bitrate: 866.7 MBit/s VHT-MCS 9
    rx bitrate: 400.0 MBit/s
"""


class NetworkDiagnosticsTests(unittest.TestCase):
    def test_runner_caps_bytes_during_capture(self):
        self.assertIsNone(nd.run_fixed([sys.executable, "-c",
            "import sys; sys.stdout.write('x' * 200000)"], 2))
        reply = nd.run_fixed([sys.executable, "-c",
            "import sys; sys.stdout.write('x' * 65536)"], 2)
        self.assertEqual(reply, (0, "x" * 65536))

    def test_runner_timeout_and_stderr(self):
        self.assertIsNone(nd.run_fixed([sys.executable, "-c",
            "import time; time.sleep(2)"], 0.1))
        self.assertEqual(nd.run_fixed([sys.executable, "-c",
            "import sys; sys.stderr.write('private'); print('ok')"], 2), (0, "ok\n"))

    def test_wireless_metrics_without_identifiers(self):
        row = nd.wifi_link(LINK)
        self.assertEqual(row, {"associated": True, "signal_dbm": -58, "frequency_mhz": 5180,
                               "tx_bitrate_mbps": 866.7, "rx_bitrate_mbps": 400.0})
        self.assertNotIn("private", str(row))
        self.assertNotIn("aa:bb", str(row))

    def test_unassociated_and_missing_are_distinct(self):
        self.assertIs(nd.wifi_link("Not connected.")["associated"], False)
        self.assertIsNone(nd.wifi_link(None)["associated"])
        self.assertIsNone(nd.wifi_link("signal: -50 dBm")["signal_dbm"])

    def test_power_save(self):
        self.assertIs(nd.wifi_power_save("Power save: on\n"), True)
        self.assertIs(nd.wifi_power_save("Power save: off"), False)
        self.assertIsNone(nd.wifi_power_save("unknown"))

    def test_routes_no_gateway_exposure(self):
        self.assertEqual(nd.default_route_interfaces('[{"dst":"default","gateway":"192.0.2.1","dev":"wlan0"}]'), ["wlan0"])
        self.assertEqual(nd.default_route_interfaces("[]"), [])
        self.assertIsNone(nd.default_route_interfaces("bad json"))
        self.assertEqual(nd.default_route_interfaces('[{"dst":"default","type":"blackhole"}]'), [])

    def test_collect_fixed_commands_and_separate_layers(self):
        calls = []
        def run(argv, timeout):
            calls.append(argv)
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 2)
            if argv[-1] == "link":
                return 0, LINK
            if argv[-1] == "power_save":
                return 0, "Power save: on"
            if argv[0].endswith("/ip"):
                return 0, '[{"dst":"default","dev":"wlan0"}]' if "-4" in argv else "[]"
            if argv[0].endswith("/nmcli"):
                return 0, "full"
            return 3, "inactive" if argv[-1] == "cloudflared.service" else "failed"
        report = nd.collect(run=run, sampler=snapshot, monotonic=lambda: 0)
        self.assertTrue(report["interfaces"]["wlan0"]["power_save"])
        self.assertEqual(report["assessment"]["physical_link"], "physical_link_present")
        self.assertEqual(report["assessment"]["default_route"], "present")
        self.assertEqual(report["assessment"]["end_to_end"], "not_probed")
        self.assertEqual(report["assessment"]["root_cause"], "not_established")
        self.assertEqual(report["services"]["cloudflared.service"], "inactive")
        self.assertNotIn("private-network", str(report))
        self.assertNotIn("check", [v for call in calls for v in call])

    def test_unknown_is_not_failure(self):
        report = nd.collect(run=lambda *a: None, sampler=snapshot, monotonic=lambda: 0)
        self.assertEqual(report["assessment"]["default_route"], "unknown")
        self.assertIsNone(report["cached_connectivity"])
        self.assertIsNone(report["interfaces"]["wlan0"]["associated"])

    def test_budget_stops_remaining_commands(self):
        now = [0]
        calls = []
        def run(argv, timeout):
            calls.append(argv)
            now[0] += timeout
            return None
        report = nd.collect(run=run, sampler=snapshot, monotonic=lambda: now[0], budget_seconds=3)
        self.assertEqual(len(calls), 2)
        self.assertTrue(report["budget_exhausted"])
        self.assertIsNone(report["cached_connectivity"])

    def test_bad_budget_refused(self):
        for v in (True, 0, 31, float("nan")):
            with self.assertRaises(ValueError):
                nd.collect(budget_seconds=v)

    def test_invalid_interface_not_passed_to_command(self):
        calls = []
        nd.collect(run=lambda argv, timeout: calls.append(argv), sampler=lambda: {
            "interfaces": {"--help": {"kind": "wifi", "carrier": True},
                           "a;bad": {"kind": "wifi"}}}, monotonic=lambda: 0)
        # Interface names may legally begin with a hyphen in the original sampler;
        # this fixture asserts diagnostics never pass option-shaped names to iw.
        self.assertFalse(any("--help" in a or "a;bad" in a for a in calls))
