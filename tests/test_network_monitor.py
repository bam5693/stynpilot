import unittest

from stynpilot.network_monitor import Monitor, evidence

def sample(at, carrier=False, boot="boot", route="present", cached="full", services=None):
    return {"boot_id": boot, "monotonic": at, "complete": True,
            "interfaces": {"wlan0": {"kind": "wifi", "carrier": carrier}},
            "diagnostics": {"assessment": {"default_route": route},
                            "cached_connectivity": cached, "services": services or {}}}


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.row = sample(0)
        self.calls = 0
        self.failure = None
        self.monitor = Monitor(None, interval=30, budget=5, confirm=3,
                               clock=lambda: self.now, collect=self.collect)

    def collect(self, history, *, budget_seconds):
        self.calls += 1
        self.assertEqual(budget_seconds, 5)
        if self.failure:
            raise self.failure
        return {"sample": self.row}

    def tick(self, at, **kwargs):
        self.now = at
        self.row = sample(at, **kwargs)
        return self.monitor.tick()

    def test_confirmation_and_no_repair_authority(self):
        self.assertEqual(self.tick(0)["consecutive"], 1)
        self.assertEqual(self.tick(30)["consecutive"], 2)
        r = self.tick(60)
        self.assertTrue(r["confirmed_local_symptom"])
        self.assertFalse(r["repair_authorized"])
        self.assertEqual(r["root_cause"], "not_established")
        self.assertEqual(r["end_to_end"], "not_probed")
        self.assertEqual(self.tick(90, carrier=True)["consecutive"], 0)

    def test_due_and_no_catchup_burst(self):
        self.tick(0)
        self.assertEqual(self.tick(1)["state"], "not_due")
        self.assertEqual(self.tick(300)["consecutive"], 1)
        self.assertEqual(self.tick(301)["state"], "not_due")
        self.assertEqual(self.calls, 2)

    def test_busy_history_breaks_confirmation(self):
        self.tick(0)
        self.failure = BlockingIOError()
        self.assertEqual(self.tick(30)["state"], "history_busy")
        self.failure = None
        self.assertEqual(self.tick(60)["consecutive"], 1)

    def test_unknown_and_reboot_break_confirmation(self):
        self.tick(0)
        self.assertEqual(self.tick(30, carrier=None)["consecutive"], 0)
        self.tick(60)
        self.assertEqual(self.tick(90, boot="new")["consecutive"], 1)

    def test_different_symptoms_break_confirmation(self):
        self.tick(0)
        r = self.tick(30, carrier=True, route="absent")
        self.assertEqual(r["symptom"], "default_route_absent")
        self.assertEqual(r["consecutive"], 1)

    def test_cached_and_service_are_distinct(self):
        self.assertEqual(evidence(sample(0, True, cached="limited")), "cached_connectivity_degraded")
        self.assertEqual(evidence(sample(0, True, services={"tailscaled.service": "failed"})),
                         "tunnel_service_failed:tailscaled.service")
        self.assertEqual(evidence(sample(0, True, cached="unknown")), "unknown")

    def test_incomplete_link_inventory_is_not_all_links_down(self):
        row = sample(0)
        row["complete"] = False
        self.assertEqual(evidence(row), "unknown")

    def test_reconfigure_and_single_flight(self):
        self.tick(0)
        self.monitor._lock.acquire()
        try:
            self.assertEqual(self.monitor.tick()["state"], "busy")
            self.assertFalse(self.monitor.configure(interval=45, budget=5, confirm=2))
        finally:
            self.monitor._lock.release()
        self.assertTrue(self.monitor.configure(interval=45, budget=5, confirm=2))
        self.assertEqual(self.tick(1)["consecutive"], 1)
        self.assertTrue(self.tick(46)["confirmed_local_symptom"])

    def test_invalid_settings(self):
        for interval, budget, confirm in [(0, 1, 2), (10, 10, 2), (60, 31, 2), (60, 5, 1), (True, 5, 2)]:
            with self.assertRaises(ValueError):
                self.monitor.configure(interval=interval, budget=budget, confirm=confirm)

    def test_invalid_sample_timestamp_does_not_poison_next_tick(self):
        self.tick(0)
        self.now = 30
        self.row = sample("bad")
        self.assertEqual(self.monitor.tick()["consecutive"], 0)
        self.assertEqual(self.tick(60)["consecutive"], 1)

    def test_backward_clock_resets(self):
        self.tick(30)
        self.tick(60)
        self.assertEqual(self.tick(1)["consecutive"], 1)
