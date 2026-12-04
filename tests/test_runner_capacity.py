"""Pure resource-policy tests; no host mutation."""
import unittest
from stynpilot import runner_capacity as c


class CapacityTests(unittest.TestCase):
    def facts(self, memory=12, cpus=24, load=1):
        return {"available_bytes": memory * c.GIB, "cpus": cpus, "load1": load}

    def test_pool_names_are_distinct_and_bounded(self):
        self.assertEqual(c.pool_names("stynpilot-run", 6),
                         ["stynpilot-run"] + ["stynpilot-run-%d" % i for i in range(2, 7)])
        for slots in (0, 1, 7, -1, True, 3.5):
            with self.assertRaises(ValueError):
                c.pool_names("stynpilot-run", slots)

    def test_capacity_scales_with_memory_and_cpu(self):
        self.assertIsNone(c.admission(self.facts(), [2048] * 3, 2048, slots=6))
        self.assertEqual(c.admission(self.facts(), [2048] * 4, 2048, slots=6),
                         "host_memory_budget_low")
        self.assertIsNone(c.admission(self.facts(24), [2048] * 5, 2048, slots=6))
        self.assertEqual(c.admission(self.facts(24), [2048] * 6, 2048, slots=6),
                         "too_many_jobs_running")
        self.assertEqual(c.admission(self.facts(24, 4), [2048], 2048, slots=6), "host_cpu_busy")

    def test_reserve_and_pressure_fail_closed(self):
        self.assertEqual(c.admission({}, [], 1024, slots=6), "host_resources_unreadable")
        self.assertEqual(c.admission(self.facts(2), [], 512, slots=6), "host_memory_budget_low")
        self.assertEqual(c.admission(dict(self.facts(), memory_pressure_avg10=21), [], 512, slots=6),
                         "host_memory_pressure")
        self.assertEqual(c.admission(self.facts(load=24), [], 512, slots=6), "host_cpu_busy")
        self.assertEqual(c.admission(self.facts(), [0], 512, slots=6), "runner_memory_budget_invalid")
        self.assertEqual(c.admission(self.facts(load=float("nan")), [], 512, slots=6),
                         "host_resources_unreadable")

    def test_pressure_gate_hysteresis_and_preview(self):
        gate = c.PressureGate()
        self.assertIsNone(gate.check({}))
        self.assertEqual(gate.check({"io_pressure_avg10": 26}), "host_io_pressure")
        self.assertIsNone(gate.check({"io_pressure_avg10": 15}))
        self.assertEqual(gate.check({"io_pressure_avg10": 26}, update=True), "host_io_pressure")
        self.assertEqual(gate.check({"io_pressure_avg10": 15}, update=True), "host_io_pressure")
        self.assertEqual(gate.check({}, update=True), "host_io_pressure")
        self.assertIsNone(gate.check({"io_pressure_avg10": 9}))
        self.assertEqual(gate.check({"io_pressure_avg10": 15}), "host_io_pressure")
        self.assertIsNone(gate.check({"io_pressure_avg10": 9}, update=True))
        self.assertIsNone(gate.check({"io_pressure_avg10": 15}))

    def test_memory_and_io_pressure_are_independent(self):
        gate = c.PressureGate()
        self.assertEqual(gate.check({"memory_pressure_avg10": 21, "io_pressure_avg10": 30}, update=True),
                         "host_memory_pressure")
        self.assertEqual(gate.check({"memory_pressure_avg10": 15, "io_pressure_avg10": 0}, update=True),
                         "host_memory_pressure")
        self.assertIsNone(gate.check({"memory_pressure_avg10": 10}, update=True))
        self.assertEqual(gate.check({"io_pressure_avg10": float("nan")}, update=True), "host_io_pressure")
        self.assertEqual(gate.check({"io_pressure_avg10": -1}, update=True), "host_io_pressure")
        self.assertIsNone(gate.check({"io_pressure_avg10": 0}, update=True))

    def test_every_identity_must_have_a_successful_bound_probe(self):
        names = c.pool_names("stynpilot-run", 6)
        ids = [[100+i, 200+i] for i in range(6)]
        checks = [{"probe": name, "decoy": names[(i+1)%6], "ok": True}
                  for i, name in enumerate(names)]
        state = {"pool_accounts": names, "pool_ids": ids, "slot_checks": checks}
        self.assertTrue(c.verified_pool(state, names, ids))
        self.assertFalse(c.verified_pool(dict(state, slot_checks=checks[:-1]), names, ids))
        self.assertFalse(c.verified_pool(dict(state, slot_checks=None), names, ids))
        failed = [dict(check) for check in checks]
        failed[2]["ok"] = False
        self.assertFalse(c.verified_pool(dict(state, slot_checks=failed), names, ids))
        self.assertFalse(c.verified_pool(state, names, ids[:-1]+[[999,999]]))
        duplicate = ids[:-1]+[ids[0]]
        self.assertFalse(c.verified_pool(dict(state, pool_ids=duplicate), names, duplicate))

    def test_adaptive_quota_bounds_and_headroom(self):
        self.assertEqual(c.cpu_quota(self.facts(), [], "pytest"), 400)
        self.assertEqual(c.cpu_quota(self.facts(), [], "git-status"), 200)
        self.assertEqual(c.cpu_quota(self.facts(cpus=8), [400], "pytest"), 200)
        self.assertEqual(c.cpu_quota(self.facts(cpus=4, load=0), [], "pytest"), 200)
        self.assertIsNone(c.cpu_quota(self.facts(cpus=4), [200], "pytest"))
        self.assertIsNone(c.cpu_quota(self.facts(load=23), [], "pytest"))
        self.assertIsNone(c.cpu_quota(self.facts(), [3300], "pytest"))       # Dev67: above the 32-core hard cap
        self.assertIsNone(c.cpu_quota({}, [], "pytest"))

    def test_disk_reserve_covers_entire_pool(self):
        self.assertEqual(c.disk_floors(3*c.GIB), (6*c.GIB, 4*c.GIB))
        self.assertEqual(c.disk_floors(9*c.GIB+1), (12*c.GIB, 10*c.GIB))
