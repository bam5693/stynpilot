"""Dev68 SMOKE: every resource-hungry disposable guest scenario is sized from policy and current headroom."""
import unittest
from pathlib import Path

from stynpilot import dev_lab_guest_run, resource_plan
from stynpilot.broker import lab_guest


class FakePolicy:
    def __init__(self, **values):
        self.values = {"lab.guest_memory_mb": 10240, "lab.guest_vcpus": 8, "resources.desktop_reserve_mb": 2048,
                       "resources.cpu_reserve_cores": 2, "lab.guest_disk_gb": 16}
        self.values.update(values)

    def effective(self, key, f=None):
        return self.values[key]


RYZEN = {"cpus": 24, "memory_total_mb": 30950, "memory_available_mb": 28000}
COMMIT = "f" * 40


class GuestSizingTests(unittest.TestCase):
    def test_claimed_paths_confinement_guest_is_sized(self):
        self.assertIn(lab_guest.SCENARIO, lab_guest.SIZED_SCENARIOS)
        self.assertIn(lab_guest.PERFORMANCE_SCENARIO, lab_guest.SIZED_SCENARIOS)
        for scenario in (lab_guest.SCENARIO, lab_guest.PERFORMANCE_SCENARIO):
            vcpus, memory = lab_guest.SCENARIO_MINIMUMS[scenario]
            # the in-guest ledger keeps 2 CPUs back; the minimum must leave room for real probes
            self.assertGreaterEqual(vcpus, 4)
            self.assertGreaterEqual(memory, 4096)
        # unsized scenarios keep the reviewed base guest
        self.assertNotIn(lab_guest.FORGEJO_SCENARIO, lab_guest.SIZED_SCENARIOS)
        self.assertNotIn(lab_guest.RELEASE_SCENARIO, lab_guest.SIZED_SCENARIOS)

    def test_ryzen_gets_full_policy_size(self):
        p = resource_plan.lab_guest_profile(FakePolicy(), RYZEN, minimum=(4, 4096))
        self.assertEqual((p["vcpus"], p["memory_mb"]), (8, 10240))
        self.assertNotIn("disk_gb", p)

    def test_shrinks_to_current_headroom_but_not_below_minimum(self):
        busy = dict(RYZEN, memory_available_mb=9000)          # 9000 - 2048 reserve - 1024 qemu = 5928 -> 5888
        p = resource_plan.lab_guest_profile(FakePolicy(), busy, minimum=(4, 4096))
        self.assertEqual(p["memory_mb"], 5888)
        self.assertLessEqual(p["host_min_available_mb"], 9000)
        with self.assertRaises(resource_plan.GuestTooSmall) as caught:
            resource_plan.lab_guest_profile(FakePolicy(), dict(RYZEN, memory_available_mb=6000), minimum=(4, 4096))
        self.assertEqual(caught.exception.code, "lab_guest_host_memory_below_scenario_minimum")

    def test_small_host_refused_precisely_not_booted(self):
        legacy = {"cpus": 2, "memory_total_mb": 3072, "memory_available_mb": 2800}
        with self.assertRaises(resource_plan.GuestTooSmall) as caught:
            resource_plan.lab_guest_profile(FakePolicy(), legacy, minimum=(4, 4096))
        self.assertEqual(caught.exception.code, "lab_guest_host_cpus_below_scenario_minimum")
        self.assertIsInstance(caught.exception, resource_plan.LedgerError)
        # unknown availability is not shrunk here; lab start's own available-memory check refuses what does not fit
        p = resource_plan.lab_guest_profile(FakePolicy(), {"cpus": 24}, minimum=(4, 4096))
        self.assertEqual(p["host_min_available_mb"], 10240 + 1024 + 2048)

    def test_without_minimum_dev67_behaviour_is_unchanged(self):
        p = resource_plan.lab_guest_profile(FakePolicy(lab__x=1), dict(RYZEN, memory_available_mb=100))
        self.assertEqual((p["vcpus"], p["memory_mb"]), (8, 10240))

    def test_disk_size_is_policy_and_reaches_the_worker(self):
        p = resource_plan.lab_guest_profile(FakePolicy(**{"lab.guest_disk_gb": 64}), RYZEN, minimum=(4, 4096))
        self.assertEqual(p["disk_gb"], 64)
        row = {"commit": COMMIT, "scenario": lab_guest.SCENARIO,
               "guest_profile": {"memory_mb": p["memory_mb"], "vcpus": p["vcpus"], "disk_gb": 64}}
        command = lab_guest.guest_command(row, Path("/tmp/x"), Path("/tmp/img"), 1800, "stynpilot-lab-guest-x.service")
        self.assertEqual(command[-3:], ["10240", "8", "64"])
        self.assertIn("--property=LimitFSIZE=68G", command)
        base = {"commit": COMMIT, "scenario": lab_guest.FORGEJO_SCENARIO}
        command = lab_guest.guest_command(base, Path("/tmp/x"), Path("/tmp/img"), 1800, "stynpilot-lab-guest-x.service")
        self.assertEqual(command[-3:], [COMMIT, lab_guest.FORGEJO_SCENARIO, "1740"])
        default = dict(row, guest_profile={"memory_mb": 10240, "vcpus": 8, "disk_gb": 16})
        command = lab_guest.guest_command(default, Path("/tmp/x"), Path("/tmp/img"), 1800, "u.service")
        self.assertEqual(command[-2:], ["10240", "8"])
        self.assertIn("--property=LimitFSIZE=20G", command)

    def test_profile_record_is_validated(self):
        for bad in ({"memory_mb": 4096, "vcpus": 4, "disk_gb": 4}, {"memory_mb": 4096, "vcpus": 4, "disk_gb": "9"},
                    {"memory_mb": 4096, "vcpus": 4, "host": "/"}):
            with self.assertRaises(lab_guest.GuestError):
                lab_guest._profile({"guest_profile": bad})

    def test_worker_refuses_out_of_bounds_disk(self):
        out = []
        orig = dev_lab_guest_run._result
        dev_lab_guest_run._result = lambda *a: out.append(a)
        try:
            code = dev_lab_guest_run.main(COMMIT, lab_guest.SCENARIO, "600", "4096", "4", "4")
        finally:
            dev_lab_guest_run._result = orig
        self.assertEqual(code, 1)
        self.assertEqual(out[0][4], "invalid guest size")


if __name__ == "__main__":
    unittest.main()
