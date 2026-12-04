"""Dev67: the local model service is sized from policy + hardware and its launch stays bounded and exact."""
import tempfile
import unittest
from pathlib import Path

from stynpilot import local_ai_readiness, resource_plan, runtime_policy
from stynpilot.broker import ollama_runtime

RYZEN = {"cpus": 24, "memory_total_mb": 31800, "root_free_mb": 800000}
BIG = {"cpus": 32, "memory_total_mb": 65536, "root_free_mb": 800000}
ROOT = Path("/var/lib/stynpilot-runtimes/ollama")
EXE = str(ROOT / ("a" * 64) / "bin" / "ollama")


class LocalAISizingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.policy = runtime_policy.PolicyStore(Path(self.tmp.name) / "runtime-policy.json")

    def test_ryzen_auto_equals_the_reviewed_fixed_limits(self):
        # The measured total (32 GB installed minus firmware/graphics) still gives the reviewed 7G/9G/400%.
        for total in (31488, 31800, 32768):
            limits = resource_plan.local_ai_limits(self.policy, {**RYZEN, "memory_total_mb": total})
            self.assertEqual(resource_plan.local_ai_properties(limits), ollama_runtime.LIMITS, total)
        self.assertEqual(ollama_runtime.start_argv(EXE, limits), ollama_runtime.start_argv(EXE))

    def test_upgrade_scales_inside_the_envelope(self):
        limits = resource_plan.local_ai_limits(self.policy, BIG)
        self.assertEqual(limits["memory_max_mb"], 16384)          # 9/32 of 64 GiB = 18 GiB, clamped to envelope
        self.assertEqual(limits["cpu_cores"], 5)
        self.assertLess(limits["memory_high_mb"], limits["memory_max_mb"])

    def test_unknown_facts_keep_reviewed_values(self):
        limits = resource_plan.local_ai_limits(self.policy, {})
        self.assertEqual(resource_plan.local_ai_properties(limits), ollama_runtime.LIMITS)
        ceilings = resource_plan.local_ai_ceilings({})
        self.assertEqual((ceilings["memory"], ceilings["high"], ceilings["cpu"]),
                         (local_ai_readiness.MAX_MEMORY, local_ai_readiness.MAX_HIGH, local_ai_readiness.MAX_CPU))

    def test_launch_accepts_policy_sized_argv_within_ceilings_only(self):
        ceilings = resource_plan.local_ai_ceilings(BIG)
        sized = resource_plan.local_ai_limits(self.policy, BIG)
        argv = ollama_runtime.start_argv(EXE, sized)
        self.assertTrue(ollama_runtime.launch_allowed(argv, ceilings=ceilings))
        self.assertEqual(ollama_runtime.sized_limits(argv, ceilings=ceilings), sized)
        # The same argv on a small machine exceeds its ceiling and is refused.
        self.assertFalse(ollama_runtime.launch_allowed(argv, ceilings=resource_plan.local_ai_ceilings({})))
        # Swap on, extra property, unbounded CPU or a changed executable path: refused.
        for bad in ([a.replace("MemorySwapMax=0", "MemorySwapMax=1G") for a in argv],
                    argv[:3] + ["--property=CPUQuota="] + argv[3:],
                    [a.replace("CPUQuota=500%", "CPUQuota=9900%") for a in argv],
                    argv[:-2] + ["/tmp/ollama", "serve"]):
            self.assertFalse(ollama_runtime.launch_allowed(bad, ceilings=ceilings), bad)
        self.assertTrue(ollama_runtime.launch_allowed(ollama_runtime.start_argv(EXE)))

    def test_readiness_ceilings_scale_but_stay_bounded(self):
        values = {"memory.high": b"%d" % (12 << 30), "memory.max": b"%d" % (16 << 30), "memory.swap.max": b"0",
                  "pids.max": b"128", "cpu.max": b"500000 100000", "memory.current": b"1"}
        legacy, _ = local_ai_readiness.evaluate_limits(values)
        self.assertFalse(legacy["memory_max"])                   # the reviewed fixed ceiling still applies by default
        scaled, _ = local_ai_readiness.evaluate_limits(values, resource_plan.local_ai_ceilings(BIG))
        self.assertTrue(all(scaled.values()))
        values["memory.swap.max"] = b"max"
        self.assertFalse(local_ai_readiness.evaluate_limits(values, resource_plan.local_ai_ceilings(BIG))[0][
            "swap_disabled"])

    def test_local_ai_books_the_shared_ledger(self):
        book = resource_plan.ledger_for(Path(self.tmp.name) / "runtime-policy.json")
        limits = resource_plan.local_ai_limits(self.policy, RYZEN)
        book.reserve("local_ai", "ollama", cpus=limits["cpu_cores"], memory_mb=limits["memory_max_mb"], f=RYZEN)
        self.assertEqual(book.view()["by_family"]["local_ai"], 1)
        with self.assertRaises(resource_plan.LedgerError) as caught:
            book.reserve("lab", "big", cpus=2, memory_mb=21000, f=RYZEN)
        self.assertEqual(caught.exception.code, "host_memory_budget_full")


if __name__ == "__main__":
    unittest.main()
