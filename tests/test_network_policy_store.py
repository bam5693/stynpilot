"""Integration of passive observation with the real Dev67 policy store."""
import tempfile
import unittest
from pathlib import Path

from stynpilot.network_policy import FIELDS, from_description
from stynpilot.runtime_policy import PolicyStore, PolicyError


class NetworkStoreTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = PolicyStore(Path(directory.name) / "policy.json")

    def apply(self, values, version):
        return self.store.apply(values, actor="test-assistant", expected_version=version)

    def envelope(self, values, version):
        return self.store.set_envelope(values, approval="a"*32, expected_version=version)

    def test_registered_real_store(self):
        snapshot = self.store.describe(category="network")
        self.assertEqual({x["key"] for x in snapshot["settings"]}, {x[0] for x in FIELDS})
        self.assertEqual(from_description(snapshot)[1].interval, 60)
        self.apply({"network.interval_seconds": 120}, 0)
        self.assertEqual(from_description(self.store.describe(category="network"))[1].interval, 120)

    def test_invalid_combination_refused_atomically(self):
        self.envelope({"network.interval_seconds": [10, 600]}, 0)
        changes = {"network.interval_seconds": 10}
        preview = self.store.preview(changes)
        self.assertFalse(preview["would_apply"])
        with self.assertRaises(PolicyError):
            self.apply(changes, 1)
        self.assertEqual(self.store.describe(category="network")["version"], 1)
        self.apply({**changes, "network.diagnostic_budget_seconds": 8}, 1)
        self.assertEqual(from_description(self.store.describe(category="network"))[1].budget, 8)
        with self.assertRaises(PolicyError):
            self.store.reset(["network.diagnostic_budget_seconds"], actor="test-assistant", expected_version=2)

    def test_owner_envelope_cannot_force_invalid_pair(self):
        with self.assertRaises(PolicyError):
            self.envelope({"network.interval_seconds": [10, 10]}, 0)
        self.assertEqual(self.store.describe(category="network")["version"], 0)

    def test_rollback_restores_valid_pair(self):
        self.envelope({"network.interval_seconds": [10, 600]}, 0)
        self.apply({"network.interval_seconds": 10, "network.diagnostic_budget_seconds": 8}, 1)
        self.store.rollback(0, actor="test-assistant", expected_version=2)
        _, settings = from_description(self.store.describe(category="network"))
        self.assertEqual((settings.interval, settings.budget), (60, 12))
