import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from stynpilot.network_policy import FIELDS, Settings, from_description, register_tunables
from stynpilot.network_observer import Observer


def description(version=1, **values):
    return {"status": "ok", "version": version, "settings": [
        {"key": key, "effective": values.get(key.split(".")[1], default)}
        for key, default, _, _, _ in FIELDS]}


class PolicyContractTests(unittest.TestCase):
    def test_registration_uses_shared_registry_contract(self):
        register, tunable = Mock(), Mock(side_effect=lambda *a, **kw: a)
        register_tunables(register, tunable)
        self.assertEqual(register.call_count, 5)
        self.assertEqual(tunable.call_args_list[0].args,
                         ("network.interval_seconds", "int", 60, "s", (10, 3600), (30, 600)))

    def test_complete_versioned_description(self):
        self.assertEqual(from_description(description()), (1, Settings()))
        self.assertEqual(from_description(description(interval_seconds=120))[1].interval, 120)

    def test_invalid_snapshot_refused(self):
        base = description()
        for snapshot in ({}, {**base, "status": "policy_unreadable"}, {**base, "version": True},
                         {**base, "settings": base["settings"][:-1]},
                         {**base, "settings": base["settings"][:-1] + base["settings"][:1]},
                         description(interval_seconds=5), description(confirm_samples=True),
                         description(interval_seconds=10, diagnostic_budget_seconds=12)):
            with self.subTest(snapshot=snapshot), self.assertRaises(ValueError):
                from_description(snapshot)


class PolicyObserverTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Mock(return_value=description())
        self.collect = Mock(return_value={"schema": 1})
        self.observer = Observer(Path(temp.name), policy_source=self.source, collector=self.collect)
        self.addCleanup(self.observer.stop)

    def test_update_all_limits_on_next_collection(self):
        self.assertTrue(self.observer.refresh_policy())
        self.source.return_value = description(2, interval_seconds=90,
            diagnostic_budget_seconds=8, confirm_samples=4,
            history_samples=200, history_age_seconds=7200)
        self.assertTrue(self.observer.refresh_policy())
        self.assertEqual(self.observer.monitor.interval, 90)
        self.assertEqual(self.observer.monitor.confirm, 4)
        self.assertEqual(self.observer.history.max_samples, 200)
        self.assertEqual(self.observer.history.max_age_seconds, 7200)
        self.observer.diagnostics()
        self.collect.assert_called_once_with(budget_seconds=8)

    def test_unchanged_snapshot_does_not_reset_schedule(self):
        self.assertTrue(self.observer.refresh_policy())
        self.observer.monitor._next = 500
        self.assertTrue(self.observer.refresh_policy())
        self.assertEqual(self.observer.monitor._next, 500)

    def test_busy_does_not_partially_apply(self):
        self.source.return_value = description(2, interval_seconds=120)
        with self.observer._collection:
            self.assertFalse(self.observer.refresh_policy())
        self.assertEqual(self.observer.monitor.interval, 60)
        self.assertTrue(self.observer.refresh_policy())
        self.assertEqual(self.observer.monitor.interval, 120)

    def test_stale_or_invalid_keeps_last_valid_settings(self):
        self.source.return_value = description(2, interval_seconds=120)
        self.assertTrue(self.observer.refresh_policy())
        for bad in (description(1), description(2), description(3, interval_seconds=1)):
            self.source.return_value = bad
            self.assertFalse(self.observer.refresh_policy())
            self.assertEqual(self.observer.monitor.interval, 120)
        self.source.side_effect = OSError("synthetic")
        self.assertFalse(self.observer.refresh_policy())
        self.assertEqual(self.observer.monitor.interval, 120)
