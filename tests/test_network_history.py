import copy
import fcntl
import json
import os
import tempfile
import unittest
from pathlib import Path

from stynpilot.network_history import History, HistoryError, collect_and_record

BOOT = "01234567-89ab-cdef-0123-456789abcdef"


def sample(at=100, carrier=True, boot=BOOT):
    return {"schema": 1, "at": at, "monotonic": at, "boot_id": boot,
            "complete": True, "interfaces": {"wlan0": {
                "kind": "wifi", "ifindex": 4, "carrier": carrier,
                "operstate": "up" if carrier else "down", "link_speed_mbps": None,
                "signal_dbm": -55, "link_quality_raw": 45,
                "counters": {"rx_bytes": 50, "tx_bytes": 60}}}}


class NetworkHistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.history = History(self.folder, max_samples=3, max_age_seconds=60)

    def test_persists_across_instances_and_detects_disconnect(self):
        self.history.record(sample())
        restarted = History(self.folder, max_samples=3)
        result = restarted.record(sample(101, False))
        self.assertEqual(result["changes"]["wlan0"]["link"], "disconnected")
        self.assertEqual(len(restarted.recent()), 2)

    def test_count_and_age_limits(self):
        for at in range(100, 106):
            self.history.record(sample(at))
        self.assertEqual([r["at"] for r in self.history.recent()], [103, 104, 105])
        self.history.record(sample(200))
        self.assertEqual([r["at"] for r in self.history.recent()], [200])

    def test_wall_clock_backward_and_reboot(self):
        self.history.record(sample())
        result = self.history.record(sample(90, False, "11111111-1111-1111-1111-111111111111"))
        self.assertEqual(result["changes"]["wlan0"]["link"], "down")
        self.assertIsNone(result["changes"]["wlan0"]["counter_deltas"])
        self.assertEqual(result["retained"], 2)

    def test_no_arbitrary_fields_or_secrets_persisted(self):
        raw = sample()
        raw["token"] = "synthetic-secret"
        raw["interfaces"]["wlan0"]["ssid"] = "synthetic-private"
        self.history.record(raw)
        data = self.history.path.read_text()
        self.assertNotIn("synthetic", data)
        self.assertEqual(self.history.path.stat().st_mode & 0o777, 0o600)

    def test_corrupt_history_not_overwritten(self):
        self.history.path.write_text("broken")
        self.history.path.chmod(0o600)
        with self.assertRaises(HistoryError):
            self.history.record(sample())
        self.assertEqual(self.history.path.read_text(), "broken")

    def test_symlink_refused(self):
        outside = self.folder / "outside"
        outside.write_text("untouched")
        self.history.path.symlink_to(outside)
        with self.assertRaises(OSError):
            self.history.record(sample())
        self.assertEqual(outside.read_text(), "untouched")

    def test_retention_and_invalid_sample_refused(self):
        for count in (0, True, 2049):
            with self.assertRaises(HistoryError):
                History(self.folder, max_samples=count)
        raw = sample()
        raw["monotonic"] = float("nan")
        with self.assertRaises(HistoryError):
            self.history.record(raw)

    def test_public_state_directory_refused(self):
        self.folder.chmod(0o755)
        with self.assertRaises(HistoryError):
            self.history.record(sample())
        self.folder.chmod(0o700)

    def test_layer_evidence_persists_and_reports_transitions(self):
        first = sample()
        first["diagnostics"] = {"assessment": {"default_route": "present"},
            "cached_connectivity": "full", "services": {"tailscaled.service": "active"},
            "private": "synthetic-private"}
        self.history.record(first)
        second = sample(101, False)
        second["diagnostics"] = {"assessment": {"default_route": "absent"},
            "cached_connectivity": "limited", "services": {"tailscaled.service": "failed"}}
        result = History(self.folder).record(second)
        self.assertEqual([e["kind"] for e in result["layer_changes"]],
                         ["default_route_changed", "cached_connectivity_changed", "service_state_changed"])
        self.assertNotIn("synthetic-private", self.history.path.read_text())
        self.assertEqual(self.history.recent()[-1]["diagnostics"]["services"]["tailscaled.service"], "failed")

    def test_unknown_and_reboot_do_not_create_layer_events(self):
        first = sample()
        first["diagnostics"] = {"assessment": {"default_route": "present"},
            "cached_connectivity": "full", "services": {"tailscaled.service": "active"}}
        self.history.record(first)
        second = sample(101)
        second["diagnostics"] = {"assessment": {"default_route": "unknown"},
            "cached_connectivity": "unknown", "services": {}}
        self.assertEqual(self.history.record(second)["layer_changes"], [])
        third = sample(102, boot="11111111-1111-1111-1111-111111111111")
        third["diagnostics"] = first["diagnostics"]
        self.assertEqual(self.history.record(third)["layer_changes"], [])

    def test_one_snapshot_per_record(self):
        calls = []
        def sampler():
            calls.append(1)
            return sample()
        def collector(*, sampler, budget_seconds):
            self.assertEqual(sampler()["at"], 100)
            self.assertEqual(budget_seconds, 3)
            return {"assessment": {"default_route": "present"}}
        result = collect_and_record(self.history, sampler=sampler, collector=collector, budget_seconds=3)
        self.assertEqual(len(calls), 1)
        self.assertEqual(result["sample"]["diagnostics"]["assessment"]["default_route"], "present")

    def test_busy_lock_does_not_block(self):
        lock = self.folder / ".network-history.lock"
        fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.history.record(sample())
        finally:
            os.close(fd)

    def test_symlink_ancestor_refused(self):
        parent = self.folder / "real"
        parent.mkdir(mode=0o700)
        child = parent / "history"
        child.mkdir(mode=0o700)
        alias = self.folder / "alias"
        alias.symlink_to(parent, target_is_directory=True)
        with self.assertRaises(OSError):
            History(alias / "history").record(sample())
        self.assertEqual(list(child.iterdir()), [])

    def test_missing_folder_not_created(self):
        missing = self.folder / "missing"
        with self.assertRaises(FileNotFoundError):
            History(missing).record(sample())
        self.assertFalse(missing.exists())

    def test_hardlinked_history_and_lock_refused(self):
        self.history.record(sample())
        alias = self.folder / "history-alias"
        os.link(self.history.path, alias)
        with self.assertRaises(HistoryError):
            self.history.record(sample(101))
        alias.unlink()
        lock = self.folder / ".network-history.lock"
        os.link(lock, self.folder / "lock-alias")
        with self.assertRaises(HistoryError):
            self.history.record(sample(101))

    def test_directory_replacement_does_not_redirect_transaction(self):
        original = self.folder / "original"
        original.mkdir(mode=0o700)
        moved = self.folder / "moved"
        history = History(original)
        history.record(sample())
        with history._locked() as directory:
            original.rename(moved)
            original.mkdir(mode=0o700)
            rows = history._load(directory)
            history._save(directory, rows + [sample(101)])
        self.assertFalse((original / "network-history.json").exists())
        self.assertEqual(len(History(moved).recent()), 2)

    def test_relative_or_parent_path_refused(self):
        for path in ("relative", self.folder / ".." / self.folder.name):
            with self.assertRaises(HistoryError):
                History(path).record(sample())
