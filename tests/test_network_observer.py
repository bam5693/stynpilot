"""Owner-side passive monitoring; no host networking commands in these tests."""
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from stynpilot.network_observer import Observer

BOOT = "01234567-89ab-cdef-0123-456789abcdef"
SAMPLE = {"schema": 1, "at": 1000, "monotonic": 100,
          "boot_id": BOOT, "complete": True, "interfaces": {}}
REPORT = {"assessment": {"default_route": "unknown"}, "services": {},
          "cached_connectivity": "unknown"}


class ObserverTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.collect = Mock(return_value=REPORT)
        self.observer = Observer(Path(tmp.name), collector=self.collect)
        self.addCleanup(self.observer.stop)

    def test_sample_persisted_and_boot_identity_not_returned(self):
        from stynpilot.network_history import collect_and_record
        with patch("stynpilot.network_observer.collect_and_record",
                   side_effect=lambda history, **kw: collect_and_record(
                       history, sampler=lambda: SAMPLE, **kw)):
            self.assertEqual(self.observer.monitor.tick()["state"], "observed")
        result = self.observer.recent()
        self.assertEqual(len(result["samples"]), 1)
        self.assertNotIn("boot_id", result["samples"][0])
        self.assertEqual(self.observer.history.recent()[0]["boot_id"], BOOT)
        self.assertFalse(result["repair_authorized"])

    def test_shared_lock_and_failure_release(self):
        with self.observer._collection:
            with self.assertRaises(BlockingIOError):
                self.observer.diagnostics()
            self.assertEqual(self.observer.monitor.tick()["state"], "history_busy")
        self.collect.side_effect = OSError("synthetic")
        with self.assertRaises(OSError):
            self.observer.diagnostics()
        self.collect.side_effect = None
        self.assertEqual(self.observer.diagnostics(), REPORT)

    def test_start_stop_no_duplicate_thread(self):
        entered = threading.Event()
        def worker():
            entered.set()
            self.observer._stop.wait()
        with patch.object(self.observer, "_run", side_effect=worker):
            self.assertTrue(self.observer.start())
            self.assertTrue(entered.wait(1))
            self.assertFalse(self.observer.start())
            self.assertTrue(self.observer.stop())
            self.assertTrue(self.observer.start())
            self.assertTrue(self.observer.stop())

    def test_history_limit(self):
        for limit in (0, 21, True, "2"):
            with self.assertRaises(ValueError):
                self.observer.recent(limit)


try:
    from mcp.server.fastmcp import FastMCP
    from stynpilot.server import diag_tools, capabilities
    from stynpilot.server.router import AccessDenied
except ImportError:
    FastMCP = None


@unittest.skipIf(FastMCP is None, "MCP SDK not installed")
class HistoryReadTests(unittest.TestCase):
    def setUp(self):
        self.router = Mock()
        self.router.authorize_read.return_value = SimpleNamespace(client="test-client")
        self.observer = Mock()
        self.observer.recent.return_value = {"samples": [], "repair_authorized": False}
        server = FastMCP("test")
        diag_tools.register(server, router=self.router, bearer=lambda: "synthetic",
                            policy=Mock(), network_observer=self.observer)
        self.ops = [capabilities.bridge_tool(t, guarded=frozenset())
                    for t in server._tool_manager.list_tools()]

    def call(self, name="computer_network_history", **args):
        return capabilities.invoke(self.ops, "dtdev_TESTONLYfakeDevice01", name, 1, args)

    def test_history_scope_and_read_only(self):
        op = next(o for o in self.ops if o.name == "computer_network_history")
        self.assertTrue(op.read_only)
        self.assertEqual(op.scope, "health.read")
        self.assertEqual(op.permission, "GREEN")
        self.assertTrue(self.call(limit=5)["ok"])
        self.observer.recent.assert_called_once_with(5)
        self.assertEqual(self.router.authorize_read.call_count, 2)

    def test_bad_limit_and_revoked_scope(self):
        self.assertEqual(self.call(limit=21)["error"], "invalid_network_history_limit")
        self.router.authorize_read.side_effect = AccessDenied()
        self.assertEqual(self.call(), diag_tools.NOT_AUTHORIZED)
        self.observer.recent.assert_not_called()

    def test_diagnostics_uses_owner_observer(self):
        self.observer.diagnostics.return_value = REPORT
        self.assertTrue(self.call("computer_network_diagnostics")["ok"])
        self.observer.diagnostics.assert_called_once_with()
        self.observer.diagnostics.side_effect = BlockingIOError()
        self.assertEqual(self.call("computer_network_diagnostics")["error"],
                         "network_diagnostics_busy")
