"""Dev61: confirmed defects from ChatGPT's Dev60 live testing."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

try:
    import test_runner_tools as fixtures
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None

PRIVATE = "dev56test-dev-" + "b" * 32


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class ToolchainWorkspaceTests(unittest.TestCase):
    if create_server is not None:
        call, d, make_server = (fixtures.RunnerToolTests.call, fixtures.RunnerToolTests.d,
                                fixtures.RunnerToolTests.make_server)

    def setUp(self):
        fixtures.RunnerToolTests.setUp(self)
        (self.projects / PRIVATE).mkdir()
        (self.projects / PRIVATE / "package.json").write_text('{"name": "x", "version": "1.0.0"}')
        self.mine = ["app", PRIVATE]
        original = self.broker.runner

        def runner(call, args=None):
            if call == "status":                       # computed without a client: no private folders
                return {"enabled": True, "gate_open": True, "workspaces": ["app"]}
            if call == "workspaces":
                self.broker.calls.append((call, dict(args or {})))
                return {"workspaces": [{"name": w, "enrolled_at": 1} for w in self.mine]}
            return original(call, args)
        self.broker.runner = runner
        self.server = self.make_server()

    def detect(self, workspace):
        return self.call("stynpilot_invoke", self.d(operation="toolchain.detect", version=1,
                                                     arguments={"workspace": workspace}), "claude")

    def test_toolchain_detect_works_in_the_callers_private_workspace(self):
        result = self.detect(PRIVATE)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["result"]["workspace"], PRIVATE)
        asked = [a for c, a in self.broker.calls if c == "workspaces"]
        self.assertTrue(asked and all(a.get("client") for a in asked))

    def test_a_workspace_the_caller_cannot_see_is_refused(self):
        self.mine = ["app"]
        result = self.detect(PRIVATE)
        self.assertFalse(result["ok"])
        self.assertIn("workspace_not_authorized", str(result))


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class Dev61OperationTests(unittest.TestCase):
    if create_server is not None:
        call, d, make_server = (fixtures.RunnerToolTests.call, fixtures.RunnerToolTests.d,
                                fixtures.RunnerToolTests.make_server)

    def setUp(self):
        import tempfile
        from stynpilot import monitoring
        fixtures.RunnerToolTests.setUp(self)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.monitor = monitoring.Monitor(folder.name, run=lambda argv, timeout=10: (0, "active\n", ""),
                                          snapshot=lambda: {"disk_used_percent": 97.0}, uid=1000,
                                          reboot_flag=os.path.join(folder.name, "none"))

    def invoke(self, operation, arguments=None, tool="stynpilot_invoke"):
        return self.call(tool, self.d(operation=operation, version=1, arguments=arguments or {}), "claude")

    def test_alerts_are_readable_and_a_check_can_be_run_now(self):
        self.server = self.make_server(monitor=self.monitor)
        checked = self.invoke("monitor.check")
        self.assertTrue(checked["ok"], checked)
        self.assertEqual(checked["result"]["pass"]["new"], ["disk.full"])
        alerts = self.invoke("monitor.alerts", tool="stynpilot_read")
        self.assertTrue(alerts["ok"], alerts)
        self.assertEqual(alerts["result"]["active"][0]["id"], "disk.full")

    def test_without_a_monitor_the_answer_says_so(self):
        self.server = self.make_server()
        self.assertIn("monitor_unavailable", str(self.invoke("monitor.alerts", tool="stynpilot_read")))

    def test_usb_games_and_launch_refusals_are_reachable(self):
        self.server = self.make_server()
        self.assertTrue(self.invoke("usb.devices", tool="stynpilot_read")["ok"])
        games = self.invoke("games.status", tool="stynpilot_read")
        self.assertTrue(games["ok"], games)
        self.assertFalse(games["result"]["library_found"])
        self.assertIn("steam_library_not_found", str(self.invoke("games.launch", {"appid": "570"})))
        self.assertFalse(self.invoke("usb.eject", {"device": "../sda"})["ok"])

    def test_the_new_operations_are_published_with_their_permissions(self):
        self.server = self.make_server()
        listed = self.call("stynpilot_capabilities", self.d(names_only=True), "claude")["result"]["operations"]
        found = {op["name"]: (op["permission"], op["read_only"]) for op in listed}
        self.assertEqual(found["monitor.alerts"], ("GREEN", True))
        self.assertEqual(found["usb.devices"], ("GREEN", True))
        self.assertEqual(found["games.status"], ("GREEN", True))
        self.assertEqual(found["usb.eject"], ("GREEN", False))
        self.assertEqual(found["games.launch"], ("GREEN", False))
        self.assertEqual(found["power.request-button"], ("YELLOW", False))


if __name__ == "__main__":
    unittest.main()
