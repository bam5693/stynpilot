"""Network diagnostics through the existing scoped MCP read boundary."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

try:
    from mcp.server.fastmcp import FastMCP
    from stynpilot.server import diag_tools, capabilities
    from stynpilot.server.router import AccessDenied
except ImportError:
    FastMCP = None

DEVICE = "dtdev_TESTONLYfakeDevice01"
NAME = "computer_network_diagnostics"


@unittest.skipIf(FastMCP is None, "MCP SDK not installed")
class NetworkReadToolTests(unittest.TestCase):
    def setUp(self):
        self.router = Mock()
        self.router.authorize_read.return_value = SimpleNamespace(client="test-client")
        self.bearer = Mock(return_value="synthetic")
        self.server = FastMCP("test")
        diag_tools.register(self.server, router=self.router, bearer=self.bearer,
                            policy=Mock(), limiter=diag_tools.RateLimit(per_minute=5))
        self.tool = next(t for t in self.server._tool_manager.list_tools() if t.name == NAME)
        self.op = capabilities.bridge_tool(self.tool, guarded=frozenset())
        self.collect = Mock(return_value={"schema": 1, "assessment": {
            "root_cause": "not_established", "end_to_end": "not_probed"}})
        p = patch.object(diag_tools.network_diagnostics, "collect", self.collect)
        p.start()
        self.addCleanup(p.stop)

    def call(self, **kwargs):
        return capabilities.invoke([self.op], DEVICE, NAME, 1, kwargs)

    def test_green_read_only_operation_and_authorization_before_after(self):
        self.assertTrue(self.op.read_only)
        self.assertEqual(self.op.permission, "GREEN")
        self.assertEqual(self.op.scope, "health.read")
        result = self.call()
        self.assertTrue(result["ok"])
        self.assertEqual(result["result"]["assessment"]["end_to_end"], "not_probed")
        self.assertEqual(self.router.authorize_read.call_count, 2)
        self.collect.assert_called_once_with()

    def test_wrong_device_and_revocation(self):
        self.router.authorize_read.side_effect = AccessDenied()
        self.assertEqual(self.call(), diag_tools.NOT_AUTHORIZED)
        self.collect.assert_not_called()
        self.router.authorize_read.side_effect = [SimpleNamespace(client="test-client"), AccessDenied()]
        self.assertEqual(self.call(), diag_tools.NOT_AUTHORIZED)
        self.collect.assert_called_once_with()

    def test_missing_bearer_and_unknown_arguments(self):
        self.bearer.return_value = None
        self.assertEqual(self.call(), diag_tools.NOT_AUTHORIZED)
        self.bearer.return_value = "synthetic"
        self.assertEqual(self.call(command="not-supported")["error"], "capability_arguments_invalid")
        self.collect.assert_not_called()

    def test_rate_limit(self):
        for _ in range(5):
            self.assertTrue(self.call()["ok"])
        self.assertEqual(self.call()["error"], "rate_limited_try_again_in_a_minute")
        self.assertEqual(self.collect.call_count, 5)

    def test_global_single_flight_and_lock_release(self):
        seen = []
        def reentrant():
            seen.append(self.call())
            return {"schema": 1}
        self.collect.side_effect = reentrant
        self.assertTrue(self.call()["ok"])
        self.assertEqual(seen[0]["error"], "network_diagnostics_busy")
        self.collect.side_effect = RuntimeError("synthetic")
        self.assertEqual(self.call()["error"], "temporarily_unavailable")
        self.collect.side_effect = None
        self.assertTrue(self.call()["ok"])
