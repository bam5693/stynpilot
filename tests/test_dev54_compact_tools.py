"""Dev54: assistants that verified the front door see five tools; nothing else changes."""
import asyncio
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

try:
    import test_runner_tools as fixtures
    from mcp import types
    from mcp.server.auth.middleware.auth_context import AuthenticatedUser, auth_context_var
    from mcp.server.auth.provider import AccessToken
    from stynpilot.server import app
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class CompactToolListTests(unittest.TestCase):
    if create_server is not None:
        call, d, authorize, make_server = (fixtures.RunnerToolTests.call, fixtures.RunnerToolTests.d,
                                           fixtures.RunnerToolTests.authorize, fixtures.RunnerToolTests.make_server)

    def setUp(self):
        fixtures.RunnerToolTests.setUp(self)

    def listed(self, token):
        who = fixtures.Tokens.valid.get(token)
        user = AuthenticatedUser(AccessToken(token=token, client_id=who.client, scopes=sorted(who.scopes))) if who else None
        marker = auth_context_var.set(user)
        try:
            handler = self.server._mcp_server.request_handlers[types.ListToolsRequest]
            result = asyncio.run(handler(types.ListToolsRequest(method="tools/list")))
        finally:
            auth_context_var.reset(marker)
        return {tool.name for tool in result.root.tools}

    def test_claude_sees_the_five_and_others_see_everything(self):
        everything = {tool.name for tool in asyncio.run(self.server.list_tools())}
        self.assertEqual(self.listed("claude"), set(app.COMPACT_TOOLS))
        self.assertEqual(self.listed("chatgpt"), everything)               # not yet verified: unchanged
        self.assertLessEqual(set(app.COMPACT_TOOLS), everything)
        self.assertGreater(len(everything), 60)

    def test_hidden_tools_still_work_by_name_and_through_the_front_door(self):
        self.authorize("app")
        self.assertNotIn("workspace_list", self.listed("claude"))
        direct = self.call("workspace_list", self.d(), "claude")
        self.assertTrue(direct["ok"], direct)
        via = self.call("stynpilot_invoke", self.d(operation="workspace_list", version=1, arguments={}), "claude")
        self.assertEqual(via, direct)
        index = self.call("stynpilot_capabilities", self.d(names_only=True), "claude")["result"]["operations"]
        self.assertIn("workspace_list", {op["name"] for op in index})       # every operation is still discoverable

    def test_unknown_callers_get_the_full_list(self):
        self.assertEqual(self.listed("nobody"), {tool.name for tool in asyncio.run(self.server.list_tools())})


if __name__ == "__main__":
    unittest.main()
