"""Dev53: the stable front door (stynpilot_capabilities / stynpilot_read / stynpilot_invoke) covers every tool.

Every registered MCP tool other than the front door is also an operation with exactly the tool's name. These tests
prove that before any legacy tool is ever removed from the tool list:
- coverage: every registered tool (production-like server: diagnostics, runner, task board, archives) is an operation;
- same code path: the bridge calls the tool's own registered function with exactly the arguments the MCP SDK passes;
- same authorization: a stranger and a health-only token are refused identically, with no installer call;
- same behavior: results are identical through the old tool and the front door, approvals still go to the owner;
- labels: YELLOW for owner-approval requests, the propose scope for every tool the step-up challenge guards;
- stynpilot_read only runs read-only operations, and the step-up challenge also covers the front door.
"""
import asyncio
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

try:
    import test_runner_tools as fixtures
    from test_runner_tools import DEVICE
    from mcp.server.auth.middleware.auth_context import AuthenticatedUser, auth_context_var
    from mcp.server.auth.provider import AccessToken
    from stynpilot.server import capabilities
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None


def _sample(schema):
    """The simplest value of each required argument's JSON type (the tools validate contents themselves)."""
    kind = schema.get("type")
    return {"string": "x", "integer": 1, "number": 1, "boolean": False, "array": [], "object": {}}.get(kind, "x")


def _plain(result):
    """Dev67: the front door adds only status/color/next_step to refusals; everything else must be identical."""
    if isinstance(result, dict) and "next_step" in result:
        return {k: v for k, v in result.items() if k not in ("status", "color", "next_step")}
    return result


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class Dev53FrontDoorTests(unittest.TestCase):
    # Borrow the runner fixtures without re-running every RunnerToolTests test here.
    if create_server is not None:
        call, d, authorize, make_server = (fixtures.RunnerToolTests.call, fixtures.RunnerToolTests.d, fixtures.RunnerToolTests.authorize,
                                           fixtures.RunnerToolTests.make_server)

    def setUp(self):
        fixtures.RunnerToolTests.setUp(self)
        from stynpilot import safefs
        from stynpilot.board import Board
        home = self.tmp / "home"
        home.mkdir()
        # The production shape: diagnostics, inventory/service status and the task board registered too.
        self.router.read_inventory = lambda: {"os": "fixture"}
        self.router.read_service_status = lambda software: {"software": software}
        self.board = Board(self.tmp / "state" / "task-board.sqlite3")
        self.server = create_server(
            router=self.router, resource_url=fixtures.AUDIENCE, allowed_hosts=["ryzen.example.test"],
            propose=dict(clients=self.clients, store=self.store, approval_url="https://ryzen.example.test/app",
                         clock=lambda: self.now[0]),
            diag=dict(policy=safefs.Policy(home=str(home), project_roots=[], extra_deny=[])),
            runner=dict(broker=self.broker, projects_dir=str(self.projects), clock=lambda: self.now[0],
                        limiter=self.limiter, lab_probe=self.lab_probe, inference_readiness_probe=self.readiness,
                        inference_worker_lease=__import__("contextlib").nullcontext, task_board=self.board))

    def tools(self):
        return {tool.name: tool for tool in self.server._tool_manager.list_tools()}

    def operations(self):
        return {op.name: op for op in self.server.stynpilot_operations}

    def invoke(self, operation, arguments, token="chatgpt"):
        return self.call("stynpilot_invoke", self.d(operation=operation, version=1, arguments=arguments), token)

    def front(self, name, arguments, token="chatgpt"):
        """A front-door call as the assistant sees it (content parts), for read results that may carry images."""
        who = fixtures.Tokens.valid[token]
        marker = auth_context_var.set(AuthenticatedUser(AccessToken(token=token, client_id=who.client,
                                                                    scopes=sorted(who.scopes))))
        try:
            return asyncio.run(self.server.call_tool(name, arguments))
        finally:
            auth_context_var.reset(marker)

    # -- coverage ----------------------------------------------------------------------------------------
    def test_every_registered_tool_is_an_operation_with_the_same_name(self):
        tools, operations = self.tools(), self.operations()
        self.assertGreater(len(tools), 80)                                  # the whole production surface is here
        missing = sorted(set(tools) - capabilities.FRONT_DOOR - set(operations))
        self.assertEqual(missing, [])
        self.assertTrue({"stynpilot_capabilities", "stynpilot_invoke", "stynpilot_read", "computer_health",
                         "stynpilot_readiness"} <= set(tools))
        for name in ("computer_logs", "files_read", "commander_task_create", "commander_note_write", "workspace_write",
                     "commander_request_stynpilot_release", "browser_screenshot", "computer_inventory"):
            self.assertIn(name, operations)
        self.assertLessEqual(capabilities.READ_OPERATIONS - {"repository.archive-shares"}, set(operations))
        # the manifest the assistants read lists them all, with their schemas minus device_id
        manifest = self.call("stynpilot_capabilities", self.d(), "readonly")["result"]
        listed = {op["name"]: op for op in manifest["operations"]}
        self.assertEqual(set(listed), set(operations))
        self.assertNotIn("device_id", listed["workspace_read"]["input_schema"]["properties"])
        self.assertEqual(set(listed["workspace_read"]["input_schema"]["required"]), {"workspace_name", "path"})
        self.assertFalse(listed["workspace_read"]["input_schema"]["additionalProperties"])
        only = self.call("stynpilot_capabilities", self.d(prefix="workspace_"), "readonly")["result"]["operations"]
        self.assertTrue(only and all(op["name"].startswith("workspace_") for op in only))
        index = self.call("stynpilot_capabilities", self.d(names_only=True), "readonly")["result"]["operations"]
        self.assertEqual({op["name"] for op in index}, set(operations))
        row = next(op for op in index if op["name"] == "workspace_read")
        self.assertEqual(row, {"name": "workspace_read", "permission": "GREEN", "read_only": True,
                               "required": ["path", "workspace_name"]})
        self.assertLess(len(json.dumps(index)), len(json.dumps(manifest)) / 3)

    def test_archive_tools_are_bridged_when_the_archive_store_exists(self):
        from unittest.mock import Mock
        server = self.make_server(archive_store=Mock())
        names = {tool.name for tool in server._tool_manager.list_tools()} - capabilities.FRONT_DOOR
        self.assertTrue(any(name.startswith("repository_archive_") for name in names))
        self.assertLessEqual(names, {op.name for op in server.stynpilot_operations})
        shares = next(op for op in server.stynpilot_operations if op.name == "repository.archive-shares")
        self.assertTrue(shares.read_only)

    def test_labels_match_the_legacy_tools(self):
        from stynpilot.board import TOOLS as BOARD_TOOLS
        from stynpilot.server.propose_tools import PROPOSE_ONLY_TOOLS
        tools, operations = self.tools(), self.operations()
        guarded = PROPOSE_ONLY_TOOLS | frozenset(BOARD_TOOLS)
        for name, tool in tools.items():
            if name in capabilities.FRONT_DOOR:
                continue
            op = operations[name]
            with self.subTest(tool=name):
                self.assertEqual(op.permission, "YELLOW" if name.startswith("commander_request_") else "GREEN")
                self.assertEqual(op.scope, "workspace.propose" if name in guarded else "health.read")
                self.assertEqual(op.read_only, bool(tool.annotations and tool.annotations.readOnlyHint))

    # -- same code path, same arguments --------------------------------------------------------------------
    def test_the_bridge_calls_each_tools_own_function_with_the_sdk_arguments(self):
        tools, seen = self.tools(), []
        originals = {}
        for name, tool in tools.items():
            if name in capabilities.FRONT_DOOR:
                continue
            originals[name] = tool.fn

            def recorder(_name=name, **kwargs):
                seen.append((_name, kwargs))
                return {"ok": True, "tool": _name}
            recorder.__signature__ = __import__("inspect").signature(tool.fn)
            tool.fn = recorder
        self.addCleanup(lambda: [setattr(tools[n], "fn", f) for n, f in originals.items()])
        for name in sorted(originals):
            tool = tools[name]
            schema = tool.fn_metadata.arg_model.model_json_schema()
            arguments = {key: _sample(schema["properties"][key]) for key in schema.get("required", ()) if key != "device_id"}
            with self.subTest(tool=name):
                seen.clear()
                asyncio.run(tool.run({**arguments, "device_id": DEVICE} if "device_id" in schema["properties"] else arguments))
                direct = list(seen)
                seen.clear()
                self.assertEqual(self.invoke(name, arguments), {"ok": True, "tool": name})
                self.assertEqual(seen, direct)                               # same function, same validated arguments
        self.assertEqual(len(originals), len(tools) - len(capabilities.FRONT_DOOR))

    def test_unknown_or_malformed_arguments_are_refused_before_the_tool_runs(self):
        self.broker.calls.clear()
        self.assertEqual(self.invoke("workspace_read", {"workspace_name": "app", "path": "a", "surprise": 1})["error"],
                         "capability_arguments_invalid")
        self.assertEqual(self.invoke("workspace_read", {"path": "a"})["error"], "capability_arguments_invalid")
        self.assertEqual(self.invoke("workspace_read", {"workspace_name": "app", "path": "a", "device_id": DEVICE})["error"],
                         "capability_arguments_invalid")                     # the device comes only from the call
        self.assertEqual(self.broker.calls, [])

    # -- same authorization --------------------------------------------------------------------------------
    def test_every_bridged_tool_refuses_a_stranger_without_reaching_the_installer(self):
        self.authorize("app")
        self.broker.calls.clear()
        for name, tool in self.tools().items():
            if name in capabilities.FRONT_DOOR:
                continue
            schema = tool.fn_metadata.arg_model.model_json_schema()
            arguments = {key: _sample(schema["properties"][key]) for key in schema.get("required", ()) if key != "device_id"}
            with self.subTest(tool=name):
                self.assertFalse(self.invoke(name, arguments, "stranger")["ok"])
        self.assertEqual([c for c in self.broker.calls if c[0] not in ("status",)], [])

    def test_results_are_identical_through_the_old_tool_and_the_front_door(self):
        self.authorize("app")
        (self.projects / "app" / "notes.txt").write_text("hello\n")
        reads = (("runner_status", {}), ("workspace_list", {}), ("workspace_files", {"workspace_name": "app"}),
                 ("workspace_read", {"workspace_name": "app", "path": "notes.txt"}), ("jobs_list", {}),
                 ("computer_inventory", {}), ("software_service_status", {"software": "forgejo"}),
                 ("stynpilot_readiness", {}), ("passkey_status", {}))
        for token in ("chatgpt", "claude", "readonly", "stranger"):
            for name, arguments in reads:
                with self.subTest(token=token, tool=name):
                    direct = self.call(name, self.d(**arguments), token)
                    self.assertEqual(_plain(self.invoke(name, arguments, token)), direct)
                    self.assertEqual(_plain(self.call("stynpilot_read", self.d(operation=name, arguments=arguments),
                                                      token)), direct)
        # a tool without device_id still works (and the front door still checks the device)
        catalog = self.call("commander_software_catalog", {}, "readonly")
        self.assertEqual(_plain(self.invoke("commander_software_catalog", {}, "readonly")), catalog)
        self.assertFalse(self.call("stynpilot_invoke", dict(device_id="dtdev_other", operation="commander_software_catalog",
                                                            version=1, arguments={}), "readonly")["ok"])

    def test_writes_keep_their_checks_through_the_front_door(self):
        self.authorize("app")
        args = {"workspace_name": "app", "path": "new.txt", "content": "one\n"}
        self.assertFalse(self.invoke("workspace_write", args, "readonly")["ok"])          # health-only: refused
        self.assertFalse((self.projects / "app" / "new.txt").exists())
        written = self.invoke("workspace_write", args)
        self.assertTrue(written["ok"], written)
        self.assertEqual((self.projects / "app" / "new.txt").read_text(), "one\n")
        again_direct = self.call("workspace_write", self.d(**args))
        self.assertEqual(_plain(self.invoke("workspace_write", args)), again_direct)    # same refusal (exists)
        self.assertEqual(self.invoke("workspace_write", args)["status"], "failed")       # Dev67: plus a status
        self.assertFalse(again_direct["ok"])
        outside = self.invoke("workspace_write", {**args, "workspace_name": "other"})
        self.assertFalse(outside["ok"])                                                  # not authorized for this folder
        self.assertFalse((self.projects / "other" / "new.txt").exists())

    def test_owner_approval_requests_stay_pending_for_the_owner(self):
        self.authorize("app")
        filed = self.invoke("commander_request_workspace_authorization", {"name": "newproj"})
        self.assertTrue(filed["ok"], filed)
        self.assertEqual(filed["result"]["state"], "pending")
        self.assertFalse(filed["result"].get("approved_by_ai", False))
        self.assertFalse(self.invoke("commander_request_workspace_authorization", {"name": "x2"}, "readonly")["ok"])
        # the read door never files anything
        refused = self.call("stynpilot_read", self.d(operation="commander_request_workspace_authorization",
                                                      arguments={"name": "x3"}))
        self.assertEqual(refused["error"], "capability_not_read_only_use_stynpilot_invoke")

    def test_task_board_and_notes_work_through_the_front_door(self):
        self.board.enroll("chatgpt-connector", projects=["stynpilot"]) if hasattr(self.board, "enroll") else None
        direct = self.call("commander_note_read", {"project": "stynpilot"})
        self.assertEqual(_plain(self.invoke("commander_note_read", {"project": "stynpilot"})), direct)
        self.assertEqual(_plain(self.call("stynpilot_read", self.d(operation="commander_note_read",
                                                                   arguments={"project": "stynpilot"}))), direct)

    # -- the read door ----------------------------------------------------------------------------------------
    def test_read_door_refuses_anything_that_is_not_read_only(self):
        self.authorize("app")
        for name in ("workspace_write", "job_run", "job.run", "commander_backup_now", "power.request-change",
                     "stynpilot_invoke", "no_such_operation"):
            with self.subTest(operation=name):
                reply = self.call("stynpilot_read", self.d(operation=name, arguments={}))
                self.assertFalse(reply["ok"])
        self.assertEqual(self.call("stynpilot_read", self.d(operation="job.run", arguments={}))["error"],
                         "capability_not_read_only_use_stynpilot_invoke")
        self.assertEqual(self.call("stynpilot_read", dict(device_id="dtdev_other", operation="runner.status"),
                                   "chatgpt"), {"ok": False, "error": "device_unavailable_or_not_authorized"})
        self.assertTrue(self.call("stynpilot_read", self.d(operation="runner.status"))["ok"])

    def test_read_door_shows_screenshots_as_images(self):
        self.authorize("app")
        png = b"\x89PNG\r\n\x1a\n" + b"\0" * 32
        (self.projects / "app" / "stynpilot-browser-results").mkdir()
        tool = self.tools()["browser_screenshot"]
        original = tool.fn

        def fake(device_id, workspace_name, name):
            from mcp.server.fastmcp.utilities.types import Image
            return [Image(data=png, format="png"), json.dumps({"ok": True, "name": name})]
        tool.fn = fake
        self.addCleanup(setattr, tool, "fn", original)
        via_invoke = self.invoke("browser_screenshot", {"workspace_name": "app", "name": "shot.png"})
        self.assertEqual(via_invoke["images"][0]["format"], "png")
        self.assertEqual(via_invoke["name"], "shot.png")
        content = self.front("stynpilot_read", self.d(operation="browser_screenshot",
                                                      arguments={"workspace_name": "app", "name": "shot.png"}))
        parts = content[0] if isinstance(content, tuple) else content
        self.assertEqual([getattr(p, "type", None) for p in parts], ["image", "text"])
        self.assertEqual(json.loads(parts[1].text)["name"], "shot.png")


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class Dev53StepUpTests(unittest.TestCase):
    def test_guarded_tools_through_the_front_door_get_the_same_step_up(self):
        from stynpilot.server.run import ScopeChallenge
        challenge = ScopeChallenge.__new__(ScopeChallenge)
        challenge.guarded = frozenset({"workspace_write", "commander_request_software_install"})

        def body(name, arguments):
            return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": arguments}}).encode()
        self.assertTrue(challenge._calls_guarded_tool(body("workspace_write", {})))
        for door in ("stynpilot_invoke", "stynpilot_read"):
            self.assertTrue(challenge._calls_guarded_tool(body(door, {"operation": "workspace_write"})))
            self.assertTrue(challenge._calls_guarded_tool(body(door, {"operation": "commander_request_software_install"})))
            self.assertFalse(challenge._calls_guarded_tool(body(door, {"operation": "workspace_read"})))
            self.assertFalse(challenge._calls_guarded_tool(body(door, {"operation": ["workspace_write"]})))
        self.assertFalse(challenge._calls_guarded_tool(body("computer_health", {"operation": "workspace_write"})))
        for malformed in (None, [], {}, ["stynpilot_invoke"], {"name": "stynpilot_invoke"}):
            with self.subTest(malformed=malformed):
                self.assertFalse(challenge._calls_guarded_tool(body(malformed, {"operation": "workspace_write"})))


if __name__ == "__main__":
    unittest.main()
