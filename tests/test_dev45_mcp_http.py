"""Dev45: the new operations through the real Streamable HTTP MCP endpoint and the official MCP client.

Same server factory, token verifier, DNS-rebinding host check and JSON-RPC transport as production; only the
installer broker is the synthetic FakeBroker. Proves the tool catalog, stable-interface discovery, invocation,
refusal of an unauthenticated caller, and that the settlement verify only clears on positive evidence.
"""
import asyncio
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from contextlib import nullcontext
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
import loopback  # noqa: E402

try:
    import uvicorn
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client
    import test_runner_tools as fixtures
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None


def _client_factory(port):
    """Official MCP client over TCP, or over the port's unix socket in the AF_UNIX-only release sandbox."""
    import httpx

    def factory(headers=None, timeout=None, auth=None):
        kw = {"headers": headers, "timeout": timeout, "auth": auth, "follow_redirects": True, "trust_env": False}
        if not loopback.TCP:
            kw["transport"] = httpx.AsyncHTTPTransport(uds=loopback._socket_for(port))
        return httpx.AsyncClient(**{k: v for k, v in kw.items() if v is not None})
    return factory


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class StreamableHTTPTests(unittest.TestCase):
    def setUp(self):
        loopback.install(self)
        from stynpilot import local_ai
        from stynpilot.requests import RequestStore
        from stynpilot.server.clients import EnrolledClients, RevocationFile
        from stynpilot.server.diag_tools import RateLimit
        from stynpilot.server.router import LocalOwnership, ReadRouter
        from unittest.mock import Mock
        from datetime import datetime, timezone
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(os.path.realpath(tmp.name))
        router = ReadRouter(tokens=fixtures.Tokens(),
                            ownership=LocalOwnership(grants=fixtures.Grants(), owner_id=fixtures.OWNER,
                                                     device_id=fixtures.DEVICE),
                            read_health=lambda: {"cpu_usage_percent": 1.0})
        revocations = RevocationFile(root / "state" / "revoked-clients.json")
        revocations.provision()
        clients = EnrolledClients([{"client_id": "chatgpt-connector", "name": "chatgpt", "kind": "chatgpt"}],
                                  revocations=revocations)
        now = datetime(2026, 11, 30, 6, 0, tzinfo=timezone.utc)
        (root / "StyNpilot-Projects" / local_ai.WORKSPACE).mkdir(parents=True)
        self.broker = fixtures.FakeBroker()
        self.broker.workspaces, self.broker.enabled, self.broker.gate = [local_ai.WORKSPACE], True, True
        self.port = loopback.free_port()
        server = create_server(
            router=router, resource_url=fixtures.AUDIENCE, allowed_hosts=["127.0.0.1:%d" % self.port],
            propose=dict(clients=clients, store=RequestStore(root / "state" / "requests.sqlite3", clock=now.timestamp),
                         approval_url="https://ryzen.example.test/app", clock=lambda: now),
            runner=dict(broker=self.broker, projects_dir=str(root / "StyNpilot-Projects"), clock=lambda: now,
                        limiter=RateLimit(per_minute=1000),
                        lab_probe=Mock(return_value={"launch_enabled": False}),
                        inference_readiness_probe=Mock(return_value={"resource_checks_passed": True,
                                                                     "model_pin_verified": True}),
                        inference_worker_lease=nullcontext))
        config = uvicorn.Config(server.streamable_http_app(), host="127.0.0.1", port=self.port, log_level="warning",
                                lifespan="on")
        self.http = uvicorn.Server(config)
        thread = threading.Thread(target=self.http.run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        self.addCleanup(setattr, self.http, "should_exit", True)
        deadline = time.monotonic() + 10
        while not self.http.started and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(self.http.started)

    def session(self, token="chatgpt"):
        url = "http://127.0.0.1:%d/mcp" % self.port
        headers = {"Authorization": "Bearer " + token} if token else {}
        outer = self

        class Run:
            async def __call__(self, body):
                async with streamablehttp_client(url, headers=headers,
                                                 httpx_client_factory=_client_factory(outer.port)) as (read, write, _):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        return await body(session)
        return lambda body: asyncio.run(Run()(body))

    @staticmethod
    def payload(result):
        if result.structuredContent and "ok" in result.structuredContent:
            return result.structuredContent
        return json.loads(result.content[0].text)

    def invoke(self, session, operation, arguments=None):
        async def body(s):
            return self.payload(await s.call_tool("stynpilot_invoke", {
                "device_id": fixtures.DEVICE, "operation": operation, "version": 1, "arguments": arguments or {}}))
        return session(body)

    def test_catalog_discovery_and_invocation_over_http(self):
        session = self.session()

        async def catalog(s):
            tools = {tool.name for tool in (await s.list_tools()).tools}
            ops = self.payload(await s.call_tool("stynpilot_capabilities", {"device_id": fixtures.DEVICE}))
            return tools, {op["name"]: op["permission"] for op in ops["result"]["operations"]}
        tools, ops = session(catalog)
        # Dev64 advertises only the compact interface to both verified assistants.
        # The underlying settlement operations must still be discoverable and callable below.
        self.assertEqual(tools, {"stynpilot_capabilities", "stynpilot_read", "stynpilot_invoke",
                                 "computer_health", "stynpilot_readiness"})
        self.assertEqual((ops["capabilities.readiness"], ops["local-ai.settlement-status"],
                          ops["local-ai.settlement-verify"]), ("GREEN", "GREEN", "GREEN"))

        ready = self.invoke(session, "capabilities.readiness")
        self.assertTrue(ready["ok"], ready)
        rows = {row["capability"]: row for row in ready["result"]["capabilities"]}
        self.assertTrue(rows["runner"]["ready"])
        self.assertFalse(rows["containers"]["ready"])

        self.broker.inference_claim = {"kind": "inference", "job_id": "c" * 32}
        self.broker.idle_refusal = "inference_quiescence_unverified"
        status = self.invoke(session, "local-ai.settlement-status")
        self.assertEqual(status["result"]["claim_job_id"], "c" * 32)
        refused = self.invoke(session, "local-ai.settlement-verify")
        self.assertEqual(refused["error"], "inference_quiescence_unverified")
        self.assertIsNotNone(self.broker.inference_claim)
        self.broker.idle_refusal = None
        done = self.invoke(session, "local-ai.settlement-verify")
        self.assertEqual(done["result"], {"settled": True, "claim_job_id": "c" * 32, "reserved": False})
        self.assertIsNone(self.broker.inference_claim)

    def test_unauthenticated_and_foreign_callers_are_refused_over_http(self):
        reply = loopback.post("http://127.0.0.1:%d/mcp" % self.port,
                           json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                           headers={"Accept": "application/json, text/event-stream"}, trust_env=False)
        self.assertEqual(reply.status_code, 401)
        stranger = self.invoke(self.session("stranger"), "capabilities.readiness")
        self.assertFalse(stranger["ok"])


if __name__ == "__main__":
    unittest.main()
