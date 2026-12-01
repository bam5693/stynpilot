"""Privacy, transparency and real MCP compatibility checks for request diagnostics."""
import asyncio
import io
import json
import logging
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch

from stynpilot.server.request_diagnostics import RequestDiagnostics, configure_journal_logging, record_auth

LOGGER = "stynpilot.mcp.diagnostics"


def scope(**updates):
    return {"type": "http", "path": "/mcp", "method": "POST",
            "headers": [(b"authorization", b"Bearer synthetic-credential")],
            "query_string": b"query=private-query", **updates}


async def invoke(wrapper, request_scope, messages=()):
    queue = list(messages)
    sent = []

    async def receive():
        return queue.pop(0)

    async def send(message):
        sent.append(message)

    await wrapper(request_scope, receive, send)
    return sent


async def reply(send, status=200):
    await send({"type": "http.response.start", "status": status, "headers": [(b"x-opaque", b"private-header")]})
    await send({"type": "http.response.body", "body": b"private-response"})


class DiagnosticsTests(unittest.IsolatedAsyncioTestCase):
    async def test_owner_listener_logging_emits_to_stderr_once_without_root_handlers(self):
        logger = logging.Logger(LOGGER)
        stderr = io.StringIO()
        with patch("stynpilot.server.request_diagnostics._LOG", logger), redirect_stderr(stderr):
            configure_journal_logging()
            configure_journal_logging()
            await invoke(RequestDiagnostics(lambda s, r, send: reply(send)), scope())
        output = stderr.getvalue()
        self.assertEqual(output.count("mcp_diag start"), 1)
        self.assertEqual(output.count("mcp_diag response"), 1)
        self.assertEqual(output.count("mcp_diag finish"), 1)
        self.assertNotIn("synthetic-credential", output)

    async def test_fragmented_initialize_passes_through_and_logs_only_categories(self):
        body = json.dumps({"method": "initialize", "id": "private-id",
                           "params": {"clientInfo": {"name": "private-client"}, "credential": "private-body"}}).encode()
        chunks = [{"type": "http.request", "body": body[:13], "more_body": True},
                  {"type": "http.request", "body": body[13:], "more_body": False}]
        seen = []

        async def app(s, receive, send):
            self.assertEqual(s["query_string"], b"query=private-query")
            seen.extend([await receive(), await receive()])
            record_auth("accepted", ("health.read", "workspace.propose"))
            await reply(send)

        with self.assertLogs(LOGGER, "INFO") as logs:
            sent = await invoke(RequestDiagnostics(app), scope(), chunks)
        self.assertEqual(seen, chunks)
        self.assertIs(seen[0], chunks[0])
        self.assertEqual(sent[1]["body"], b"private-response")
        output = "\n".join(logs.output)
        self.assertIn("rpc=initialize auth=accepted grant=propose", output)
        self.assertIn("status=200", output)
        self.assertIn("outcome=complete", output)
        for sensitive in ("synthetic-credential", "private-query", "private-header", "private-response",
                          "private-client", "private-id", "private-body"):
            self.assertNotIn(sensitive, output)
        ids = [line.split("id=")[1].split()[0] for line in logs.output]
        self.assertEqual(len(set(ids)), 1)

    async def test_401_does_not_force_a_body_read(self):
        async def app(s, receive, send):
            record_auth("rejected")
            await reply(send, 401)

        with self.assertLogs(LOGGER, "INFO") as logs:
            await invoke(RequestDiagnostics(app), scope(), [])
        self.assertIn("status=401 rpc=unread auth=rejected", "\n".join(logs.output))

    async def test_unknown_path_method_and_rpc_are_not_logged_verbatim(self):
        async def app(s, receive, send):
            await receive()
            await reply(send, 404)

        with self.assertLogs(LOGGER, "INFO") as logs:
            await invoke(RequestDiagnostics(app), scope(path="/private-route", method="PRIVATE-VERB"),
                         [{"type": "http.request", "body": b"ignored"}])
            await invoke(RequestDiagnostics(app), scope(),
                         [{"type": "http.request", "body": b'{"method":"private-rpc"}'}])
        output = "\n".join(logs.output)
        self.assertIn("route=other method=other", output)
        self.assertIn("rpc=other", output)
        for private in ("private-route", "PRIVATE-VERB", "private-rpc"):
            self.assertNotIn(private, output)

    async def test_large_body_is_not_parsed_or_retained(self):
        body = b"x" * 10000

        async def app(s, receive, send):
            self.assertEqual((await receive())["body"], body)
            await reply(send, 413)

        with self.assertLogs(LOGGER, "INFO") as logs:
            await invoke(RequestDiagnostics(app), scope(), [{"type": "http.request", "body": body}])
        self.assertIn("status=413 rpc=oversize", "\n".join(logs.output))

    async def test_exception_is_propagated_without_logging_exception_text(self):
        async def app(s, receive, send):
            raise RuntimeError("private-exception")

        with self.assertLogs(LOGGER, "INFO") as logs, self.assertRaisesRegex(RuntimeError, "private-exception"):
            await invoke(RequestDiagnostics(app), scope())
        output = "\n".join(logs.output)
        self.assertIn("outcome=raised", output)
        self.assertNotIn("private-exception", output)

    async def test_disconnect_without_response_is_distinguished(self):
        async def app(s, receive, send):
            await receive()

        with self.assertLogs(LOGGER, "INFO") as logs:
            await invoke(RequestDiagnostics(app), scope(), [{"type": "http.disconnect"}])
        self.assertIn("outcome=disconnected", "\n".join(logs.output))

    async def test_rate_limit_only_suppresses_logging(self):
        called = []

        async def app(s, receive, send):
            called.append(s)
            await reply(send)

        wrapper = RequestDiagnostics(app)
        wrapper._credits = 0
        with patch("stynpilot.server.request_diagnostics.time.monotonic", return_value=wrapper._last):
            with self.assertNoLogs(LOGGER, "INFO"):
                sent = await invoke(wrapper, scope())
        self.assertEqual(len(called), 1)
        self.assertEqual(sent[0]["status"], 200)
        self.assertEqual(wrapper._suppressed, 1)

    async def test_concurrent_auth_is_isolated_and_context_is_reset(self):
        ready = asyncio.Event()

        async def app(s, receive, send):
            if s["method"] == "GET":
                record_auth("accepted", ("health.read",))
                ready.set()
                await asyncio.sleep(0)
                await reply(send, 200)
            else:
                await ready.wait()
                record_auth("rejected")
                await reply(send, 401)

        wrapper = RequestDiagnostics(app)
        with self.assertLogs(LOGGER, "INFO") as logs:
            await asyncio.gather(invoke(wrapper, scope(method="GET")), invoke(wrapper, scope()))
            await invoke(RequestDiagnostics(lambda s, r, send: reply(send, 404)), scope(headers=[]))
        output = "\n".join(logs.output)
        self.assertIn("status=200 rpc=none auth=accepted grant=read_only", output)
        self.assertIn("status=401 rpc=unread auth=rejected grant=none", output)
        self.assertIn("status=404 rpc=unread auth=absent grant=none", output)

    async def test_lifespan_is_forwarded_without_logging(self):
        seen = []

        async def app(s, receive, send):
            seen.append(s["type"])

        with self.assertNoLogs(LOGGER, "INFO"):
            await invoke(RequestDiagnostics(app), {"type": "lifespan"})
        self.assertEqual(seen, ["lifespan"])


try:
    import mcp
    from starlette.testclient import TestClient
except ImportError:
    TestClient = None
else:
    from stynpilot.server.run import build_app
    from stynpilot.server.router import LocalOwnership, ReadRouter
    from test_server import Tokens, Grants, DEVICE, AUDIENCE


@unittest.skipIf(TestClient is None, "MCP SDK not installed")
class RealMCPDiagnosticsTests(unittest.TestCase):
    def test_real_initialize_list_and_auth_rejection(self):
        router = ReadRouter(tokens=Tokens(), ownership=LocalOwnership(grants=Grants(), owner_id="acct_owner",
                            device_id=DEVICE), read_health=lambda: {"cpu_usage_percent": 1.0})
        app = build_app(router=router, public_host="ryzen.example.test", port=18443)
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "synthetic-client", "version": "1"}}}
        headers = {"accept": "application/json, text/event-stream", "authorization": "Bearer claude"}
        with TestClient(app, base_url=AUDIENCE.removesuffix("/mcp")) as client, self.assertLogs(LOGGER, "INFO") as logs:
            no_auth = client.post("/mcp", json=init)
            self.assertEqual(no_auth.status_code, 401)
            denied = client.post("/mcp", json=init, headers={**headers, "authorization": "Bearer invalid"})
            self.assertEqual(denied.status_code, 401)
            accepted = client.post("/mcp", json=init, headers=headers)
            self.assertEqual(accepted.status_code, 200)
            self.assertIn("result", accepted.json())
            listed = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers)
            self.assertEqual(listed.status_code, 200)
            self.assertIn("computer_health", [tool["name"] for tool in listed.json()["result"]["tools"]])
        output = "\n".join(logs.output)
        self.assertIn("status=401 rpc=unread auth=absent", output)
        self.assertIn("status=401 rpc=unread auth=rejected", output)
        self.assertIn("status=200 rpc=initialize auth=accepted", output)
        self.assertIn("status=200 rpc=tools/list auth=accepted", output)
        self.assertNotIn("synthetic-client", output)
        self.assertNotIn("Bearer claude", output)
