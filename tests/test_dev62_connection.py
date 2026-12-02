"""Dev62: the Claude connection incident (HTTP 400s, then a 401 and a forced sign-in). The logs could not say WHY a
token was refused or WHAT a 400 was about; these categories make the next incident diagnosable without ever logging
a token, an identity or client-supplied text."""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from stynpilot.identity import MemoryRevocations, TokenDenied, account_id
from stynpilot.server.request_diagnostics import RequestDiagnostics, record_auth

try:
    import test_tokens as tok
    from stynpilot.server.tokens import RotatingTokenVerifier, TokenVerifier
except ImportError:  # pragma: no cover
    tok = None

import test_mcp_request_diagnostics as diag

LOGGER = "stynpilot.mcp.diagnostics"


@unittest.skipIf(tok is None or tok.jwt is None, "PyJWT not installed")
class RefusalReasonTests(tok.TokenTests if tok is not None and tok.jwt is not None else unittest.TestCase):
    def reason(self, header, scope="health.read"):
        with self.assertRaises(TokenDenied) as caught:
            self.verifier.authorize(header, required_scope=scope)
        self.assertEqual(str(caught.exception), "Access denied")          # the caller learns nothing more
        return caught.exception.reason

    def test_each_refusal_has_a_category(self):
        now = int(time.time())
        cases = {"expired": self.token(exp=now - 60, iat=now - 120),
                 "bad_audience": self.token(aud="https://elsewhere.test/mcp"),
                 "bad_issuer": self.token(iss="https://evil.test/"),
                 "missing_claim": self.token(sub=None),
                 "scope_missing": self.token(scope="openid"),
                 "unknown_key": self.token(key=self.other_key, kid="k2"),
                 "bad_signature": self.token(key=self.other_key, kid="k1"),
                 "malformed": self.token().replace("Bearer ", "Basic ")}
        for expected, header in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(self.reason(header), expected)

    def test_revocation_and_lifetime(self):
        account = account_id(verified_issuer=tok.ISS, verified_subject="auth0|owner")
        who = self.verifier.authorize(self.token(), required_scope="health.read")
        self.assertEqual(who.expires_at - who.issued_at, 300)
        self.revocations.revoke_before(tok.ISS, account, int(time.time()))
        self.assertEqual(self.reason(self.token(iat=int(time.time()) - 10)), "revoked")

    def test_stale_signing_keys_are_named(self):
        clock = [0.0]
        verifier = RotatingTokenVerifier(issuer=tok.ISS, audience=tok.AUD, initial_jwks={"keys": [self.public]},
                                         jwks_loader=lambda: (_ for _ in ()).throw(OSError("offline")),
                                         allowed_scopes=frozenset({"health.read"}), revocations=self.revocations,
                                         refresh_interval=60, retry_cooldown=15, max_stale=120, clock=lambda: clock[0])
        clock[0] = 200.0
        with self.assertRaises(TokenDenied) as caught:
            verifier.authorize(self.token(), required_scope="health.read")
        self.assertEqual(caught.exception.reason, "keys_stale")


class DiagnosticLineTests(unittest.IsolatedAsyncioTestCase):
    async def test_rejection_reason_and_token_timing_are_logged_as_categories(self):
        async def rejected(s, receive, send):
            record_auth("rejected", reason="expired")
            await diag.reply(send, 401)

        async def accepted(s, receive, send):
            now = int(time.time())
            record_auth("accepted", ("health.read",), lifetime=(now - 7000, now + 200))
            await receive()
            await diag.reply(send, 200)

        with self.assertLogs(LOGGER, "INFO") as logs:
            await diag.invoke(RequestDiagnostics(rejected), diag.scope(), [])
            await diag.invoke(RequestDiagnostics(accepted), diag.scope(),
                              [{"type": "http.request", "body": b'{"method":"tools/list"}'}])
        output = "\n".join(logs.output)
        self.assertIn("status=401 rpc=unread auth=rejected grant=none reason=expired", output)
        self.assertIn("token_age=lt6h token_left=lt5m", output)
        self.assertNotIn("synthetic-credential", output)

    async def test_a_400_names_its_cause_and_the_protocol_version(self):
        async def refuses(s, receive, send):
            await receive()
            record_auth("accepted", ("health.read",))
            body = b'{"jsonrpc":"2.0","id":"x","error":{"code":-32600,"message":"Bad Request: Unsupported protocol version: private-text"}}'
            await send({"type": "http.response.start", "status": 400, "headers": []})
            await send({"type": "http.response.body", "body": body})

        headers = diag.scope()["headers"] + [(b"mcp-protocol-version", b"2026-11-25")]
        with self.assertLogs(LOGGER, "INFO") as logs:
            await diag.invoke(RequestDiagnostics(refuses), diag.scope(headers=headers),
                              [{"type": "http.request", "body": b'{"method":"notifications/cancelled"}'}])
        output = "\n".join(logs.output)
        self.assertIn("refused", output)
        self.assertIn("rpc=notifications/cancelled error=bad_request_unsupported_protocol_version code=-32600 "
                      "protocol=2026-11-25", output)
        self.assertNotIn("private-text", output)


try:
    import test_startup as startup
except ImportError:  # pragma: no cover
    startup = None


@unittest.skipIf(startup is None or startup.run is None, "server extras not installed")
class KeepAliveTests(startup.StartupTests if startup is not None and startup.run is not None else unittest.TestCase):
    """The HTTPS proxy in front (Tailscale, idle timeout 90 s) reuses idle connections. A connection that sat idle for
    longer than uvicorn's old 5 s default was closed under it, which the proxy turned into 502 Bad Gateway."""

    def test_an_idle_connection_still_serves_the_next_request(self):
        import socket
        request = ("GET /.well-known/oauth-protected-resource/mcp HTTP/1.1\r\nHost: %s\r\n"
                   "Connection: keep-alive\r\n\r\n" % startup.HOST).encode()
        try:
            conn = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        except OSError as error:                             # a sandbox without IPv4 sockets
            self.skipTest("no TCP sockets here: %s" % error)
        with conn:
            conn.sendall(request)
            self.assertIn(b"200 OK", conn.recv(65536))
            time.sleep(6.5)                                  # past the old 5 s keep-alive
            conn.sendall(request)
            self.assertIn(b"200 OK", conn.recv(65536))

    def test_both_listeners_use_the_long_keep_alive(self):
        from stynpilot.server import run
        self.assertGreater(run.KEEP_ALIVE_SECONDS, 90)


if __name__ == "__main__":
    unittest.main()
