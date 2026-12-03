"""Dev65: the L2 guest's identity-provider fixture is real, verified TLS (no bypass anywhere in the package).

The installer refuses to start without its provider's keys (strict discovery + JWKS over verified HTTPS). The
offline guest therefore runs a guest-only provider whose throwaway CA is trusted only inside that guest. These tests
prove the fixture satisfies the UNCHANGED production checks and that TLS verification still rejects what it should.
"""
import http.client
import importlib.util
import json
import socket
import ssl
import tempfile
import unittest
from pathlib import Path

from stynpilot.server.oidc import jwks_uri_from_discovery


def _drill():
    path = Path(__file__).resolve().parent.parent / "tools/dev/release_rollback_drill.py"
    spec = importlib.util.spec_from_file_location("release_rollback_drill", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Connection(http.client.HTTPSConnection):
    """Connect to 127.0.0.1:port but verify the certificate for the provider's real name."""

    def __init__(self, port, context, name):
        super().__init__("127.0.0.1", port, context=context)
        self._name = name

    def connect(self):
        sock = socket.create_connection((self.host, self.port), 5)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._name)


def _inet_available():
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()
        return True
    except OSError:
        return False


def handshake(server_context, client_context, name):
    """A real TLS handshake entirely in memory (works where sockets are not allowed, like the job sandbox)."""
    s_in, s_out, c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    server = server_context.wrap_bio(s_in, s_out, server_side=True)
    client = client_context.wrap_bio(c_in, c_out, server_hostname=name)
    done = [False, False]
    for _ in range(20):
        for i, (end, out_bio, peer_in) in enumerate(((client, c_out, s_in), (server, s_out, c_in))):
            if not done[i]:
                try:
                    end.do_handshake()
                    done[i] = True
                except ssl.SSLWantReadError:
                    pass
            data = out_bio.read()
            if data:
                peer_in.write(data)
        if all(done):
            return True
    raise AssertionError("handshake did not finish")


class InMemoryTlsTests(unittest.TestCase):
    """Runs everywhere: the certificate chain verifies for the provider's name, and only with the lab CA."""

    @classmethod
    def setUpClass(cls):
        cls.drill = _drill()
        cls.folder = Path(tempfile.mkdtemp())
        ca, chain, key = cls.drill.lab_tls()
        for name, data in (("ca.pem", ca), ("chain.pem", chain), ("key.pem", key)):
            (cls.folder / name).write_bytes(data)

    @classmethod
    def tearDownClass(cls):
        __import__("shutil").rmtree(cls.folder, True)

    def server(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.folder / "chain.pem", self.folder / "key.pem")
        return context

    def test_chain_verifies_with_the_lab_ca_and_strict_defaults(self):
        client = ssl.create_default_context(cafile=str(self.folder / "ca.pem"))
        self.assertTrue(handshake(self.server(), client, self.drill.IDP_HOST))

    def test_not_trusted_without_the_lab_ca_or_for_another_name(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            handshake(self.server(), ssl.create_default_context(), self.drill.IDP_HOST)
        with self.assertRaises(ssl.SSLCertVerificationError):
            handshake(self.server(), ssl.create_default_context(cafile=str(self.folder / "ca.pem")),
                      "auth0.example.com")

    def test_documents_pass_the_installers_strict_discovery_checks(self):
        documents = self.drill.lab_documents()
        uri = jwks_uri_from_discovery(self.drill.ISSUER, documents["/.well-known/openid-configuration"])
        self.assertEqual(uri, self.drill.ISSUER + ".well-known/jwks.json")
        (key,) = documents["/.well-known/jwks.json"]["keys"]
        self.assertEqual((key["kty"], key["alg"], key["use"]), ("RSA", "RS256", "sig"))
        self.assertNotIn("d", key)


@unittest.skipUnless(_inet_available(), "no AF_INET here (job sandbox); the in-memory TLS tests still run")
class LabIdentityProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.drill = _drill()
        cls.folder = Path(tempfile.mkdtemp())
        ca, chain, key = cls.drill.lab_tls()
        (cls.folder / "ca.pem").write_bytes(ca)
        (cls.folder / "chain.pem").write_bytes(chain)
        (cls.folder / "key.pem").write_bytes(key)
        cls.documents = cls.drill.lab_documents()
        cls.server, cls.served = cls.drill.serve_documents(cls.documents, cls.folder / "chain.pem",
                                                           cls.folder / "key.pem", 0)
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        __import__("shutil").rmtree(cls.folder, True)

    def get(self, path, context, name=None):
        conn = Connection(self.port, context, name or self.drill.IDP_HOST)
        try:
            conn.request("GET", path, headers={"Accept": "application/json"})
            response = conn.getresponse()
            return response.status, response.getheader("Content-Type"), json.loads(response.read())
        finally:
            conn.close()

    def trusted(self):
        context = ssl.create_default_context(cafile=str(self.folder / "ca.pem"))
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        return context

    def test_documents_pass_the_installers_strict_discovery_checks(self):
        status, kind, discovery = self.get("/.well-known/openid-configuration", self.trusted())
        self.assertEqual((status, kind), (200, "application/json"))
        uri = jwks_uri_from_discovery(self.drill.ISSUER, discovery)
        self.assertEqual(uri, self.drill.ISSUER + ".well-known/jwks.json")
        status, _, jwks = self.get("/.well-known/jwks.json", self.trusted())
        self.assertEqual(status, 200)
        (key,) = jwks["keys"]
        self.assertEqual((key["kty"], key["alg"], key["use"]), ("RSA", "RS256", "sig"))
        self.assertNotIn("d", key)                        # public key only

    def test_tls_is_verified_not_bypassed(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.get("/.well-known/jwks.json", ssl.create_default_context())     # not trusted outside the guest
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.get("/.well-known/jwks.json", self.trusted(), name="auth0.example.com")   # wrong name

    def test_unknown_paths_are_not_served(self):
        status, _, body = self.get("/oauth/token", self.trusted())
        self.assertEqual((status, body), (404, {}))


if __name__ == "__main__":
    unittest.main()
