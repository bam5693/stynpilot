"""Dev64-A: this computer's own Forgejo as a publishing/import destination (exact loopback URL, loopback-only sandbox)."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stynpilot import repo_git
from stynpilot.broker import publishing

LOCAL_URL = "http://127.0.0.1:3000/coty/shop.git"
FT = "a" * 40
C1, C2 = "1" * 40, "2" * 40


class UrlTests(unittest.TestCase):
    def test_only_the_exact_loopback_forgejo_url_is_accepted(self):
        self.assertEqual(publishing.check_url("forgejo-local", "http://127.0.0.1:3000/coty/shop"), LOCAL_URL)
        self.assertEqual(publishing.check_url("forgejo-local", LOCAL_URL), LOCAL_URL)
        for url in ("https://127.0.0.1:3000/coty/shop.git", "http://localhost:3000/coty/shop.git",
                    "http://127.0.0.1:3001/coty/shop.git", "http://127.0.0.1/coty/shop.git",
                    "http://[::1]:3000/coty/shop.git", "http://10.0.0.5:3000/coty/shop.git",
                    "http://127.0.0.1:3000/a/b/c.git", "http://u:p@127.0.0.1:3000/coty/shop.git",
                    "http://127.0.0.1:3000/coty/../shop.git", "http://127.0.0.1:3000/coty/shop.git?x=1"):
            with self.subTest(url=url), self.assertRaises(publishing.PublishRefused):
                publishing.check_url("forgejo-local", url)

    def test_other_providers_never_accept_plain_http(self):
        for provider, url in (("forgejo", LOCAL_URL), ("github", "http://github.com/a/b.git"),
                              ("gitlab", "http://gitlab.com/a/b.git")):
            with self.subTest(provider=provider), self.assertRaises(publishing.PublishRefused):
                publishing.check_url(provider, url)

    def test_registration_and_phone_text(self):
        payload = {"client": "claude", "project": "shop", "destination": "local", "provider": "forgejo-local",
                   "url": LOCAL_URL, "routine": True, "days": 30, "name": "shop.local"}
        self.assertEqual(publishing.check_destination(payload)["provider"], "forgejo-local")
        self.assertIn("this computer's own Forgejo", publishing.destination_summary(payload)[0])
        self.assertTrue(publishing.token_digest(FT))


class SandboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def transport(self):
        from stynpilot.broker import repo_push
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")
        return repo_push.Transport(self.tmp.name, run=run), calls

    def test_local_push_sandbox_reaches_only_loopback(self):
        t, calls = self.transport()
        t.publish_project(b"bundle", {"provider": "forgejo-local", "url": LOCAL_URL, "token": FT}, "work/a", C2, C1)
        props = [a for a in calls[0] if a.startswith("--property=")]
        self.assertIn("--property=IPAddressDeny=any", props)
        self.assertIn("--property=IPAddressAllow=localhost", props)
        self.assertEqual(calls[0][-6:], ["project", "forgejo-local", LOCAL_URL, "work/a", C2, C1])
        self.assertEqual(list(Path(self.tmp.name).glob("project-publish-*")), [])   # token file gone

    def test_remote_providers_keep_their_network(self):
        t, calls = self.transport()
        t.publish_project(b"bundle", {"provider": "forgejo", "url": "https://pi.example.net:3000/c/s.git",
                                      "token": FT}, "work/a", C2, C1)
        self.assertFalse(any("IPAddress" in a for a in calls[0]))

    def test_a_mismatched_provider_and_url_never_reaches_the_sandbox(self):
        t, calls = self.transport()
        with self.assertRaises((repo_git.WorkspaceError, publishing.PublishRefused)):
            t.publish_project(b"bundle", {"provider": "forgejo", "url": LOCAL_URL, "token": FT}, "work/a", C2, C1)
        self.assertEqual(calls, [])


class GitConfigTests(unittest.TestCase):
    """Inside the sandbox: plain-http git is enabled only for the loopback Forgejo."""

    def first_git_command(self, provider, remote):
        from stynpilot import repo_push
        seen = []

        def fake(cmd, **kw):
            seen.append(cmd)
            raise subprocess.CalledProcessError(1, cmd)
        with patch.object(repo_push.subprocess, "run", fake):
            with self.assertRaises(subprocess.CalledProcessError):
                repo_push.fetch_bundle(provider, remote, "work/a", FT)
        return seen[0]

    def test_http_protocol_only_for_local(self):
        local = self.first_git_command("forgejo-local", LOCAL_URL)
        self.assertIn("protocol.http.allow=always", local)
        self.assertIn("http.followRedirects=false", local)
        remote = self.first_git_command("forgejo", "https://pi.example.net:3000/c/s.git")
        self.assertNotIn("protocol.http.allow=always", remote)

    def test_push_refuses_a_wrong_token_or_url_for_local(self):
        from stynpilot import repo_push
        for remote, token in ((LOCAL_URL, "glpat-" + "x" * 20), ("http://localhost:3000/coty/shop.git", FT)):
            with self.subTest(remote=remote), self.assertRaisesRegex(repo_git.WorkspaceError, "binding_invalid"):
                repo_push.push_bundle(b"x", "work/a", C2, C1, token, remote=remote,
                                      project=("forgejo-local", "x-access-token"))


if __name__ == "__main__":
    unittest.main()
